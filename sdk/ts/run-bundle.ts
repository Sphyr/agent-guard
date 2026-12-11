// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// Run bundles: one file for one gateway session (a run). The bundle is a container; it
// carries no signature of its own. Its integrity comes from the records inside it: each
// is signed by the gateway, names its session (`session_ref`) and carries its place in
// that session (`seq`, 1 for the session's first record). So an edited record fails its
// signature, a removed record leaves a missing number, and a moved record is out of order.
// Offline: the verifier uses only the bundle and the public keys you pass it.
//
// What a valid bundle does NOT prove: that nothing happened after its last record, that
// forwarded requests were recorded when `scope` is `refused`, or anything about requests
// refused before a session existed. See docs/RUN-BUNDLE.md.
//
// A bundle may also carry the signed cancellation records that its refusals point at
// (`cancellations`). Each is verified with the same trusted keys, and a record that names
// one must be the cancelled key or name it as the ancestor that refused it.

import type { ActionRecord, Cancellation } from './errors.js';
import { verifyCancellationLocally, verifyRecordLocally } from './verify.js';

export const RUN_BUNDLE_FORMAT = 'sphyr-run-bundle';
export const RUN_BUNDLE_VERSION = 1;

/** One session's records, in the order the gateway numbered them. */
export interface RunBundle {
  format: typeof RUN_BUNDLE_FORMAT;
  version: typeof RUN_BUNDLE_VERSION;
  /** Unsigned claims, each checked against every record's signed value by verifyRunBundle. */
  key_id: string;
  session_ref: string;
  owner: string | null;
  card_fingerprint: string | null;
  scope: string;
  /**
   * Optional: the skill label of the key (a child key issued for one skill). Present only
   * when the records carry `skill`; a bundle without it must hold records without it.
   */
  skill?: string;
  records: ActionRecord[];
  /** Optional: the signed cancellations the records point at (`cancellation_id`). */
  cancellations?: Cancellation[];
}

/** A SEQUENCE_GAP lists at most this many missing numbers. */
const MAX_MISSING_LISTED = 100;

/** Header fields of a bundle that must equal the same field in every record. */
const HEADER_FIELDS = ['key_id', 'session_ref', 'owner', 'card_fingerprint', 'scope'] as const;

/**
 * Optional header fields: absent in the header means absent in every record, so a bundle
 * cannot drop or claim a label its records do not carry.
 */
const OPTIONAL_HEADER_FIELDS = ['skill'] as const;

export type RunBundleProblem =
  | { reason: 'MALFORMED_BUNDLE' }
  | { reason: 'UNSUPPORTED_BUNDLE_VERSION' }
  | { reason: 'EMPTY' }
  /** A record failed verifyRecordLocally (`detail` is its reason) or names a key you did not pass. */
  | { reason: 'RECORD_INVALID'; index: number; detail: string }
  /** A record has no number: made before record v3, or the gateway could not number it. */
  | { reason: 'NO_SEQUENCE'; index: number }
  /** A record's signed value differs from the bundle header (another session, key, owner, ...). */
  | { reason: 'HEADER_MISMATCH'; index: number; field: string }
  | { reason: 'DUPLICATE_SEQ'; seq: number }
  /** Numbers between 1 and the highest present that no record carries: records removed. */
  | { reason: 'SEQUENCE_GAP'; missing: number[] }
  /** The records are not in ascending number order in the file. */
  | { reason: 'OUT_OF_ORDER'; index: number }
  /** A cancellation in the bundle failed verifyCancellationLocally (`detail`) or names an unknown kid. */
  | { reason: 'CANCELLATION_INVALID'; index: number; detail: string }
  /** A record points at a cancellation in the bundle that is not about its key or the ancestor that refused it. */
  | { reason: 'CANCELLATION_MISMATCH'; index: number };

export interface RunBundleSummary {
  keyId: string;
  sessionRef: string;
  owner: string | null;
  cardFingerprint: string | null;
  scope: string;
  /** Skill label of the key; present only when its records carry one. */
  skill?: string;
  /** Number of records, equal to the last record's `seq`. */
  count: number;
  allowed: number;
  refused: number;
  firstTs: number;
  lastTs: number;
  /** Verified cancellations carried in the bundle. */
  cancellations: number;
  /** Cancellation ids the records point at that the bundle does not carry (not checked). */
  unresolvedCancellations: string[];
}

export type RunBundleResult =
  | { valid: true; summary: RunBundleSummary }
  | { valid: false; problems: RunBundleProblem[] };

/** Public keys you trust, by `kid` (SPKI base64), e.g. the contents of public-keys/k1.pub. */
export type TrustedKeys = Readonly<Record<string, string>>;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Builds a bundle from the records a client collected (in any order). Keeps only records
 * of `sessionRef` (required when the records span more than one session) and sorts them by
 * `seq`. It does not verify anything: verifyRunBundle does, on the file as it is.
 * Throws when there is no v3 record for the session, or the session is ambiguous.
 */
export function buildRunBundle(
  records: unknown[],
  options?: { sessionRef?: string; cancellations?: unknown[] },
): RunBundle {
  const v3 = records.filter(
    (r): r is ActionRecord => isObject(r) && isObject(r.payload) && typeof r.payload.session_ref === 'string',
  );
  let sessionRef = options?.sessionRef;
  if (sessionRef === undefined) {
    const sessions = [...new Set(v3.map((r) => r.payload.session_ref as string))];
    if (sessions.length !== 1) {
      throw new Error(`records span ${sessions.length} sessions; choose one with sessionRef`);
    }
    sessionRef = sessions[0]!;
  }
  const mine = v3.filter((r) => r.payload.session_ref === sessionRef);
  if (mine.length === 0) throw new Error('no version-3 record for this session');
  mine.sort((a, b) => Number(a.payload.seq ?? 0) - Number(b.payload.seq ?? 0));
  const first = mine[0]!.payload;
  const bundle: RunBundle = {
    format: RUN_BUNDLE_FORMAT,
    version: RUN_BUNDLE_VERSION,
    key_id: first.key_id,
    session_ref: sessionRef,
    owner: (first.owner as string | null | undefined) ?? null,
    card_fingerprint: first.card_fingerprint ?? null,
    scope: String(first.scope),
    ...(typeof first.skill === 'string' ? { skill: first.skill } : {}),
    records: mine,
  };
  // Only the cancellations this session's records point at, once each.
  const referenced = new Set(mine.map((r) => r.payload.cancellation_id).filter((id) => typeof id === 'string'));
  const seen = new Set<string>();
  const cancellations = (options?.cancellations ?? []).filter((c): c is Cancellation => {
    const id = isObject(c) ? c.cancellation_id : undefined;
    if (typeof id !== 'string' || !referenced.has(id) || seen.has(id)) return false;
    seen.add(id);
    return true;
  });
  if (cancellations.length > 0) bundle.cancellations = cancellations;
  return bundle;
}

/**
 * Verifies the bundle's cancellations and the records that point at them. Returns the
 * problems and the ids of the cancellations that verified.
 */
async function cancellationProblems(
  bundle: Record<string, unknown>,
  records: unknown[],
  trustedKeys: TrustedKeys,
): Promise<{ problems: RunBundleProblem[]; verified: Map<string, string> }> {
  const problems: RunBundleProblem[] = [];
  const verified = new Map<string, string>(); // cancellation_id -> cancelled key_id
  const list = bundle.cancellations === undefined ? [] : (bundle.cancellations as unknown[]);
  for (const [index, c] of list.entries()) {
    const payload = isObject(c) && isObject(c.payload) ? c.payload : null;
    const kid = payload?.kid;
    const trusted = typeof kid === 'string' && Object.hasOwn(trustedKeys, kid) ? trustedKeys[kid] : undefined;
    if (!payload || trusted === undefined) {
      problems.push({ reason: 'CANCELLATION_INVALID', index, detail: payload ? 'UNKNOWN_KID' : 'MALFORMED_RECORD' });
      continue;
    }
    const cc = c as Record<string, unknown>;
    if (cc.public_key !== undefined && cc.public_key !== trusted) {
      problems.push({ reason: 'CANCELLATION_INVALID', index, detail: 'KEY_MISMATCH' });
      continue;
    }
    // The id must be present here: it is what the records point at.
    if (typeof cc.cancellation_id !== 'string') {
      problems.push({ reason: 'CANCELLATION_INVALID', index, detail: 'ID_MISMATCH' });
      continue;
    }
    const check = await verifyCancellationLocally({ ...cc, public_key: trusted }, { trustedPublicKey: trusted });
    if (!check.valid) {
      problems.push({ reason: 'CANCELLATION_INVALID', index, detail: check.reason });
      continue;
    }
    verified.set(cc.cancellation_id, payload.key_id as string);
  }
  for (const [index, record] of records.entries()) {
    const p = isObject(record) && isObject(record.payload) ? record.payload : null;
    const id = p?.cancellation_id;
    if (typeof id !== 'string' || !verified.has(id)) continue;
    const cancelled = verified.get(id);
    if (p!.key_id !== cancelled && p!.ancestor_key_id !== cancelled) {
      problems.push({ reason: 'CANCELLATION_MISMATCH', index });
    }
  }
  return { problems, verified };
}

/**
 * Verifies a run bundle offline. Every record must verify against the trusted key for
 * its `kid` (a record that embeds a different key is rejected), carry the bundle's
 * session, key, owner, card fingerprint and scope, and the records must carry exactly
 * the numbers 1, 2, ..., n in that order. Reports every problem found. Never throws.
 */
export async function verifyRunBundle(bundle: unknown, trustedKeys: TrustedKeys): Promise<RunBundleResult> {
  if (!isObject(bundle) || bundle.format !== RUN_BUNDLE_FORMAT || !Array.isArray(bundle.records)) {
    return { valid: false, problems: [{ reason: 'MALFORMED_BUNDLE' }] };
  }
  if (bundle.version !== RUN_BUNDLE_VERSION) {
    return { valid: false, problems: [{ reason: 'UNSUPPORTED_BUNDLE_VERSION' }] };
  }
  const records: unknown[] = bundle.records;
  if (records.length === 0) return { valid: false, problems: [{ reason: 'EMPTY' }] };
  if (bundle.cancellations !== undefined && !Array.isArray(bundle.cancellations)) {
    return { valid: false, problems: [{ reason: 'MALFORMED_BUNDLE' }] };
  }

  const problems: RunBundleProblem[] = [];
  const seqs: Array<number | null> = [];
  for (const [index, record] of records.entries()) {
    seqs.push(null);
    const payload = isObject(record) && isObject(record.payload) ? record.payload : null;
    const kid = payload?.kid;
    const trusted = typeof kid === 'string' && Object.hasOwn(trustedKeys, kid) ? trustedKeys[kid] : undefined;
    if (!payload || trusted === undefined) {
      problems.push({ reason: 'RECORD_INVALID', index, detail: payload ? 'UNKNOWN_KID' : 'MALFORMED_RECORD' });
      continue;
    }
    // A record that embeds a key must embed the trusted one; then check with the trusted key.
    const r = record as Record<string, unknown>;
    if (r.public_key !== undefined && r.public_key !== trusted) {
      problems.push({ reason: 'RECORD_INVALID', index, detail: 'KEY_MISMATCH' });
      continue;
    }
    const check = await verifyRecordLocally({ ...r, public_key: trusted }, { trustedPublicKey: trusted });
    if (!check.valid) {
      problems.push({ reason: 'RECORD_INVALID', index, detail: check.reason });
      continue;
    }
    // A record made before version 3 has no number and no session: that is its only problem here.
    if (!('seq' in payload)) {
      problems.push({ reason: 'NO_SEQUENCE', index });
      continue;
    }
    for (const field of HEADER_FIELDS) {
      if (payload[field] !== bundle[field]) problems.push({ reason: 'HEADER_MISMATCH', index, field });
    }
    for (const field of OPTIONAL_HEADER_FIELDS) {
      if (payload[field] !== bundle[field]) problems.push({ reason: 'HEADER_MISMATCH', index, field });
    }
    if (typeof payload.seq === 'number' && payload.seq > 0) seqs[index] = payload.seq;
    else problems.push({ reason: 'NO_SEQUENCE', index });
  }

  problems.push(...sequenceProblems(seqs));
  const cancellationCheck = await cancellationProblems(bundle, records, trustedKeys);
  problems.push(...cancellationCheck.problems);
  if (problems.length > 0) return { valid: false, problems };

  const payloads = (records as ActionRecord[]).map((r) => r.payload);
  const referenced = payloads.map((p) => p.cancellation_id).filter((id): id is string => typeof id === 'string');
  return {
    valid: true,
    summary: {
      keyId: bundle.key_id as string,
      sessionRef: bundle.session_ref as string,
      owner: bundle.owner as string | null,
      cardFingerprint: bundle.card_fingerprint as string | null,
      scope: bundle.scope as string,
      ...(typeof bundle.skill === 'string' ? { skill: bundle.skill } : {}),
      count: payloads.length,
      allowed: payloads.filter((p) => p.outcome !== 'REFUSED').length,
      refused: payloads.filter((p) => p.outcome === 'REFUSED').length,
      firstTs: Math.min(...payloads.map((p) => p.ts)),
      lastTs: Math.max(...payloads.map((p) => p.ts)),
      cancellations: cancellationCheck.verified.size,
      unresolvedCancellations: [...new Set(referenced.filter((id) => !cancellationCheck.verified.has(id)))],
    },
  };
}

/**
 * Order and completeness. The numbers present must be exactly 1..max, each once, in
 * ascending order in the file. Records without a number are reported elsewhere.
 */
function sequenceProblems(seqs: Array<number | null>): RunBundleProblem[] {
  const problems: RunBundleProblem[] = [];
  const present = seqs.filter((s): s is number => s !== null);
  if (present.length === 0) return problems;
  const seen = new Set<number>();
  for (const s of present) {
    if (seen.has(s)) problems.push({ reason: 'DUPLICATE_SEQ', seq: s });
    seen.add(s);
  }
  // Walk the gaps between the sorted numbers, not 1..max: a forged huge `seq` must not
  // make the verifier loop. At most MAX_MISSING_LISTED missing numbers are listed.
  const missing: number[] = [];
  let expected = 1;
  for (const s of [...seen].sort((a, b) => a - b)) {
    for (let n = expected; n < s && missing.length < MAX_MISSING_LISTED; n++) missing.push(n);
    if (missing.length >= MAX_MISSING_LISTED) break;
    expected = s + 1;
  }
  if (missing.length > 0) problems.push({ reason: 'SEQUENCE_GAP', missing });
  let previous = 0;
  for (const [index, s] of seqs.entries()) {
    if (s === null) continue;
    if (s <= previous) {
      problems.push({ reason: 'OUT_OF_ORDER', index });
      break;
    }
    previous = s;
  }
  return problems;
}
