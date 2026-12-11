// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Signed action records: one per gateway decision, for allowed and refused requests.
 *
 * A record says what one key did, signed with the same Ed25519 key as denial proofs
 * (DENIAL_SIGNING_KEY) and checked with the same public key. It is returned in the
 * `record` field of the tool result, next to `denial_proof` on refusals.
 *
 * Canonical form: JSON with the keys in sorted order and flat values only (string,
 * integer or null). The signature covers every field present, so a field added in a
 * later version is signed like the rest, and records made before it keep verifying
 * byte for byte. A verifier needs no field list to check the signature; it uses the
 * field list only to say whether a record is complete for its version.
 *
 * What a record never carries (F-18): the URL (only its salted hash, the same value
 * the request log stores), bodies, header names or values, the session token, or any
 * part of a flagged secret.
 */

import { signEd25519Message, verifyEd25519Message } from './crypto';
import { SphyrError } from './server-error';
import type { SessionGuardDO } from '../durable-objects/session-guard';

/**
 * Version written by this gateway. Version 2 (key lineage) adds `owner` and
 * `ancestor_key_id`, and fills `card_fingerprint` from the key. Version 3 (run bundles)
 * adds `session_ref`, `seq` and `scope`, so the records of one session can be checked
 * for removal and reordering (see docs/RUN-BUNDLE.md). Version 3 records may also carry
 * the optional fields `cancellation_id` and `skill`; neither is required, so a v3 record
 * without them verifies as before.
 */
export const RECORD_VERSION = 3;

/** Versions this gateway can verify. A later version adds fields; it never removes one. */
export const SUPPORTED_RECORD_VERSIONS: readonly number[] = [1, 2, 3];

/** Fields every version-1 record carries, sorted. */
export const RECORD_V1_FIELDS = [
  'card_fingerprint',
  'key_id',
  'kid',
  'method',
  'outcome',
  'request_id',
  'rule',
  'ts',
  'upstream_status',
  'url_hash',
  'v',
] as const;

/** Fields every version-2 record carries, sorted: version 1's plus owner and ancestor_key_id. */
export const RECORD_V2_FIELDS = [
  'ancestor_key_id',
  'card_fingerprint',
  'key_id',
  'kid',
  'method',
  'outcome',
  'owner',
  'request_id',
  'rule',
  'ts',
  'upstream_status',
  'url_hash',
  'v',
] as const;

/** Fields every version-3 record carries, sorted: version 2's plus session_ref, seq and scope. */
export const RECORD_V3_FIELDS = [
  'ancestor_key_id',
  'card_fingerprint',
  'key_id',
  'kid',
  'method',
  'outcome',
  'owner',
  'request_id',
  'rule',
  'scope',
  'seq',
  'session_ref',
  'ts',
  'upstream_status',
  'url_hash',
  'v',
] as const;

/** Required fields for each supported version. */
const REQUIRED_FIELDS: Readonly<Record<number, readonly string[]>> = {
  1: RECORD_V1_FIELDS,
  2: RECORD_V2_FIELDS,
  3: RECORD_V3_FIELDS,
};

/**
 * v3 `scope`: which requests this session's records cover. `all` when forwarded requests
 * get a record too (RECEIPTS_FOR_ALLOWED = "true"); `refused` when only refusals do.
 */
export type RecordScope = 'all' | 'refused';

export type RecordValue = string | number | null;

export interface ActionRecordPayload {
  /** Record format version. */
  v: number;
  /** Signing key id (same as denial proofs). */
  kid: string;
  /** ALLOWED, DRY_RUN_BLOCKED or INBOUND_QUARANTINED for a forwarded request; REFUSED otherwise. */
  outcome: string;
  /** Error code of the rule that refused the request; null when it was forwarded. */
  rule: string | null;
  /** The API key that made the request (the public half of the credential). */
  key_id: string;
  request_id: string;
  /** Unix seconds. */
  ts: number;
  method: string;
  /** Salted SHA-256 of the URL, identical to request_logs.url_hash. */
  url_hash: string;
  /** Upstream HTTP status, or null when nothing was forwarded. */
  upstream_status: number | null;
  /** Fingerprint of the card the key was issued from (opaque, stored on the key); null when none. */
  card_fingerprint: string | null;
  /** v2: the person or team responsible for the key (own, or the nearest ancestor's); null when none. */
  owner: string | null;
  /** v2: the ancestor key whose state refused the request (a paused parent); null otherwise. */
  ancestor_key_id: string | null;
  /** v3: salted reference to the session (same value as denial_proof.payload.session_id). */
  session_ref: string;
  /**
   * v3: position of this record in its session, 1 for the first record the session produced.
   * Null only when the gateway could not allocate a number (the record still verifies alone).
   */
  seq: number | null;
  /** v3: which requests this session's records cover. */
  scope: RecordScope;
  /**
   * Optional (v3): id of the signed cancellation record (lib/cancellation.ts) behind a
   * refusal of a paused or revoked key, or of a key issued under one. Present only on
   * those refusals; signed like every other field.
   */
  cancellation_id?: string;
  /**
   * Optional (v3): the skill label of the key (migration 0055, lib/skill-label.ts).
   * Present only when the key is a child key with a label; signed like every other field,
   * so a record cannot be moved from one skill to another. Records without it keep
   * verifying unchanged.
   */
  skill?: string;
}

export interface SignedActionRecord {
  payload: ActionRecordPayload;
  sig: string;
  public_key?: string;
  key_url?: string;
}

function isRecordValue(value: unknown): value is RecordValue {
  return value === null || typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value));
}

/**
 * The exact bytes that are signed. Throws on a value that is not a string, safe
 * integer or null, so a nested or non-finite value can never be signed ambiguously.
 */
export function canonicalRecordJson(payload: Record<string, unknown>): string {
  const keys = Object.keys(payload).sort();
  for (const k of keys) {
    if (!isRecordValue(payload[k])) throw new SphyrError('RECORD_FIELD_NOT_FLAT', { field: k });
  }
  return JSON.stringify(payload, keys);
}

export async function signActionRecord(pkcs8Base64: string, payload: ActionRecordPayload): Promise<string> {
  return signEd25519Message(pkcs8Base64, canonicalRecordJson(payload as unknown as Record<string, unknown>));
}

/**
 * True only when the signature matches, the version is supported and every field the
 * version requires is present. Never throws.
 */
export async function verifyActionRecord(spkiBase64: string, sig: string, payload: unknown): Promise<boolean> {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const p = payload as Record<string, unknown>;
  if (typeof p.v !== 'number' || !SUPPORTED_RECORD_VERSIONS.includes(p.v)) return false;
  const required = REQUIRED_FIELDS[p.v];
  if (!required || !required.every((f) => f in p)) return false;
  let message: string;
  try {
    message = canonicalRecordJson(p);
  } catch {
    return false;
  }
  return verifyEd25519Message(spkiBase64, sig, message);
}

/** Idle lifetime of a session's record counter; longer than any session (SESSION_TTL_SEC). */
export const RECORD_SEQ_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * Next record number for a session, from the key's SessionGuardDO shard (the same
 * instance the per-key rate limiter uses). Atomic per shard. Returns null when the
 * Durable Object cannot be reached: the record is then issued with `seq: null`, which
 * verifies on its own but makes any run bundle containing it fail (NO_SEQUENCE).
 */
export async function allocateRecordSeq(
  sessionGuard: DurableObjectNamespace<SessionGuardDO>,
  keyId: string,
  sessionRef: string,
): Promise<number | null> {
  try {
    const stub = sessionGuard.get(sessionGuard.idFromName(keyId));
    const seq = await stub.nextRecordSeq(sessionRef);
    return Number.isSafeInteger(seq) && seq > 0 ? seq : null;
  } catch {
    return null;
  }
}
