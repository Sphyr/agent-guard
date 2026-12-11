// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Proof of cancellation: one signed record each time a key is paused or revoked.
 *
 * The record states the key, every key issued under it at that moment (key lineage,
 * migration 0051, read with loadDescendants), the time, the action (pause or revoke)
 * and which path did it. It is signed with the same Ed25519 key (DENIAL_SIGNING_KEY)
 * and in the same canonical form as action records (lib/records.ts), so the same
 * public key verifies it.
 *
 * Its id is "sha256:" + the hex SHA-256 of the signed bytes, so the id is also the
 * hash of the record. The id is stored on the pause (paused_keys.cancellation_id,
 * migration 0054). Every later refusal of the key, or of a key issued under it, carries
 * the id in its signed action record (`cancellation_id`). A key issued under the
 * cancelled key after the cancellation is not in its list, but is still refused through
 * the ancestor walk, and its refusal carries the ancestor's cancellation id.
 *
 * Fail-open, like denial proofs: the pause is the security action and never waits on,
 * or fails because of, the record. The key is paused first; the record is made after.
 * No signing key, or a failure while signing or storing, means no record (null).
 *
 * What a cancellation never carries (F-18): a session token, a URL, a secret, or the
 * free-text reason an operator typed. `by` is the name of the code path, from a fixed set.
 */

import { sha256, signEd25519Message, verifyEd25519Message } from './crypto';
import { getKeyFlags, pauseKey } from './db/keys';
import { loadDescendants } from './key-lineage';
import { canonicalRecordJson } from './records';
import { isValidSkillLabel } from './skill-label';
import log from './log';
import { SphyrError } from './server-error';

/** The `type` field that tells a cancellation apart from an action record. */
export const CANCELLATION_TYPE = 'cancellation';

/** Version written by this gateway. */
export const CANCELLATION_VERSION = 1;

/** Versions this gateway can verify. */
export const SUPPORTED_CANCELLATION_VERSIONS: readonly number[] = [1];

/** Fields every version-1 cancellation carries, sorted. */
export const CANCELLATION_V1_FIELDS = [
  'action',
  'by',
  'descendant_count',
  'descendants',
  'key_id',
  'kid',
  'ts',
  'type',
  'v',
] as const;

export type CancellationAction = 'pause' | 'revoke';

export interface CancellationPayload {
  /** Always "cancellation". An action record has no `type`, so neither verifies as the other. */
  type: typeof CANCELLATION_TYPE;
  v: number;
  /** Signing key id (same as records and denial proofs). */
  kid: string;
  action: CancellationAction;
  /** The key paused or revoked. */
  key_id: string;
  /**
   * Keys issued under key_id at the time, any depth up to 8, as a JSON array of key ids
   * sorted ascending ("[]" when none). A string so the record stays flat like every
   * other signed record.
   */
  descendants: string;
  /** Length of `descendants`. */
  descendant_count: number;
  /** Unix seconds. */
  ts: number;
  /** Code path that cancelled the key (emergency_stop, console, honeytoken_auto_revoke, ...). */
  by: string;
  /**
   * Optional: the skill label of the cancelled key (migration 0055), present only when it
   * is a child key with a label. Signed and part of the id like every other field;
   * cancellations without it verify unchanged.
   */
  skill?: string;
}

export interface SignedCancellation {
  /** "sha256:" + hex SHA-256 of the canonical payload. */
  cancellation_id: string;
  payload: CancellationPayload;
  sig: string;
  public_key?: string;
  key_url?: string;
}

/** What cancelKey needs from the Worker env. */
export interface CancellationEnv {
  DB: D1Database;
  SESSIONS: KVNamespace;
  DENIAL_SIGNING_KEY?: string;
  DENIAL_PUBLIC_KEY_SPKI?: string;
  DENIAL_KEY_URL?: string;
}

const BY_RE = /^[a-z0-9_]{1,64}$/;

/** `by` from a pausedBy label; anything outside the fixed alphabet is recorded as "other". */
export function cancellationBy(pausedBy: string): string {
  return BY_RE.test(pausedBy) ? pausedBy : 'other';
}

/** The id of a payload: "sha256:" + hex SHA-256 of its canonical JSON. */
export async function cancellationId(payload: CancellationPayload | Record<string, unknown>): Promise<string> {
  return `sha256:${await sha256(canonicalRecordJson(payload as Record<string, unknown>))}`;
}

/** Builds the payload. Pure; descendants are sorted and de-duplicated here. */
export function buildCancellationPayload(args: {
  action: CancellationAction;
  keyId: string;
  descendants: readonly string[];
  nowMs: number;
  pausedBy: string;
  skill?: string | null;
}): CancellationPayload {
  const descendants = [...new Set(args.descendants)].sort();
  const payload: CancellationPayload = {
    type: CANCELLATION_TYPE,
    v: CANCELLATION_VERSION,
    kid: 'k1',
    action: args.action,
    key_id: args.keyId,
    descendants: JSON.stringify(descendants),
    descendant_count: descendants.length,
    ts: Math.floor(args.nowMs / 1000),
    by: cancellationBy(args.pausedBy),
  };
  if (args.skill !== undefined && args.skill !== null) payload.skill = args.skill;
  return payload;
}

/**
 * The skill label a cancellation of this key names: the stored label of a child key, or
 * null (no label, a root key, or a value that is not a valid label). Same rule as audit_sess.
 */
async function cancelledKeySkill(db: D1Database, keyId: string): Promise<string | null> {
  const flags = await getKeyFlags(db, keyId);
  return flags.parent_key_id !== null && isValidSkillLabel(flags.skill) ? flags.skill : null;
}

/** Parsed `descendants`, or null when it is not a JSON array of strings. */
export function parseDescendants(value: unknown): string[] | null {
  if (typeof value !== 'string') return null;
  try {
    const parsed: unknown = JSON.parse(value);
    if (!Array.isArray(parsed) || !parsed.every((k) => typeof k === 'string')) return null;
    return parsed as string[];
  } catch {
    return null;
  }
}

/**
 * True only when the payload is a supported cancellation with every field, a
 * descendant list that parses and matches its count, and a valid signature. Never throws.
 */
export async function verifyCancellation(spkiBase64: string, sig: string, payload: unknown): Promise<boolean> {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const p = payload as Record<string, unknown>;
  if (p.type !== CANCELLATION_TYPE) return false;
  if (typeof p.v !== 'number' || !SUPPORTED_CANCELLATION_VERSIONS.includes(p.v)) return false;
  if (!CANCELLATION_V1_FIELDS.every((f) => f in p)) return false;
  const descendants = parseDescendants(p.descendants);
  if (descendants === null || descendants.length !== p.descendant_count) return false;
  let message: string;
  try {
    message = canonicalRecordJson(p);
  } catch {
    return false;
  }
  return verifyEd25519Message(spkiBase64, sig, message);
}

function withPublicKey(
  c: { cancellation_id: string; payload: CancellationPayload; sig: string },
  env: Pick<CancellationEnv, 'DENIAL_PUBLIC_KEY_SPKI' | 'DENIAL_KEY_URL'>,
): SignedCancellation {
  const out: SignedCancellation = { ...c };
  if (env.DENIAL_PUBLIC_KEY_SPKI) out.public_key = env.DENIAL_PUBLIC_KEY_SPKI;
  if (env.DENIAL_KEY_URL) out.key_url = env.DENIAL_KEY_URL;
  return out;
}

/**
 * Signs and stores a cancellation for a key that is already paused, and points the
 * pause at it. Returns null when there is no signing key. Throws on a D1 or signing
 * error (cancelKey catches it).
 */
export async function issueCancellation(
  env: CancellationEnv,
  args: { keyId: string; action: CancellationAction; pausedBy: string; nowMs?: number },
): Promise<SignedCancellation | null> {
  const signingKey = env.DENIAL_SIGNING_KEY;
  if (!signingKey) return null;
  const nowMs = args.nowMs ?? Date.now();
  const descendants = await loadDescendants(env.DB, args.keyId);
  const payload = buildCancellationPayload({
    action: args.action,
    keyId: args.keyId,
    descendants,
    nowMs,
    pausedBy: args.pausedBy,
    skill: await cancelledKeySkill(env.DB, args.keyId),
  });
  const canonical = canonicalRecordJson(payload as unknown as Record<string, unknown>);
  // Same signer and canonical form as action records (signActionRecord).
  const sig = await signEd25519Message(signingKey, canonical);
  const id = `sha256:${await sha256(canonical)}`;
  await env.DB.batch([
    // The same payload twice in one second is the same record: keep the first.
    env.DB.prepare(
      `INSERT OR IGNORE INTO key_cancellations (cancellation_id, key_id, action, payload, sig, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(id, args.keyId, args.action, canonical, sig, nowMs),
    env.DB.prepare(`UPDATE paused_keys SET cancellation_id = ? WHERE key_id = ? AND status != 'cleared'`).bind(
      id,
      args.keyId,
    ),
  ]);
  return withPublicKey({ cancellation_id: id, payload, sig }, env);
}

/**
 * Pauses (or, for a revoke, suspends) a key and issues its signed cancellation.
 * The pause is written first and is never skipped; an error in the pause propagates
 * exactly as pauseKey's does. The cancellation is fail-open: null on any error.
 */
export async function cancelKey(
  env: CancellationEnv,
  args: { keyId: string; userId: string | null; pausedBy: string; reason: string; action: CancellationAction },
): Promise<SignedCancellation | null> {
  await pauseKey(env.DB, env.SESSIONS, args.keyId, args.userId, args.pausedBy, args.reason);
  try {
    return await issueCancellation(env, { keyId: args.keyId, action: args.action, pausedBy: args.pausedBy });
  } catch (e) {
    log.warn('cancellation.issue_failed', {
      key_id_prefix: args.keyId.slice(0, 12),
      error:
        e instanceof SphyrError
          ? e
          : new SphyrError('CANCELLATION_ISSUE_FAILED', { caught: true, errName: e?.constructor?.name ?? 'Error' }),
    });
    return null;
  }
}

/**
 * Id of the cancellation behind the key's current pause, or null (not paused, paused
 * before migration 0054, or no record was signed). Never throws: a refusal must not
 * fail because its reference cannot be read.
 */
export async function currentCancellationId(db: D1Database, keyId: string): Promise<string | null> {
  try {
    const row = await db
      .prepare(
        `SELECT cancellation_id FROM paused_keys
          WHERE key_id = ? AND status != 'cleared' AND (expires_at IS NULL OR expires_at > ?) LIMIT 1`,
      )
      .bind(keyId, Date.now())
      .first<{ cancellation_id: string | null }>();
    return row?.cancellation_id ?? null;
  } catch {
    return null;
  }
}

type CancellationRow = { cancellation_id: string; payload: string; sig: string };

function fromRow(row: CancellationRow, env: Pick<CancellationEnv, 'DENIAL_PUBLIC_KEY_SPKI' | 'DENIAL_KEY_URL'>) {
  return withPublicKey(
    { cancellation_id: row.cancellation_id, payload: JSON.parse(row.payload) as CancellationPayload, sig: row.sig },
    env,
  );
}

/** One stored cancellation by id, or null. */
export async function getCancellation(
  env: Pick<CancellationEnv, 'DB' | 'DENIAL_PUBLIC_KEY_SPKI' | 'DENIAL_KEY_URL'>,
  id: string,
): Promise<SignedCancellation | null> {
  const row = await env.DB.prepare(
    'SELECT cancellation_id, payload, sig FROM key_cancellations WHERE cancellation_id = ? LIMIT 1',
  )
    .bind(id)
    .first<CancellationRow>();
  return row ? fromRow(row, env) : null;
}

/** The newest cancellations of a key, newest first (at most `limit`). */
export async function listCancellations(
  env: Pick<CancellationEnv, 'DB' | 'DENIAL_PUBLIC_KEY_SPKI' | 'DENIAL_KEY_URL'>,
  keyId: string,
  limit = 20,
): Promise<SignedCancellation[]> {
  const { results } = await env.DB.prepare(
    `SELECT cancellation_id, payload, sig FROM key_cancellations
      WHERE key_id = ? ORDER BY created_at DESC, cancellation_id ASC LIMIT ?`,
  )
    .bind(keyId, limit)
    .all<CancellationRow>();
  return (results ?? []).map((r) => fromRow(r, env));
}
