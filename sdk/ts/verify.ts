// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// offline verification of denial receipts using the embedded
// public_key. No network call, no Sphyr dependency, no exceptions thrown.

import type { ActionRecord, Cancellation, DenialProof } from './errors.js';

/**
 * Canonical key order — MUST match SORTED_KEYS in src/lib/crypto.ts on the
 * gateway. Any drift here silently breaks verification of every receipt.
 * The signed bytes are JSON.stringify(payload, [...SORTED_KEYS]).
 */
const SORTED_KEYS = ['block_reason', 'kid', 'request_id', 'session_id', 'timestamp'] as const;

type ImportedKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

/**
 * Result shape:
 *   { valid: true }
 *   { valid: false; reason: '...' }
 *
 * The success case carries NO `reason` field — reason is only meaningful when
 * verification fails. The Python SDK matches this shape (reason: Optional[str],
 * None on success) so SDK consumers see one canonical mental model.
 */
export type VerifyResult =
  | { valid: true }
  | {
      valid: false;
      reason: 'MISSING_PUBLIC_KEY' | 'KEY_MISMATCH' | 'MALFORMED_KEY' | 'MALFORMED_SIG' | 'SIGNATURE_MISMATCH';
    };

/**
 * Verifies a denial receipt offline. No network call.
 *
 * Uses Web Crypto Ed25519 — available in Node.js 22+, Cloudflare Workers,
 * and all modern browsers.
 *
 * Always pass `options.trustedPublicKey`: the SPKI base64 key of the gateway you
 * trust (from its /.well-known/sphyr-signing-key.json or your deployment config,
 * fetched once and pinned). Without it, the receipt is checked against the key it
 * carries itself, so `{ valid: true }` only means the receipt is internally
 * consistent: anyone can make such a receipt with their own keypair. With it,
 * receipts signed by any other key fail with KEY_MISMATCH before any crypto runs.
 */
export async function verifyDenialProofLocally(
  proof: DenialProof,
  options?: { trustedPublicKey?: string },
): Promise<VerifyResult> {
  if (!proof.publicKey) {
    return { valid: false, reason: 'MISSING_PUBLIC_KEY' };
  }
  if (options?.trustedPublicKey !== undefined && proof.publicKey !== options.trustedPublicKey) {
    return { valid: false, reason: 'KEY_MISMATCH' };
  }
  // Typed from importKey's own return type rather than a named CryptoKey: this SDK's
  // tsconfig uses lib ES2022 (no DOM/WebWorker), where the global name is not in scope,
  // and the gateway's Workers types (which also compile this file) name it differently.
  let key: ImportedKey;
  try {
    const spkiBytes = Uint8Array.from(atob(proof.publicKey), (c) => c.charCodeAt(0));
    key = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return { valid: false, reason: 'MALFORMED_KEY' };
  }
  let sigBytes: Uint8Array;
  try {
    const b64 = proof.sig.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    sigBytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    return { valid: false, reason: 'MALFORMED_SIG' };
  }
  const canonicalJson = JSON.stringify(proof.payload, [...SORTED_KEYS]);
  const ok = await crypto.subtle.verify('Ed25519', key, sigBytes, new TextEncoder().encode(canonicalJson));
  return ok ? { valid: true } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// ─── Action records ─────────────────────────────────────────────────────────────
//
// An action record is signed with the same Ed25519 key as a denial proof. The signed
// bytes are the payload as JSON with its keys sorted and flat values only (string,
// safe integer or null). Every field present is signed, so a later record version
// can add fields (for example `owner`) and records made earlier still verify.
// MUST match canonicalRecordJson in src/lib/records.ts on the gateway.

/** Record versions this verifier knows. */
const SUPPORTED_RECORD_VERSIONS: readonly number[] = [1, 2, 3];

/** Fields every version-1 record carries. MUST match RECORD_V1_FIELDS on the gateway. */
const RECORD_V1_FIELDS = [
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

/** Fields every version-2 record carries: version 1's plus `owner` and `ancestor_key_id`.
 *  MUST match RECORD_V2_FIELDS on the gateway. */
const RECORD_V2_FIELDS = [...RECORD_V1_FIELDS, 'owner', 'ancestor_key_id'] as const;

/** Fields every version-3 record carries: version 2's plus `session_ref`, `seq` and `scope`.
 *  MUST match RECORD_V3_FIELDS on the gateway. */
const RECORD_V3_FIELDS = [...RECORD_V2_FIELDS, 'session_ref', 'seq', 'scope'] as const;

const REQUIRED_RECORD_FIELDS: Readonly<Record<number, readonly string[]>> = {
  1: RECORD_V1_FIELDS,
  2: RECORD_V2_FIELDS,
  3: RECORD_V3_FIELDS,
};

export type RecordVerifyResult =
  | { valid: true }
  | {
      valid: false;
      reason:
        | 'MALFORMED_RECORD'
        | 'UNSUPPORTED_VERSION'
        | 'MISSING_FIELD'
        | 'MISSING_PUBLIC_KEY'
        | 'KEY_MISMATCH'
        | 'MALFORMED_KEY'
        | 'MALFORMED_SIG'
        | 'SIGNATURE_MISMATCH';
    };

function isFlatValue(value: unknown): boolean {
  return value === null || typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value));
}

/**
 * Verifies an action record (the `record` field of a gateway result) offline.
 * Accepts any value and never throws. Pass `options.trustedPublicKey` (the SPKI
 * base64 key you trust) to reject records signed with any other key.
 */
export async function verifyRecordLocally(
  record: unknown,
  options?: { trustedPublicKey?: string },
): Promise<RecordVerifyResult> {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    return { valid: false, reason: 'MALFORMED_RECORD' };
  }
  const r = record as Record<string, unknown>;
  const payload = r.payload;
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload) || typeof r.sig !== 'string') {
    return { valid: false, reason: 'MALFORMED_RECORD' };
  }
  const p = payload as Record<string, unknown>;
  const keys = Object.keys(p).sort();
  if (!keys.every((k) => isFlatValue(p[k]))) return { valid: false, reason: 'MALFORMED_RECORD' };
  if (typeof p.v !== 'number' || !SUPPORTED_RECORD_VERSIONS.includes(p.v)) {
    return { valid: false, reason: 'UNSUPPORTED_VERSION' };
  }
  const required = REQUIRED_RECORD_FIELDS[p.v] ?? [];
  if (!required.every((f) => f in p)) return { valid: false, reason: 'MISSING_FIELD' };
  return verifyFlatSignature(p, r.sig, r.public_key, options);
}

type SignatureFailure =
  | 'MALFORMED_RECORD'
  | 'MISSING_PUBLIC_KEY'
  | 'KEY_MISMATCH'
  | 'MALFORMED_KEY'
  | 'MALFORMED_SIG'
  | 'SIGNATURE_MISMATCH';

/**
 * The signature check shared by action records and cancellations: every field must be
 * flat, and the Ed25519 signature must cover the payload as JSON with its keys sorted.
 */
async function verifyFlatSignature(
  p: Record<string, unknown>,
  sig: unknown,
  publicKey: unknown,
  options?: { trustedPublicKey?: string },
): Promise<{ valid: true } | { valid: false; reason: SignatureFailure }> {
  const keys = Object.keys(p).sort();
  if (typeof sig !== 'string' || !keys.every((k) => isFlatValue(p[k]))) {
    return { valid: false, reason: 'MALFORMED_RECORD' };
  }
  if (typeof publicKey !== 'string' || publicKey.length === 0) return { valid: false, reason: 'MISSING_PUBLIC_KEY' };
  if (options?.trustedPublicKey !== undefined && publicKey !== options.trustedPublicKey) {
    return { valid: false, reason: 'KEY_MISMATCH' };
  }
  let key: ImportedKey;
  try {
    const spkiBytes = Uint8Array.from(atob(publicKey), (c) => c.charCodeAt(0));
    key = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return { valid: false, reason: 'MALFORMED_KEY' };
  }
  let sigBytes: Uint8Array;
  try {
    const b64 = sig.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    sigBytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    return { valid: false, reason: 'MALFORMED_SIG' };
  }
  const canonicalJson = JSON.stringify(p, keys);
  const ok = await crypto.subtle.verify('Ed25519', key, sigBytes, new TextEncoder().encode(canonicalJson));
  return ok ? { valid: true } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// ─── Cancellation records ──────────────────────────────────────────────────────
//
// Made by the gateway when a key is paused or revoked: the key, every key issued under it
// at that moment (`descendants`, a JSON array of key ids as a string, so the record stays
// flat), the time, the action and the code path that did it. Same key and canonical form
// as action records. The id is "sha256:" + the hex SHA-256 of the canonical payload, and
// refusals of the key (or of a key issued under it) carry it as `cancellation_id`.
// MUST match src/lib/cancellation.ts on the gateway.

const SUPPORTED_CANCELLATION_VERSIONS: readonly number[] = [1];

/** Fields every version-1 cancellation carries. MUST match CANCELLATION_V1_FIELDS on the gateway. */
const CANCELLATION_V1_FIELDS = [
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

export type CancellationVerifyResult =
  | { valid: true; descendants: string[] }
  | {
      valid: false;
      reason:
        | 'MALFORMED_RECORD'
        | 'NOT_A_CANCELLATION'
        | 'UNSUPPORTED_VERSION'
        | 'MISSING_FIELD'
        | 'BAD_DESCENDANTS'
        | 'ID_MISMATCH'
        | 'MISSING_PUBLIC_KEY'
        | 'KEY_MISMATCH'
        | 'MALFORMED_KEY'
        | 'MALFORMED_SIG'
        | 'SIGNATURE_MISMATCH';
    };

/** "sha256:" + hex SHA-256 of a payload's canonical JSON: the id of a cancellation. */
export async function cancellationIdOf(payload: Record<string, unknown>): Promise<string> {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  return `sha256:${Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * Verifies a cancellation record offline: its signature (the same way as an action
 * record), that it is a cancellation, that every field is present, that `descendants`
 * is a list of key ids matching `descendant_count`, and that `cancellation_id` (when
 * the object carries one) is the hash of the payload. Accepts any value; never throws.
 * On success returns the parsed descendant list.
 */
export async function verifyCancellationLocally(
  cancellation: unknown,
  options?: { trustedPublicKey?: string },
): Promise<CancellationVerifyResult> {
  if (cancellation === null || typeof cancellation !== 'object' || Array.isArray(cancellation)) {
    return { valid: false, reason: 'MALFORMED_RECORD' };
  }
  const c = cancellation as Record<string, unknown>;
  const payload = c.payload;
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, reason: 'MALFORMED_RECORD' };
  }
  const p = payload as Record<string, unknown>;
  if (p.type !== 'cancellation') return { valid: false, reason: 'NOT_A_CANCELLATION' };
  if (typeof p.v !== 'number' || !SUPPORTED_CANCELLATION_VERSIONS.includes(p.v)) {
    return { valid: false, reason: 'UNSUPPORTED_VERSION' };
  }
  if (!CANCELLATION_V1_FIELDS.every((f) => f in p)) return { valid: false, reason: 'MISSING_FIELD' };
  let descendants: unknown;
  try {
    descendants = typeof p.descendants === 'string' ? JSON.parse(p.descendants) : null;
  } catch {
    descendants = null;
  }
  if (
    !Array.isArray(descendants) ||
    !descendants.every((k) => typeof k === 'string') ||
    descendants.length !== p.descendant_count
  ) {
    return { valid: false, reason: 'BAD_DESCENDANTS' };
  }
  const signature = await verifyFlatSignature(p, c.sig, c.public_key, options);
  if (!signature.valid) return signature;
  if (c.cancellation_id !== undefined && c.cancellation_id !== (await cancellationIdOf(p))) {
    return { valid: false, reason: 'ID_MISMATCH' };
  }
  return { valid: true, descendants: descendants as string[] };
}

export interface KeyActivity {
  keyId: string;
  /** Records for keyId that verified, oldest first. */
  records: ActionRecord[];
  /** Records for keyId that did not verify, with the reason. */
  rejected: Array<{ record: unknown; reason: string }>;
}

/**
 * Everything one key did, from its records alone: keeps the records whose payload
 * names `keyId`, verifies each, and returns the valid ones oldest first. Records that
 * name another key are ignored; records that name this key and fail are listed in
 * `rejected`, never in `records`.
 */
export async function listKeyActivity(
  records: unknown[],
  keyId: string,
  options?: { trustedPublicKey?: string },
): Promise<KeyActivity> {
  const valid: ActionRecord[] = [];
  const rejected: Array<{ record: unknown; reason: string }> = [];
  for (const record of records) {
    const payload = (record as { payload?: { key_id?: unknown } } | null)?.payload;
    if (!payload || payload.key_id !== keyId) continue;
    const check = await verifyRecordLocally(record, options);
    if (check.valid) valid.push(record as ActionRecord);
    else rejected.push({ record, reason: check.reason });
  }
  valid.sort((a, b) => a.payload.ts - b.payload.ts);
  return { keyId, records: valid, rejected };
}
