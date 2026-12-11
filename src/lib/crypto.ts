// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Uses Web Crypto API — natively available in Cloudflare Workers, no Node.js polyfill needed.

import log from './log';
import type { Env } from '../types';

const enc = new TextEncoder();

// GDPR-safe pseudonymization: domain parameter scopes the hash namespace so
// url hashes and ip hashes don't collide (e.g., `domain='url'` vs `domain='ip'`).
export async function saltedHash(value: string, salt: string, domain: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(`${domain}:${value}:${salt}`));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Signs a payload with HMAC-SHA256. Always performs a fresh importKey — no caching.
 * All callers pass per-request/per-session/per-customer secrets; caching would create
 * an isolate warm/cold timing side-channel.
 */
export async function signHmac(payload: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Constant-time HMAC verification via Web Crypto API. Always performs a fresh importKey —
 * no caching. All callers pass per-request/per-session/per-customer secrets; caching
 * would create an isolate warm/cold timing side-channel.
 *
 * crypto.subtle.verify() provides spec-guaranteed constant-time comparison.
 * The hex pre-filter rejects malformed signatures before touching the crypto API.
 */
export async function verifyHmac(payload: string, signature: string, secret: string): Promise<boolean> {
  // Guard: reject malformed hex before touching subtle.
  if (!signature || !/^[0-9a-f]+$/.test(signature) || signature.length % 2 !== 0) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'verify',
  ]);
  const pairs = signature.match(/.{1,2}/g);
  if (!pairs) return false;
  const bytes = pairs.map((h) => parseInt(h, 16));
  return crypto.subtle.verify('HMAC', key, new Uint8Array(bytes), enc.encode(payload));
}

export const generateId = (): string => crypto.randomUUID();

/**
 * Generates a new per-key HMAC signing secret.
 *
 * Returns 32 cryptographically-random bytes as a 64-character lowercase hex string.
 * This is the credential component stored (encrypted via AES-256-GCM) in
 * console_keys.hmac_secret and returned once to the user as part of
 * `sphyr_v1_{key_id}.{signingSecret}`.
 *
 * Replaces the identically-behaved private helper in console.ts.
 * updates that call site to import from here.
 *
 * Body is intentionally identical to the original — no behavior change, rename only.
 */
export function generateSigningSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// Per-isolate random "unresolvable-secret" dummy (SEC-2026-0630-01).
//
// When getHmacSecret() cannot resolve a key's real secret (missing row, non-enc:
// value, or decrypt failure) it returns THIS value so the caller's verifyHmac()
// still runs — preserving the timing-oracle defense for unknown key_ids — but
// CANNOT succeed, because the value is a cryptographically-random secret an
// attacker cannot guess. This replaces the former `'0'.repeat(64)` constant,
// which was forgeable: HMAC(payload, "0"*64) is computable by anyone, so an
// existing-but-undecryptable key could be authenticated against the constant.
//
// Lazily initialized (NOT a top-level const): Cloudflare Workers throw
// "Disallowed operation called within global scope" for crypto.getRandomValues
// at module-init. getUnresolvableSecret() is only ever called from within
// getHmacSecret() (request scope), so initialization is safe.
let _unresolvableSecret: string | undefined;
export function getUnresolvableSecret(): string {
  if (_unresolvableSecret === undefined) _unresolvableSecret = generateSigningSecret();
  return _unresolvableSecret;
}

export async function sha256(value: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(value));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Derives a stable 128-bit Ghost ID (32 hex chars) for a given key.
 * Used to identify and clear KV counters scoped to that key.
 *
 * Always pass env.LOG_SALT as the salt parameter to stay consistent
 * with the salting convention used throughout the codebase.
 */
export async function getGhostId(keyId: string, salt: string): Promise<string> {
  return (await sha256(`ghost:${keyId}:${salt}`)).slice(0, 32);
}

/**
 * Constant-time string equality check.
 * Prevents timing-oracle attacks on secret comparisons (admin keys, tokens).
 *
 * ASCII constraint: this function is designed and tested for ASCII-only secrets
 * (hex strings, UUIDs, admin keys — all code points <= U+007F). For those inputs
 * charCodeAt() returns a single value per character and the XOR comparison is
 * correct. For Unicode strings containing code points above U+FFFF, JavaScript
 * represents each character as a surrogate pair (two UTF-16 code units), so
 * charCodeAt() compares surrogates rather than code points. This is not currently
 * a concern because no callers pass multi-byte secrets, but if that changes this
 * function must be revisited.
 *
 * Three invariants that make this constant-time:
 *   1. Lengths are XOR-ed into diff before the loop — no early exit on mismatch.
 *   2. The loop iterates exactly b.length (the secret's length) times, regardless
 *      of a's length, so execution time does not vary with the caller's input.
 *   3. Out-of-bounds access is handled with an explicit ternary (not `|| 0`) to
 *      avoid conflating an in-bounds null character (code point 0) with an
 *      out-of-bounds index — both produce 0, but the distinction is semantically
 *      important and the explicit check is unambiguous.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  // Reject empty secrets unconditionally — empty admin keys must never authenticate.
  if (b.length === 0) return false;
  let diff = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) {
    diff |= (i < a.length ? a.charCodeAt(i) : 0) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ─── AES-GCM HMAC Secret Encryption (H-03) ───────────────────────────────────

// Return type pinned to Uint8Array<ArrayBuffer> (not the bare-alias ArrayBufferLike
// default): the bytes feed crypto.subtle BufferSource params, which reject views
// that could be backed by a SharedArrayBuffer under TS 5.7+ DOM libs.
function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function bytesToBase64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

function base64urlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

// ─── Versioned keyring ──────────────────────────────

/**
 * Keyring holding versioned AES-256-GCM key material for HMAC secret encryption.
 *
 * keys: Map of version number → base64-encoded 32-byte key material.
 * currentVersion: the version used for all NEW encryptions (stamped into envelope).
 * current(): convenience accessor — throws if currentVersion key is absent.
 *
 * The HMAC_KEY_V1..V3 typed fields in Env are documentation-only, not a version cap.
 * buildKeyring reads V4, V5, … via computed property access — adding a new version
 * requires only `wrangler secret put HMAC_KEY_V<n>` (no code change, no types.ts edit).
 */
export interface HmacKeyring {
  keys: Map<number, string>;
  currentVersion: number;
  current(): string;
}

/**
 * Canonical keyring-version parser — the SINGLE source of version parsing for both
 * the envelope (`parseEnvelopeVersion`) and HMAC_CURRENT_VERSION (`buildKeyring`,
 * `validatePartialKeyring`). Using one parser everywhere keeps the write version and
 * the compare/count version in lockstep, preserving the collision-free invariant
 * Rejects any non-canonical numeric form — leading zeros, exponents,
 * whitespace, trailing junk — by requiring an exact round-trip (`String(n) === s`).
 * Returns NaN on any invalid input.
 */
export function parseKeyringVersion(versionStr: string): number {
  const n = parseInt(versionStr, 10);
  if (!Number.isInteger(n) || n < 1 || String(n) !== versionStr) return NaN;
  return n;
}

/**
 * Parse a stored HMAC secret envelope into its version and blob components.
 *
 * EXPORTED — Plans 04 and 05 import this to avoid divergent local copies
 *. base64url never contains ':', so the first colon
 * after the 'enc:' prefix unambiguously delimits multi-digit versions (v10, v11, …).
 * This is what makes the retirement-count query collision-free.
 *
 * Formats handled:
 *   enc:<version>:<blob> → { version, blob } (versioned format)
 *   enc:<bare-blob> → { version: 1, blob } (legacy bare format → read as v1)
 *
 * Throws:
 *   'Not an encrypted HMAC secret' — input does not begin with 'enc:'
 *   'Invalid envelope version'     — version field present but not a positive integer
 */
export function parseEnvelopeVersion(stored: string): { version: number; blob: string } {
  if (!stored.startsWith('enc:')) throw new Error('Not an encrypted HMAC secret');
  const rest = stored.slice(4); // strip 'enc:'
  const colonIdx = rest.indexOf(':');
  if (colonIdx === -1) {
    // Legacy bare format — no version field; treat as version 1
    return { version: 1, blob: rest };
  }
  const versionStr = rest.slice(0, colonIdx);
  const version = parseKeyringVersion(versionStr);
  if (!Number.isFinite(version)) {
    throw new Error('Invalid envelope version');
  }
  return { version, blob: rest.slice(colonIdx + 1) };
}

/**
 * Build the HMAC encryption keyring from Workers secrets.
 *
 * DYNAMIC version discovery:
 *   1. Read HMAC_CURRENT_VERSION (parseKeyringVersion, default 1) → currentVersion.
 *   2. For v in 1..currentVersion, read env[`HMAC_KEY_V${v}`] via computed key.
 *      The typed Env fields HMAC_KEY_V1..V3 are documentation-only, not a cap —
 *      rotating past V3 requires only `wrangler secret put HMAC_KEY_V<n>` (no code change).
 *   3. For v===1 only, fall back to env.HMAC_ENCRYPTION_KEY when HMAC_KEY_V1 is absent.
 *      This shim enables the migration window — remove after migration complete.
 *
 * Missing versions are silently skipped here; validateRequiredConfig/validateAdminConfig
 * enforce that every version 1..currentVersion is present at startup (partial-keyring
 * hardening). Logs only key NAMES (never values).
 *
 * ROTATION: Use the `admin_rekey_hmac` MCP tool (admin worker) to re-encrypt all D1 rows
 * to the current version. Follow the mandatory deploy-ordering preamble in
 * runbooks/KEY-ROTATION.md §HMAC_ENCRYPTION_KEY — HMAC_KEY_V<n+1> must be on BOTH workers
 * before flipping HMAC_CURRENT_VERSION, or old isolates cannot parse enc:<n+1>: blobs.
 */
export function buildKeyring(env: Env): HmacKeyring {
  const currentVersion = parseKeyringVersion(env.HMAC_CURRENT_VERSION ?? '1') || 1;
  const keys = new Map<number, string>();
  for (let v = 1; v <= currentVersion; v++) {
    // Computed-key access — V4, V5, … resolve at runtime with NO types.ts edit.
    // The HMAC_KEY_V1..V3 typed fields are documentation-only, not a version cap.
    let keyMaterial = (env[`HMAC_KEY_V${v}` as keyof Env] as string | undefined) ?? '';
    if (!keyMaterial && v === 1) {
      // Migration shim: fall back to legacy HMAC_ENCRYPTION_KEY for V1.
      // Remove after migration is complete (all rows re-keyed to V2+).
      keyMaterial = env.HMAC_ENCRYPTION_KEY ?? '';
    }
    if (keyMaterial) {
      keys.set(v, keyMaterial);
    }
  }
  return {
    keys,
    currentVersion,
    current(): string {
      const k = this.keys.get(this.currentVersion);
      if (!k) throw new Error('Current key version not found in keyring');
      return k;
    },
  };
}

// ─── Versioned encrypt / decrypt ─────────────────────────────────────────────
//
// Stored envelope format (versioned):
//   enc:<version>:<base64url(12-byte-IV || ciphertext || 16-byte-GCM-tag)>
// Legacy bare format (backward compat — bare blobs read as version 1):
//   enc:<base64url(12-byte-IV || ciphertext || 16-byte-GCM-tag)>
//
// The AES-256-GCM primitives are unchanged (NIST SP 800-38D §8.2.1 12-byte IV).
// Only the envelope parser/writer and key-selection path changed.

/**
 * Encrypts a plaintext HMAC secret using the keyring's current key version.
 * Output: enc:<currentVersion>:<base64url(IV || ciphertext || tag)>
 * The version stamp is what makes zero-downtime rotation possible.
 */
export async function encryptHmacSecret(plaintext: string, keyring: HmacKeyring): Promise<string> {
  const encryptionKeyBase64 = keyring.current();
  const keyBytes = base64ToBytes(encryptionKeyBase64);
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  const combined = new Uint8Array(12 + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), 12);
  return `enc:${keyring.currentVersion}:` + bytesToBase64url(combined);
}

/**
 * Decrypts a versioned or legacy-bare HMAC secret envelope.
 *
 * Decrypt path (direct keyring lookup, never trial-decryption):
 *   1. parseEnvelopeVersion → { version, blob }
 *   2. keyring.keys.get(version) → throws 'Key version not found in keyring' if absent.
 *      An unknown version is a hard error — never fall through to another key.
 *   3. AES-GCM decrypt with the looked-up key.
 *
 * Throws on missing enc: prefix, unknown version, or AES-GCM auth-tag failure.
 * Callers on security-critical paths must catch and fail-closed — getHmacSecret()
 * does this by returning the random unresolvable-secret dummy (getUnresolvableSecret),
 * never letting a decrypt failure unblock a request (SEC-2026-0630-01).
 */
export async function decryptHmacSecret(encrypted: string, keyring: HmacKeyring): Promise<string> {
  const { version, blob } = parseEnvelopeVersion(encrypted); // throws if missing enc: prefix
  const encryptionKeyBase64 = keyring.keys.get(version);
  if (!encryptionKeyBase64) throw new Error('Key version not found in keyring');
  const combined = base64urlToBytes(blob);
  // A valid AES-GCM envelope is at minimum a 12-byte IV + 16-byte auth tag (zero-length
  // plaintext). A shorter blob is truncated/corrupt — throw the same catchable Error the
  // fail-closed callers expect (getHmacSecret dummy, device-auth) rather than feeding a
  // malformed IV/ciphertext to crypto.subtle.decrypt.
  if (combined.byteLength < 12 + 16) throw new Error('Malformed HMAC envelope: blob too short');
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const keyBytes = base64ToBytes(encryptionKeyBase64);
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new TextDecoder().decode(plaintext);
}

// ─── Ed25519 Signing ────────────────────────────────────────────────────────

/**
 * Canonical key order for denial proof payloads. The replacer-array form of
 * JSON.stringify ensures byte-for-byte reproducible output regardless of object
 * property insertion order. SORTED_KEYS must be used in both sign and verify paths.
 */
export const SORTED_KEYS = ['block_reason', 'kid', 'request_id', 'session_id', 'timestamp'] as const;

/**
 * Shape of the payload signed into every post-session denial proof.
 *
 * `session_id` is a session reference, not the session token: receipts issued from
 * WP4b on carry `sessionReference(sess_token, LOG_SALT)`, the same value stored as
 * `request_logs.sess_token_hash`. Receipts issued before then carry the raw token.
 * The verifier treats the field as an opaque signed string, so both kinds verify
 * with the same 5-key canonical form.
 */
export interface DenialPayload {
  block_reason: string;
  kid: string;
  request_id: string;
  session_id: string;
  timestamp: number;
}

/** Key id of the denial-signing key: stamped into every receipt and served at
 * /.well-known/sphyr-signing-key.json. Bump on key rotation. */
export const DENIAL_KEY_ID = 'k1';

/**
 * Non-reversible reference to a gateway session, for receipts and logs.
 * Equal to `request_logs.sess_token_hash` for the same session, so a receipt can be
 * matched to its log rows by the operator, but it cannot be used as a credential:
 * every endpoint that takes a session wants the token itself.
 */
export async function sessionReference(sessToken: string, logSalt: string): Promise<string> {
  return saltedHash(sessToken, logSalt, 'sess_token');
}

// Module-level CryptoKey caches for Ed25519 keys.
// importKey() is expensive (~1–4ms); caching eliminates redundant calls on warm isolates.
// Cache key: the base64-encoded key material itself. No usage suffix needed because
// private and public keys are always used for a single operation (sign vs verify).
// Invalidation: not needed — keys rotate via new deploys, which spawn a fresh isolate.
const _ed25519PrivKeyCache = new Map<string, CryptoKey>();
const _ed25519PubKeyCache = new Map<string, CryptoKey>();
// Bound the attacker-reachable pubkey cache: SPKI flows from the body of the
// unauthenticated /v1/verify-denial endpoint, so an unbounded Map could be grown
// toward the isolate memory limit by submitting many distinct valid keys. FIFO-evict
// the oldest entry past the cap. The priv-key cache is keyed by legitimate rotation
// material (not attacker-controlled) and stays unbounded. [SEC-2026-06-20]
const MAX_ED25519_PUBKEY_CACHE = 1024;

async function getOrImportEd25519PrivKey(pkcs8Base64: string): Promise<CryptoKey> {
  const cached = _ed25519PrivKeyCache.get(pkcs8Base64);
  if (cached) return cached;
  const pkcs8Bytes = Uint8Array.from(atob(pkcs8Base64), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', pkcs8Bytes, { name: 'Ed25519' }, false, ['sign']);
  _ed25519PrivKeyCache.set(pkcs8Base64, key);
  return key;
}

/**
 * Imports the Ed25519 SPKI public key. Wraps importKey in try/catch — returns null
 * on malformed SPKI so the caller can return false rather than propagating an exception.
 *  mitigation: verifyEd25519 always returns boolean, never throws.
 */
async function getOrImportEd25519PubKey(spkiBase64: string): Promise<CryptoKey | null> {
  const cached = _ed25519PubKeyCache.get(spkiBase64);
  if (cached) return cached;
  try {
    const spkiBytes = Uint8Array.from(atob(spkiBase64), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, true, ['verify']);
    if (_ed25519PubKeyCache.size >= MAX_ED25519_PUBKEY_CACHE) {
      const oldest = _ed25519PubKeyCache.keys().next().value;
      if (oldest !== undefined) _ed25519PubKeyCache.delete(oldest);
    }
    _ed25519PubKeyCache.set(spkiBase64, key);
    return key;
  } catch {
    return null;
  }
}

/**
 * Signs a denial payload with an Ed25519 private key (PKCS8 base64-encoded).
 * Uses canonical JSON serialization (SORTED_KEYS replacer) for byte-for-byte
 * reproducible output regardless of object construction order.
 *
 * @returns Base64url-encoded Ed25519 signature (86 chars, no padding).
 */
export async function signEd25519(pkcs8Base64: string, payload: DenialPayload): Promise<string> {
  return signEd25519Message(pkcs8Base64, JSON.stringify(payload, [...SORTED_KEYS]));
}

/**
 * Signs an already-canonical message (a string) with the Ed25519 private key.
 * Shared by denial proofs (signEd25519) and action records (src/lib/records.ts),
 * so both use the same key cache and the same signature encoding.
 *
 * @returns Base64url-encoded Ed25519 signature (86 chars, no padding).
 */
export async function signEd25519Message(pkcs8Base64: string, message: string): Promise<string> {
  const key = await getOrImportEd25519PrivKey(pkcs8Base64);
  const sigBuf = await crypto.subtle.sign('Ed25519', key, enc.encode(message));
  // base64url: convert to base64 then swap +/= chars per RFC 4648 §5
  return btoa(String.fromCharCode(...new Uint8Array(sigBuf)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * Verifies an Ed25519 signature over a denial payload.
 * Uses canonical JSON serialization (SORTED_KEYS replacer) — must match signEd25519.
 * Returns false (never throws) for malformed SPKI input, malformed signature, or
 * any crypto error. mitigation.
 *
 * @returns true if sig was produced by signEd25519 over payload with the matching private key.
 */
export async function verifyEd25519(
  spkiBase64: string,
  sigBase64url: string,
  payload: DenialPayload,
): Promise<boolean> {
  return verifyEd25519Message(spkiBase64, sigBase64url, JSON.stringify(payload, [...SORTED_KEYS]));
}

/**
 * Verifies an Ed25519 signature over an already-canonical message. Counterpart of
 * signEd25519Message. Returns false (never throws) on any malformed input.
 */
export async function verifyEd25519Message(
  spkiBase64: string,
  sigBase64url: string,
  message: string,
): Promise<boolean> {
  const key = await getOrImportEd25519PubKey(spkiBase64);
  if (!key) return false;
  try {
    const b64 = sigBase64url.replace(/-/g, '+').replace(/_/g, '/');
    // Pad to length multiple of 4 for atob
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const sigBytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    return await crypto.subtle.verify('Ed25519', key, sigBytes, enc.encode(message));
  } catch {
    return false;
  }
}

// ─── HMAC secret cache ────────────────────────────────────────────────────────
//
// Module-level cache: key_id → decrypted HMAC secret.
// HMAC secrets are immutable per key_id: written once at key creation, never updated.
// "Rotation" means revoking the key and creating a new one with a new key_id.
// No TTL needed — same reasoning as _ed25519PrivKeyCache above.
// Size: one entry per unique key_id seen in this isolate's lifetime. Bounded in
// practice by the number of active API keys whose requests land in this isolate
// before the next cold-start or memory eviction.
// The unresolvable-secret dummy (getUnresolvableSecret(), a per-isolate random
// secret) is never cached, to allow retry on transient D1 failures or
// misconfiguration; callers treat it as an invalid secret (verifyHmac fails closed).
const _hmacSecretCache = new Map<string, string>();

/**
 * Clears the HMAC secret isolate cache.
 * Call in afterEach to prevent cross-test contamination.
 * Never call from production code.
 */
export function _resetHmacSecretCacheForTesting(): void {
  _hmacSecretCache.clear();
}

/**
 * Returns the decrypted HMAC signing secret for a given key_id.
 *
 * Cache hit path: returns the cached plaintext secret, ~0.1ms, no I/O.
 * Cache miss path: reads from D1, decrypts with AES-256-GCM, caches the
 * plaintext result for all subsequent requests in this isolate.
 *
 * Version-agnostic cache: the cache stores plaintext by key_id, not by
 * ciphertext version. Both the old enc:1:<blob> and new enc:2:<blob> for the
 * same key_id decrypt to identical plaintext, so the cached value stays valid
 * across a rotation — NO cache invalidation is needed (Pitfall 5 / invariant).
 * Do NOT add cache invalidation here.
 *
 * Returns the unresolvable-secret dummy (getUnresolvableSecret() — a per-isolate
 * random, unguessable secret; SEC-2026-0630-01) when:
 *   - The D1 row does not exist
 *   - The stored value does not start with 'enc:'
 *   - Decryption fails (wrong key, unknown version, corrupt ciphertext)
 * The dummy is never cached — it allows retry on the next request. Callers run
 * verifyHmac against it (preserving timing-oracle defense) but it CANNOT verify a
 * forged signature, so every unresolvable-secret path fails closed.
 */
export async function getHmacSecret(
  keyId: string,
  db: D1Database,
  keyring: HmacKeyring,
  requestId?: string,
): Promise<string> {
  const cached = _hmacSecretCache.get(keyId);
  if (cached !== undefined) return cached;

  const keyRow = await db
    .prepare('SELECT hmac_secret FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ hmac_secret: string }>();

  const stored = keyRow?.hmac_secret ?? null;
  if (!stored?.startsWith('enc:')) {
    return getUnresolvableSecret(); // unresolvable-secret dummy (random, unguessable) — not cached
  }

  let secret: string;
  try {
    secret = await decryptHmacSecret(stored, keyring);
  } catch {
    log.error('crypto.hmac_secret_cache.decrypt_failed', { key_id: keyId, request_id: requestId });
    return getUnresolvableSecret(); // unresolvable-secret dummy (random, unguessable) — not cached
  }

  _hmacSecretCache.set(keyId, secret);
  return secret;
}
