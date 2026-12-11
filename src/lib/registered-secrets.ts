// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Registered secrets: exact values a key must never send out (migration 0052).
 *
 * An operator registers a value (an API key, a password, a private key) for a key.
 * The gateway refuses any outbound request that carries it, in the URL, a header,
 * the body or the trace id, as it is or in a common encoding. Exact match, no
 * guessing: unlike the entropy scan it cannot fire on a value nobody registered.
 *
 * THE VALUE IS NEVER STORED. What is stored per value is a salt and, for each
 * encoded form of the value (a "variant"), a fingerprint:
 *   - h: the first 16 bytes of HMAC-SHA256(K, salt || variant), hex. K is derived
 *        from LOG_SALT, so a reader of the database cannot test guesses offline,
 *        and the per-value salt keeps equal values on two keys from looking equal;
 *   - a: a keyed 30-bit rolling hash of the variant's first ANCHOR_WIDTH characters
 *        (the candidate filter; it is not a prefix of the value, F-18);
 *   - l: the variant's length, e: its encoding.
 *
 * Variants: the raw value; hex of its UTF-8 bytes in lower and upper case; base64
 * and base64url of its UTF-8 bytes at each of the three byte alignments (the whole
 * 3-byte groups inside the value), so the value is found base64-encoded on its own
 * or inside a larger base64 blob. Percent-encoding is handled on the request side:
 * a field holding '%' is scanned again percent-decoded.
 *
 * Matching: one rolling-hash pass per field, whatever the number of values; only a
 * position whose anchor is known is HMAC'd and compared. Cost O(request bytes).
 *
 * Not covered: a value split across fields, double encodings, base32, JSON escapes,
 * line-wrapped base64, case changes, and values shorter than the minimum length.
 */

export const REGISTERED_SECRET_MIN_LENGTH = 12;
export const REGISTERED_SECRET_MAX_LENGTH = 4096;
export const REGISTERED_SECRET_LABEL_MAX_LENGTH = 100;
/** Per key. A session carries its own key's plus every ancestor's (at most 9 keys). */
export const REGISTERED_SECRETS_MAX_PER_KEY = 16;
export const REGISTERED_SECRETS_MAX_PER_SESSION = 144;
/** HMAC checks one request may cost before it is refused (fail closed). */
export const REGISTERED_SECRET_MAX_VERIFICATIONS = 64;

/** Characters hashed into the anchor. Every variant of a value of minimum length is at least this long. */
const ANCHOR_WIDTH = 12;
const ROLL_MOD = 1_000_000_007;
// The base stays below 2^20 so h * base (h < 2^30) stays below 2^53: exact in float math.
const ROLL_BASE_MIN = 256;
const ROLL_BASE_SPAN = (1 << 20) - ROLL_BASE_MIN;
const KEY_LABEL = 'sphyr/registered-secret/v1';
const TAG_BYTES = 16;

export type SecretEncoding = 'raw' | 'hex' | 'HEX' | 'base64' | 'base64url';
export const SECRET_ENCODINGS: readonly SecretEncoding[] = ['raw', 'hex', 'HEX', 'base64', 'base64url'];

export interface SecretFingerprint {
  /** Encoding of this variant. */
  e: SecretEncoding;
  /** Length of the variant, in UTF-16 units. */
  l: number;
  /** Keyed rolling hash of the variant's first ANCHOR_WIDTH units. */
  a: number;
  /** Truncated keyed, salted HMAC of the variant, hex. */
  h: string;
}

/** Stored in registered_secrets.match_data. */
export interface SecretMatchData {
  v: 1;
  /** Length of the value in characters (metadata, not secret material). */
  n: number;
  salt: string;
  f: SecretFingerprint[];
}

/** One registered value as the session carries it (no label, no value). */
export interface SessionSecret {
  id: string;
  /** The key the value was registered on: the session's own key or an ancestor. */
  key_id: string;
  salt: string;
  f: SecretFingerprint[];
}

export type SecretMatch =
  | { kind: 'match'; id: string; key_id: string; field: string; encoding: SecretEncoding; decoded: boolean }
  | { kind: 'verify_limit' };

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

interface MatchKey {
  hmacKey: CryptoKey;
  base: number;
}

// One derivation per isolate per LOG_SALT value (LOG_SALT does not change at runtime).
const keyCache = new Map<string, Promise<MatchKey>>();

async function hmacRaw(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  // Copy into a fresh ArrayBuffer-backed view: WebCrypto's BufferSource type rejects ArrayBufferLike.
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new Uint8Array(data)));
}

async function importHmacKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', new Uint8Array(raw), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

/** Derives K and the rolling-hash base from LOG_SALT. */
export function deriveMatchKey(logSalt: string): Promise<MatchKey> {
  let cached = keyCache.get(logSalt);
  if (!cached) {
    cached = (async () => {
      const root = await importHmacKey(encoder.encode(logSalt));
      const k = await hmacRaw(root, encoder.encode(KEY_LABEL));
      const hmacKey = await importHmacKey(k);
      const b = await hmacRaw(hmacKey, encoder.encode('anchor-base'));
      const n = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
      return { hmacKey, base: ROLL_BASE_MIN + (n % ROLL_BASE_SPAN) };
    })();
    keyCache.set(logSalt, cached);
    // A failed derivation must not stay cached.
    cached.catch(() => keyCache.delete(logSalt));
  }
  return cached;
}

function rollingAnchor(s: string, start: number, base: number): number {
  let h = 0;
  for (let i = start; i < start + ANCHOR_WIDTH; i++) h = (h * base + s.charCodeAt(i)) % ROLL_MOD;
  return h;
}

function powMod(base: number, exp: number): number {
  let r = 1;
  for (let i = 0; i < exp; i++) r = (r * base) % ROLL_MOD;
  return r;
}

async function tag(key: CryptoKey, salt: Uint8Array, variant: string): Promise<string> {
  const v = encoder.encode(variant);
  const msg = new Uint8Array(salt.length + v.length);
  msg.set(salt, 0);
  msg.set(v, salt.length);
  return toHex((await hmacRaw(key, msg)).slice(0, TAG_BYTES));
}

/**
 * The encoded forms of a value that are looked for. Duplicates are dropped (first
 * encoding wins). Every form is at least ANCHOR_WIDTH long for a value of minimum length.
 */
export function secretVariants(value: string): Array<{ e: SecretEncoding; s: string }> {
  const bytes = encoder.encode(value);
  const hex = toHex(bytes);
  const out: Array<{ e: SecretEncoding; s: string }> = [
    { e: 'raw', s: value },
    { e: 'hex', s: hex },
    { e: 'HEX', s: hex.toUpperCase() },
  ];
  // For each alignment, the base64 of the whole 3-byte groups that lie inside the
  // value. That string appears whenever the value is base64-encoded at that offset,
  // alone or inside a larger blob, padded or not.
  for (let start = 0; start < 3; start++) {
    const groups = Math.floor((bytes.length - start) / 3);
    if (groups < 1) continue;
    const b64 = bytesToBase64(bytes.subarray(start, start + groups * 3));
    out.push({ e: 'base64', s: b64 });
    out.push({ e: 'base64url', s: b64.replace(/\+/g, '-').replace(/\//g, '_') });
  }
  const seen = new Set<string>();
  return out.filter((v) => {
    if (v.s.length < ANCHOR_WIDTH || seen.has(v.s)) return false;
    seen.add(v.s);
    return true;
  });
}

/** Why a value or label cannot be registered, or null when both are acceptable. */
export function registrationProblem(value: unknown, label: unknown): string | null {
  if (typeof value !== 'string') return 'value must be a string';
  if (value.length < REGISTERED_SECRET_MIN_LENGTH || value.length > REGISTERED_SECRET_MAX_LENGTH) {
    return `value must be ${REGISTERED_SECRET_MIN_LENGTH} to ${REGISTERED_SECRET_MAX_LENGTH} characters`;
  }
  if (value.trim() !== value) return 'value must not start or end with whitespace';
  if (typeof label !== 'string' || label.trim().length === 0 || label.length > REGISTERED_SECRET_LABEL_MAX_LENGTH) {
    return `label must be 1 to ${REGISTERED_SECRET_LABEL_MAX_LENGTH} characters`;
  }
  // The label is stored and returned in plain text: it must not carry the value.
  if (label.includes(value) || (label.length >= REGISTERED_SECRET_MIN_LENGTH && value.includes(label))) {
    return 'label must not contain the value or a part of it';
  }
  return null;
}

/** Builds the stored fingerprints of a value. The value itself is not kept. */
export async function fingerprintSecret(value: string, logSalt: string): Promise<SecretMatchData> {
  const { hmacKey, base } = await deriveMatchKey(logSalt);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const f: SecretFingerprint[] = [];
  for (const v of secretVariants(value)) {
    f.push({ e: v.e, l: v.s.length, a: rollingAnchor(v.s, 0, base), h: await tag(hmacKey, salt, v.s) });
  }
  return { v: 1, n: value.length, salt: toHex(salt), f };
}

const SALT_RE = /^[0-9a-f]{32}$/;
const TAG_RE = /^[0-9a-f]{32}$/;
const MAX_VARIANT_LENGTH = REGISTERED_SECRET_MAX_LENGTH * 8; // hex of 4 UTF-8 bytes per char

export function isValidFingerprint(x: unknown): x is SecretFingerprint {
  if (typeof x !== 'object' || x === null) return false;
  const f = x as Record<string, unknown>;
  return (
    SECRET_ENCODINGS.includes(f.e as SecretEncoding) &&
    Number.isInteger(f.l) &&
    (f.l as number) >= ANCHOR_WIDTH &&
    (f.l as number) <= MAX_VARIANT_LENGTH &&
    Number.isInteger(f.a) &&
    (f.a as number) >= 0 &&
    (f.a as number) < ROLL_MOD &&
    typeof f.h === 'string' &&
    TAG_RE.test(f.h)
  );
}

/** Parses registered_secrets.match_data. null = unreadable (callers fail closed). */
export function parseMatchData(stored: string): SecretMatchData | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stored);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null) return null;
  const m = parsed as Record<string, unknown>;
  if (m.v !== 1 || !Number.isInteger(m.n) || typeof m.salt !== 'string' || !SALT_RE.test(m.salt)) return null;
  if (!Array.isArray(m.f) || m.f.length === 0 || m.f.length > 16 || !m.f.every(isValidFingerprint)) return null;
  return { v: 1, n: m.n as number, salt: m.salt, f: m.f };
}

/** Decodes every run of %XX escapes: as UTF-8 when valid, byte by byte otherwise. */
export function percentDecode(s: string): string {
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    }
  });
}

interface Candidate {
  secret: SessionSecret;
  salt: Uint8Array;
  fp: SecretFingerprint;
}

/**
 * Looks for any registered value in the given fields (name → text). Fields are
 * scanned in order, each as given and then percent-decoded when it holds '%'.
 * Returns the first match, a verify_limit refusal, or null when nothing matches.
 */
export async function findRegisteredSecret(
  fields: ReadonlyArray<readonly [string, string]>,
  secrets: readonly SessionSecret[],
  logSalt: string,
): Promise<SecretMatch | null> {
  if (secrets.length === 0) return null;
  const { hmacKey, base } = await deriveMatchKey(logSalt);
  const index = new Map<number, Candidate[]>();
  for (const secret of secrets) {
    const salt = fromHex(secret.salt);
    for (const fp of secret.f) {
      const list = index.get(fp.a);
      if (list) list.push({ secret, salt, fp });
      else index.set(fp.a, [{ secret, salt, fp }]);
    }
  }
  const dropFactor = powMod(base, ANCHOR_WIDTH - 1);
  let verifications = 0;

  for (const [field, value] of fields) {
    const forms: Array<[string, boolean]> = [[value, false]];
    if (value.includes('%')) {
      const decoded = percentDecode(value);
      if (decoded !== value) forms.push([decoded, true]);
    }
    for (const [text, decoded] of forms) {
      if (text.length < ANCHOR_WIDTH) continue;
      let h = rollingAnchor(text, 0, base);
      for (let pos = 0; ; pos++) {
        const candidates = index.get(h);
        if (candidates) {
          for (const c of candidates) {
            if (pos + c.fp.l > text.length) continue;
            if (++verifications > REGISTERED_SECRET_MAX_VERIFICATIONS) return { kind: 'verify_limit' };
            if ((await tag(hmacKey, c.salt, text.slice(pos, pos + c.fp.l))) === c.fp.h) {
              return {
                kind: 'match',
                id: c.secret.id,
                key_id: c.secret.key_id,
                field,
                encoding: c.fp.e,
                decoded,
              };
            }
          }
        }
        const next = pos + ANCHOR_WIDTH;
        if (next >= text.length) break;
        const out = (text.charCodeAt(pos) * dropFactor) % ROLL_MOD;
        h = (((h - out + ROLL_MOD) % ROLL_MOD) * base + text.charCodeAt(next)) % ROLL_MOD;
      }
    }
  }
  return null;
}

// ─── Storage (registered_secrets, migration 0052) ─────────────────────────────

export interface RegisteredSecretRow {
  id: string;
  key_id: string;
  label: string;
  length: number;
  encodings: SecretEncoding[];
  created_at: number;
}

// Letters only: log rationales pass through scrubPii, whose phone and address
// patterns would mangle an id with runs of digits.
const ID_ALPHABET = 'abcdefghijklmnopqrstuvwxyz';

/** New id: "rs_" and 20 random lower-case letters (94 bits). Not derived from the value. */
export function newRegisteredSecretId(): string {
  let out = 'rs_';
  while (out.length < 23) {
    for (const b of crypto.getRandomValues(new Uint8Array(32))) {
      // 234 = 9 * 26: rejecting larger bytes keeps the letters uniform.
      if (b < 234 && out.length < 23) out += ID_ALPHABET[b % 26];
    }
  }
  return out;
}

export async function countRegisteredSecrets(db: D1Database, keyId: string): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM registered_secrets WHERE key_id = ?')
    .bind(keyId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

export async function insertRegisteredSecret(
  db: D1Database,
  row: { id: string; key_id: string; label: string; match_data: SecretMatchData; created_at: number },
): Promise<void> {
  await db
    .prepare('INSERT INTO registered_secrets (id, key_id, label, match_data, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(row.id, row.key_id, row.label, JSON.stringify(row.match_data), row.created_at)
    .run();
}

/** Deletes one value of one key. True when a row was removed. */
export async function deleteRegisteredSecret(db: D1Database, keyId: string, id: string): Promise<boolean> {
  const res = await db.prepare('DELETE FROM registered_secrets WHERE id = ? AND key_id = ?').bind(id, keyId).run();
  return (res.meta?.changes ?? 0) > 0;
}

type StoredRow = { id: string; key_id: string; label: string; match_data: string; created_at: number };

async function rowsFor(db: D1Database, keyIds: readonly string[]): Promise<StoredRow[]> {
  if (keyIds.length === 0) return [];
  const placeholders = keyIds.map(() => '?').join(', ');
  const { results } = await db
    .prepare(
      `SELECT id, key_id, label, match_data, created_at FROM registered_secrets
        WHERE key_id IN (${placeholders}) ORDER BY created_at, id`,
    )
    .bind(...keyIds)
    .all<StoredRow>();
  // Nearest key first (own, then parent, ...), so listings read in chain order.
  const order = new Map(keyIds.map((k, i) => [k, i]));
  return [...(results ?? [])].sort((a, b) => order.get(a.key_id)! - order.get(b.key_id)!);
}

/** Listing for the admin route: labels and metadata, never fingerprints or values. */
export async function listRegisteredSecrets(db: D1Database, keyIds: readonly string[]): Promise<RegisteredSecretRow[]> {
  return (await rowsFor(db, keyIds)).map((r) => {
    const m = parseMatchData(r.match_data);
    return {
      id: r.id,
      key_id: r.key_id,
      label: r.label,
      length: m?.n ?? -1,
      encodings: m ? [...new Set(m.f.map((f) => f.e))] : [],
      created_at: r.created_at,
    };
  });
}

/**
 * What a session snapshots: the fingerprints of every value registered on the key
 * or an ancestor. Fails closed: an unreadable row, or more values than a session
 * may carry, refuses (the caller refuses the session).
 */
export async function loadSessionSecrets(
  db: D1Database,
  keyIds: readonly string[],
): Promise<{ ok: true; secrets: SessionSecret[] } | { ok: false; reason: 'unreadable' | 'too_many'; id?: string }> {
  const rows = await rowsFor(db, keyIds);
  if (rows.length > REGISTERED_SECRETS_MAX_PER_SESSION) return { ok: false, reason: 'too_many' };
  const secrets: SessionSecret[] = [];
  for (const r of rows) {
    const m = parseMatchData(r.match_data);
    if (!m) return { ok: false, reason: 'unreadable', id: r.id };
    secrets.push({ id: r.id, key_id: r.key_id, salt: m.salt, f: m.f });
  }
  return { ok: true, secrets };
}
