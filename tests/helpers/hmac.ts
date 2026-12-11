import { sha256, signHmac } from '../../src/lib/crypto';

/**
 * Builds an HMAC-SHA256 signature using byte-length-prefixed header canonicalization.
 *
 * Format per header entry: "{byteLen(key)}:{lower(key)}:{byteLen(value)}:{value}"
 * Entries are concatenated with no separator; byte lengths use UTF-8 encoding.
 *
 * @param nonce - Session nonce from audit_sess. Pass TEST_NONCE in tests.
 * @param ts    - Unix timestamp in seconds at signing time. Defaults to now.
 */
export async function buildSig(
  url: string,
  mthd: string,
  body: string | undefined,
  headers: Record<string, string> | undefined,
  secret: string,
  nonce = '',
  ts = Math.floor(Date.now() / 1000),
  cat = '',
  trace_id = '',
): Promise<string> {
  const bodyHash = await sha256(body ?? '');

  let headersHash = await sha256('');
  if (headers && Object.keys(headers).length > 0) {
    const encoder = new TextEncoder();
    // Deterministic lexicographic sort — avoids localeCompare which produced different
    // orderings in V8 (Workers) vs Node.js, causing HMAC mismatches.
    const sorted = Object.keys(headers).sort((a, b) => {
      const aLower = a.toLowerCase();
      const bLower = b.toLowerCase();
      return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
    });
    const canonical = sorted
      .map((k) => {
        const kLen = encoder.encode(k).length;
        const vLen = encoder.encode(headers[k]).length;
        return `${kLen}:${k.toLowerCase()}:${vLen}:${headers[k]}`;
      })
      .join('');
    headersHash = await sha256(canonical);
  }

  // v2 canonical encoding — must mirror the server verifier (02-hmac.ts) and the
  // SDK signers byte-for-byte: length-prefix every top-level field, leading
  // `sphyr-net-v2:` domain tag. mthd is passed pre-uppercased by callers (matching
  // the server, which relies on the zod enum rather than re-uppercasing).
  const enc = new TextEncoder();
  const lp = (f: string): string => `${enc.encode(f).length}:${f}`;
  const payload =
    'sphyr-net-v2:' +
    lp(nonce) +
    lp(String(ts)) +
    lp(url) +
    lp(mthd) +
    lp(bodyHash) +
    lp(headersHash) +
    lp(cat) +
    lp(trace_id ?? '');
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Builds a handshake HMAC-SHA256 signature for the AUTH-08 credential handshake.
 *
 * Payload: `${key_id}:${agent_id}:${ts}:${client_nonce}` (colon-joined, no body/headers hashing).
 * Used by audit_sess tests to sign handshake arguments before passing them to the tool.
 *
 * @param key_id         - The public key identifier
 * @param agent_id       - The per-process agent identifier
 * @param ts             - Unix timestamp in seconds (as string)
 * @param client_nonce   - UUIDv4 nonce (prevents replay)
 * @param signing_secret - 64-char lowercase hex secret (from sphyr_v1_... credential)
 */
export async function buildHandshakeSig(
  key_id: string,
  agent_id: string,
  ts: string,
  client_nonce: string,
  signing_secret: string,
): Promise<string> {
  const payload = `${key_id}:${agent_id}:${ts}:${client_nonce}`;
  return signHmac(payload, signing_secret);
}
