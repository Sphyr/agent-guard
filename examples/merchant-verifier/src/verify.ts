// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Merchant-side verification of signed agent requests (RFC 9421, Web Bot Auth
 * profile). Written independently of the gateway's signer and using only
 * WebCrypto, so it doubles as an interoperability check: the gateway's tests
 * verify gateway-signed requests with this file.
 *
 * The verifier rebuilds the signature base from the request it actually
 * received. A signature therefore only verifies if the method, host, path,
 * query and body that arrived are the ones that were signed.
 */

export const DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';
export const DIRECTORY_CONTENT_TYPE = 'application/http-message-signatures-directory+json';

export type VerifyFailure =
  | 'unsigned'
  | 'malformed'
  | 'untrusted_agent'
  | 'wrong_tag'
  | 'unsupported_algorithm'
  | 'not_yet_valid'
  | 'expired'
  | 'lifetime_too_long'
  | 'missing_required_component'
  | 'unsupported_component'
  | 'body_not_signed'
  | 'digest_mismatch'
  | 'unknown_key'
  | 'bad_signature'
  | 'replayed';

export type VerifyResult =
  | { ok: true; agent: string; keyId: string; components: string[]; created: number; expires: number }
  | { ok: false; reason: VerifyFailure };

export interface DirectoryKey {
  kty: string;
  crv: string;
  x: string;
}

export interface VerifyOptions {
  /** https origins whose signatures this merchant accepts, e.g. ["https://api.sphyr.io"]. */
  trustedAgents: readonly string[];
  nowSec: number;
  /** Returns the Ed25519 keys published by a trusted agent. */
  fetchKeys: (agentOrigin: string) => Promise<DirectoryKey[]>;
  /** Records a nonce; returns false if it was already seen (a replay). */
  rememberNonce?: (nonce: string, expires: number) => boolean | Promise<boolean>;
  /** Tolerated clock difference for `created`. Default 5 s. */
  clockSkewSec?: number;
  /** Longest accepted `expires - created`. Default 300 s. */
  maxLifetimeSec?: number;
}

interface ParsedSignatureInput {
  label: string;
  /** Component identifiers exactly as received, quotes included. */
  components: string[];
  params: Record<string, string | number>;
  /** Everything after `label=`: used verbatim as the @signature-params value. */
  raw: string;
}

const encoder = new TextEncoder();
const TOKEN = '[a-z*][a-z0-9_.*-]*';
const SIGNATURE_INPUT_RE = new RegExp(`^(${TOKEN})=(\\(([^()]*)\\)((?:;${TOKEN}=(?:"[^"\\\\]*"|-?\\d{1,15}))*))$`);
const COMPONENT_RE = /^"[^"\\\s]+"(?:;[a-z]+)*$/;
const PARAM_RE = new RegExp(`;(${TOKEN})=(?:"([^"\\\\]*)"|(-?\\d{1,15}))`, 'g');
const SIGNATURE_RE = new RegExp(`^(${TOKEN})=:([A-Za-z0-9+/]+={0,2}):$`);
const REQUIRED_COMPONENTS = ['"@method"', '"@authority"', '"@path"', '"@query"', '"signature-agent"'];

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

function toBase64(bytes: ArrayBuffer): string {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Parses a Signature-Input header holding exactly one signature. Returns null if malformed. */
export function parseSignatureInput(header: string): ParsedSignatureInput | null {
  const m = SIGNATURE_INPUT_RE.exec(header.trim());
  if (!m) return null;
  const [, label, raw, inner, paramText] = m as unknown as [string, string, string, string, string];
  const components = inner === '' ? [] : inner.split(' ');
  if (components.length === 0 || !components.every((c) => COMPONENT_RE.test(c))) return null;
  if (new Set(components).size !== components.length) return null;
  const params: Record<string, string | number> = {};
  for (const p of paramText.matchAll(PARAM_RE)) {
    const name = p[1]!;
    if (name in params) return null;
    params[name] = p[2] !== undefined ? p[2] : Number(p[3]);
  }
  return { label, components, params, raw };
}

/** RFC 7638 thumbprint of an Ed25519 JWK. */
export async function thumbprint(key: DirectoryKey): Promise<string> {
  const canonical = `{"crv":"${key.crv}","kty":"${key.kty}","x":"${key.x}"}`;
  return toBase64(await crypto.subtle.digest('SHA-256', encoder.encode(canonical)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function findKey(keys: DirectoryKey[], keyId: string): Promise<CryptoKey | null> {
  for (const key of keys) {
    if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') continue;
    if ((await thumbprint(key)) !== keyId) continue;
    try {
      return await crypto.subtle.importKey(
        'jwk',
        { kty: 'OKP', crv: 'Ed25519', x: key.x },
        { name: 'Ed25519' },
        false,
        ['verify'],
      );
    } catch {
      return null;
    }
  }
  return null;
}

function componentValue(id: string, req: Request, url: URL): string | null {
  switch (id) {
    case '"@method"':
      return req.method.toUpperCase();
    case '"@authority"':
      return url.host;
    case '"@path"':
      return url.pathname;
    case '"@query"':
      return url.search === '' ? '?' : url.search;
    default: {
      // Plain header fields only. Component parameters (;req, ;sf, ;bs, ;key)
      // and other derived components are refused rather than guessed at.
      const name = /^"([a-z0-9-]+)"$/.exec(id)?.[1];
      if (name === undefined) return null;
      const value = req.headers.get(name);
      return value === null ? null : value.trim();
    }
  }
}

function checkTimes(params: ParsedSignatureInput['params'], opts: VerifyOptions): VerifyFailure | null {
  const { created, expires } = params;
  if (typeof created !== 'number' || typeof expires !== 'number') return 'malformed';
  if (created > opts.nowSec + (opts.clockSkewSec ?? 5)) return 'not_yet_valid';
  if (expires <= opts.nowSec) return 'expired';
  if (expires - created > (opts.maxLifetimeSec ?? 300)) return 'lifetime_too_long';
  return null;
}

/**
 * Verifies a signed request.
 *
 * `body` is the request body as text, or null when the request has none. It is
 * passed in rather than read from `req` so the caller keeps control of the
 * stream.
 */
export async function verifyRequest(req: Request, body: string | null, opts: VerifyOptions): Promise<VerifyResult> {
  const fail = (reason: VerifyFailure): VerifyResult => ({ ok: false, reason });
  const agentHeader = req.headers.get('signature-agent');
  const inputHeader = req.headers.get('signature-input');
  const signatureHeader = req.headers.get('signature');
  if (agentHeader === null || inputHeader === null || signatureHeader === null) return fail('unsigned');

  // 1. Parse. Signature-Agent is a structured string: a quoted https origin.
  const agent = /^"(https:\/\/[^"\\\s]+)"$/.exec(agentHeader.trim())?.[1];
  const input = parseSignatureInput(inputHeader);
  const sig = SIGNATURE_RE.exec(signatureHeader.trim());
  if (agent === undefined || input === null || sig === null || sig[1] !== input.label) return fail('malformed');
  const { keyid, nonce, tag, alg } = input.params;
  if (typeof keyid !== 'string' || typeof nonce !== 'string' || nonce === '') return fail('malformed');

  // 2. Trust: only agents this merchant has chosen to accept.
  if (!opts.trustedAgents.includes(agent)) return fail('untrusted_agent');
  if (tag !== 'web-bot-auth') return fail('wrong_tag');
  if (alg !== undefined && alg !== 'ed25519') return fail('unsupported_algorithm');

  // 3. Freshness.
  const timeFailure = checkTimes(input.params, opts);
  if (timeFailure !== null) return fail(timeFailure);

  // 4. Coverage: the signature must bind the whole request, body included.
  if (!REQUIRED_COMPONENTS.every((id) => input.components.includes(id))) return fail('missing_required_component');
  const digestCovered = input.components.includes('"content-digest"');
  if (body !== null && !digestCovered) return fail('body_not_signed');
  if (digestCovered) {
    const expected = `sha-256=:${toBase64(await crypto.subtle.digest('SHA-256', encoder.encode(body ?? '')))}:`;
    if (req.headers.get('content-digest')?.trim() !== expected) return fail('digest_mismatch');
  }

  // 5. Rebuild the signature base from the request as received.
  const url = new URL(req.url);
  const lines: string[] = [];
  for (const id of input.components) {
    const value = componentValue(id, req, url);
    if (value === null) return fail('unsupported_component');
    lines.push(`${id}: ${value}`);
  }
  lines.push(`"@signature-params": ${input.raw}`);

  // 6. Signature, against the key the agent publishes under this keyid.
  const key = await findKey(await opts.fetchKeys(agent), keyid);
  if (key === null) return fail('unknown_key');
  const valid = await crypto.subtle.verify('Ed25519', key, fromBase64(sig[2]!), encoder.encode(lines.join('\n')));
  if (!valid) return fail('bad_signature');

  // 7. Replay. Checked last so unauthenticated requests cannot fill the nonce store.
  if (opts.rememberNonce && !(await opts.rememberNonce(nonce, input.params.expires as number))) return fail('replayed');

  return {
    ok: true,
    agent,
    keyId: keyid,
    components: input.components.map((c) => c.slice(1, -1)),
    created: input.params.created as number,
    expires: input.params.expires as number,
  };
}

/**
 * Verifies the signature on a key directory response and returns its Ed25519
 * keys, or null if the response is not a correctly signed directory for
 * `authority`. Only keys that carry a valid signature are returned.
 */
export async function verifyDirectoryResponse(
  res: Response,
  authority: string,
  nowSec: number,
): Promise<DirectoryKey[] | null> {
  if (res.status !== 200) return null;
  if (!(res.headers.get('content-type') ?? '').startsWith(DIRECTORY_CONTENT_TYPE)) return null;
  const input = parseSignatureInput(res.headers.get('signature-input') ?? '');
  const sig = SIGNATURE_RE.exec((res.headers.get('signature') ?? '').trim());
  if (input === null || sig === null || sig[1] !== input.label) return null;
  if (input.params.tag !== 'http-message-signatures-directory') return null;
  if (input.components.length !== 1 || input.components[0] !== '"@authority";req') return null;
  const { created, expires, keyid } = input.params;
  if (typeof created !== 'number' || typeof expires !== 'number' || typeof keyid !== 'string') return null;
  if (created > nowSec + 5 || expires <= nowSec) return null;

  let keys: DirectoryKey[];
  try {
    const doc = (await res.json()) as { keys?: unknown };
    if (!Array.isArray(doc.keys)) return null;
    keys = doc.keys as DirectoryKey[];
  } catch {
    return null;
  }
  const key = await findKey(keys, keyid);
  if (key === null) return null;
  const base = `"@authority";req: ${authority}\n"@signature-params": ${input.raw}`;
  const valid = await crypto.subtle.verify('Ed25519', key, fromBase64(sig[2]!), encoder.encode(base));
  if (!valid) return null;
  const signed: DirectoryKey[] = [];
  for (const k of keys) {
    if (k.kty === 'OKP' && k.crv === 'Ed25519' && (await thumbprint(k)) === keyid) signed.push(k);
  }
  return signed;
}
