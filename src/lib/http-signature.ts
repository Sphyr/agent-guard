// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * HTTP Message Signatures (RFC 9421) for requests the gateway forwards, in the
 * Web Bot Auth profile (draft-meunier-web-bot-auth-architecture): Ed25519,
 * `tag="web-bot-auth"`, `keyid` = RFC 7638 JWK thumbprint, and a
 * `Signature-Agent` header pointing at the key directory served from
 * `/.well-known/http-message-signatures-directory`.
 *
 * What a signature tells the destination: this exact request (method, host,
 * path, query and body) left the gateway after passing every policy check for
 * the calling key, within the last minute. It does not identify the customer.
 *
 * Signing is optional. It is on only when both `AGENT_SIGNING_KEY` (secret) and
 * `SIGNATURE_AGENT_URL` (var, https) are set. The public key is derived from
 * the private key, so the two cannot drift apart.
 */

import log from './log';

export const SIGNATURE_DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';
export const SIGNATURE_DIRECTORY_CONTENT_TYPE = 'application/http-message-signatures-directory+json';
export const SIGNATURE_TAG_REQUEST = 'web-bot-auth';
export const SIGNATURE_TAG_DIRECTORY = 'http-message-signatures-directory';
export const SIGNATURE_LABEL = 'sig1';
/** Lifetime of a request signature. Short, because replay protection rests on it. */
export const REQUEST_SIGNATURE_TTL_SEC = 60;
/** Lifetime of the directory response signature; longer than its cache max-age. */
export const DIRECTORY_SIGNATURE_TTL_SEC = 600;
export const DIRECTORY_CACHE_MAX_AGE_SEC = 300;

/** Headers the gateway owns when signing is on. Caller-supplied copies are replaced. */
export const SIGNATURE_HEADER_NAMES = ['signature', 'signature-input', 'signature-agent', 'content-digest'] as const;

export interface PublicJwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
}

export interface SigningIdentity {
  privateKey: CryptoKey;
  publicJwk: PublicJwk;
  /** RFC 7638 thumbprint of `publicJwk`, base64url without padding. */
  keyId: string;
  /** Value of the Signature-Agent header: an https origin, without quotes. */
  agentUrl: string;
}

export interface SignatureParams {
  created: number;
  expires: number;
  keyId: string;
  nonce: string;
  tag: string;
}

interface SigningEnv {
  AGENT_SIGNING_KEY?: string;
  SIGNATURE_AGENT_URL?: string;
}

const encoder = new TextEncoder();

function toBase64(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function toBase64Url(bytes: ArrayBuffer): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** RFC 7638 thumbprint of an Ed25519 public key (members in lexicographic order, no whitespace). */
export async function jwkThumbprint(x: string): Promise<string> {
  const canonical = `{"crv":"Ed25519","kty":"OKP","x":"${x}"}`;
  return toBase64Url(await crypto.subtle.digest('SHA-256', encoder.encode(canonical)));
}

/** RFC 9530 Content-Digest value for a request body, as the bytes fetch() will send. */
export async function contentDigest(body: string): Promise<string> {
  return `sha-256=:${toBase64(await crypto.subtle.digest('SHA-256', encoder.encode(body)))}:`;
}

/**
 * Serialises the signature parameters (RFC 9421 §2.3). The same string is used
 * as the Signature-Input member value and as the `@signature-params` line of
 * the signature base, so the two can never disagree.
 */
export function serializeSignatureParams(componentIds: readonly string[], p: SignatureParams): string {
  return (
    `(${componentIds.join(' ')});created=${p.created};keyid="${p.keyId}";alg="ed25519"` +
    `;expires=${p.expires};nonce="${p.nonce}";tag="${p.tag}"`
  );
}

/** Builds the signature base (RFC 9421 §2.5): one line per component, then `@signature-params`. */
export function buildSignatureBase(
  components: ReadonlyArray<readonly [id: string, value: string]>,
  signatureParams: string,
): string {
  const lines = components.map(([id, value]) => `${id}: ${value}`);
  lines.push(`"@signature-params": ${signatureParams}`);
  return lines.join('\n');
}

function newNonce(): string {
  return toBase64(crypto.getRandomValues(new Uint8Array(32)));
}

function parseAgentUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    // The header names an origin. A path, query or credentials would make the
    // directory location ambiguous for verifiers, so reject rather than trim.
    if (u.protocol !== 'https:' || u.username || u.password || u.pathname !== '/' || u.search || u.hash) return null;
    return u.origin;
  } catch {
    return null;
  }
}

const identityCache = new Map<string, Promise<SigningIdentity | null>>();
let warnedAgentUrl = false;

async function importIdentity(pkcs8Base64: string, agentUrl: string): Promise<SigningIdentity | null> {
  try {
    const pkcs8 = Uint8Array.from(atob(pkcs8Base64), (c) => c.charCodeAt(0));
    // Imported once as extractable only to read the public half, then again as
    // non-extractable for signing; the extractable handle is not kept.
    const exportable = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
    const jwk = (await crypto.subtle.exportKey('jwk', exportable)) as JsonWebKey;
    if (typeof jwk.x !== 'string' || jwk.x.length === 0) return null;
    const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
    return {
      privateKey,
      publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      keyId: await jwkThumbprint(jwk.x),
      agentUrl,
    };
  } catch {
    // Never log key material or the import error text (it can echo input bytes).
    log.error('http_signature.key_import_failed');
    return null;
  }
}

/**
 * Returns the signing identity, or null when signing is not configured or the
 * configuration is unusable. Cached per isolate; a failed import is cached too,
 * so a bad key costs one log line per isolate rather than one per request.
 */
export function getSigningIdentity(env: SigningEnv): Promise<SigningIdentity | null> {
  const key = env.AGENT_SIGNING_KEY;
  const agentUrl = parseAgentUrl(env.SIGNATURE_AGENT_URL);
  if (key && agentUrl === null && !warnedAgentUrl) {
    // A key with no usable agent URL silently disables signing; say so once per isolate.
    warnedAgentUrl = true;
    log.warn('http_signature.agent_url_missing_or_invalid');
  }
  if (!key || agentUrl === null) return Promise.resolve(null);
  const cacheKey = `${agentUrl}\n${key}`;
  let identity = identityCache.get(cacheKey);
  if (identity === undefined) {
    identity = importIdentity(key, agentUrl);
    identityCache.set(cacheKey, identity);
  }
  return identity;
}

async function sign(identity: SigningIdentity, base: string): Promise<string> {
  return toBase64(await crypto.subtle.sign('Ed25519', identity.privateKey, encoder.encode(base)));
}

export interface OutboundRequest {
  method: string;
  url: string;
  /** The body exactly as it will be sent, or undefined when no body is sent. */
  body: string | undefined;
  nowSec: number;
  /** Test seam; production callers omit it and get 32 random bytes. */
  nonce?: string;
}

/**
 * Returns the headers that sign an outbound request: `signature-agent`,
 * `signature-input`, `signature`, and `content-digest` when a body is sent.
 *
 * Covered components: `@method`, `@authority`, `@path`, `@query`,
 * `signature-agent`, and `content-digest` with a body. Covering the path, query
 * and body is what stops a captured signature being replayed onto a different
 * request to the same host inside the validity window.
 */
export async function signOutboundRequest(
  identity: SigningIdentity,
  req: OutboundRequest,
): Promise<Record<string, string>> {
  const u = new URL(req.url);
  const signatureAgent = `"${identity.agentUrl}"`;
  const components: Array<[string, string]> = [
    ['"@method"', req.method.toUpperCase()],
    ['"@authority"', u.host],
    ['"@path"', u.pathname],
    // RFC 9421 §2.2.7: an absent query is the single character "?".
    ['"@query"', u.search === '' ? '?' : u.search],
    ['"signature-agent"', signatureAgent],
  ];
  const headers: Record<string, string> = { 'signature-agent': signatureAgent };
  if (req.body !== undefined) {
    const digest = await contentDigest(req.body);
    components.push(['"content-digest"', digest]);
    headers['content-digest'] = digest;
  }
  const params = serializeSignatureParams(
    components.map(([id]) => id),
    {
      created: req.nowSec,
      expires: req.nowSec + REQUEST_SIGNATURE_TTL_SEC,
      keyId: identity.keyId,
      nonce: req.nonce ?? newNonce(),
      tag: SIGNATURE_TAG_REQUEST,
    },
  );
  headers['signature-input'] = `${SIGNATURE_LABEL}=${params}`;
  headers['signature'] = `${SIGNATURE_LABEL}=:${await sign(identity, buildSignatureBase(components, params))}:`;
  return headers;
}

/**
 * Returns the headers that sign the key directory response, binding it to the
 * host it was requested on (`"@authority";req`) so the directory cannot be
 * mirrored under another name (draft-meunier-http-message-signatures-directory).
 */
export async function signDirectoryResponse(
  identity: SigningIdentity,
  opts: { authority: string; nowSec: number; nonce?: string },
): Promise<Record<string, string>> {
  const components: Array<[string, string]> = [['"@authority";req', opts.authority]];
  const params = serializeSignatureParams(
    components.map(([id]) => id),
    {
      created: opts.nowSec,
      expires: opts.nowSec + DIRECTORY_SIGNATURE_TTL_SEC,
      keyId: identity.keyId,
      nonce: opts.nonce ?? newNonce(),
      tag: SIGNATURE_TAG_DIRECTORY,
    },
  );
  return {
    'signature-input': `${SIGNATURE_LABEL}=${params}`,
    signature: `${SIGNATURE_LABEL}=:${await sign(identity, buildSignatureBase(components, params))}:`,
  };
}

/**
 * Gateway entry point: the signature headers for a forwarded request, or `{}`
 * when signing is off. Never throws. A signing failure forwards the request
 * unsigned (the policy decision has already been made; the signature is
 * evidence of it, not part of it) and is logged.
 */
export async function outboundSignatureHeaders(env: SigningEnv, req: OutboundRequest): Promise<Record<string, string>> {
  try {
    const identity = await getSigningIdentity(env);
    if (identity === null) return {};
    return await signOutboundRequest(identity, req);
  } catch {
    log.error('http_signature.sign_failed');
    return {};
  }
}
