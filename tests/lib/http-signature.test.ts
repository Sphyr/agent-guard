// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import {
  REQUEST_SIGNATURE_TTL_SEC,
  SIGNATURE_TAG_REQUEST,
  buildSignatureBase,
  contentDigest,
  getSigningIdentity,
  jwkThumbprint,
  outboundSignatureHeaders,
  serializeSignatureParams,
  signOutboundRequest,
  type SigningIdentity,
} from '../../src/lib/http-signature';
import {
  parseSignatureInput,
  verifyRequest,
  type DirectoryKey,
  type VerifyOptions,
  type VerifyResult,
} from '../../examples/merchant-verifier/src/verify';

// ─── Published test material ─────────────────────────────────────────────────
// RFC 9421 Appendix B.1.4 "test-key-ed25519" (the api-pool AGENT_SIGNING_KEY binding
// is its private half), and the signed request from the Web Bot Auth architecture
// draft / Cloudflare's Web Bot Auth documentation, which uses that key.
const RFC_PUBLIC_X = 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs';
const RFC_THUMBPRINT = 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U';
const VECTOR = {
  authority: 'example.com',
  agent: '"https://signature-agent.test"',
  created: 1735689600,
  expires: 1735693200,
  nonce: 'e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==',
  signatureInput:
    '("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"' +
    ';alg="ed25519";expires=1735693200' +
    ';nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg=="' +
    ';tag="web-bot-auth"',
  signature: 'jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==',
};

const AGENT_URL = 'https://gateway.sphyr.test';
const NOW = 1_800_000_000;
const NONCE = 'dGVzdC1ub25jZS0wMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=';
const KEYS: DirectoryKey[] = [{ kty: 'OKP', crv: 'Ed25519', x: RFC_PUBLIC_X }];

async function identity(): Promise<SigningIdentity> {
  const id = await getSigningIdentity(env);
  if (id === null) throw new Error('test binding AGENT_SIGNING_KEY / SIGNATURE_AGENT_URL not configured');
  return id;
}

function options(overrides: Partial<VerifyOptions> = {}): VerifyOptions {
  return { trustedAgents: [AGENT_URL], nowSec: NOW, fetchKeys: async () => KEYS, ...overrides };
}

interface Signed {
  method: string;
  url: string;
  body: string | undefined;
  headers: Record<string, string>;
}

async function signed(req: { method?: string; url?: string; body?: string; nonce?: string } = {}): Promise<Signed> {
  const method = req.method ?? 'POST';
  const url = req.url ?? 'https://shop.example.com/orders?ref=a1';
  const body = method === 'GET' ? undefined : (req.body ?? '{"sku":"coffee-1kg","quantity":2}');
  const headers = await signOutboundRequest(await identity(), {
    method,
    url,
    body,
    nowSec: NOW,
    nonce: req.nonce ?? NONCE,
  });
  return { method, url, body, headers };
}

/** Verifies `s` as the merchant would receive it, with optional tampering in transit. */
function verify(s: Signed, tamper: Partial<Signed> = {}, opts: Partial<VerifyOptions> = {}): Promise<VerifyResult> {
  const r = { ...s, ...tamper };
  const req = new Request(r.url, { method: r.method, headers: r.headers, body: r.body });
  return verifyRequest(req, r.body ?? null, options(opts));
}

describe('http-signature — published known answers [@security]', () => {
  it('derives the RFC 9421 test public key and its RFC 7638 thumbprint from the private key', async () => {
    const id = await identity();
    expect(id.publicJwk).toEqual({ kty: 'OKP', crv: 'Ed25519', x: RFC_PUBLIC_X });
    expect(id.keyId).toBe(RFC_THUMBPRINT);
    expect(id.agentUrl).toBe(AGENT_URL);
  });

  it('computes the published thumbprint for the published public key', async () => {
    expect(await jwkThumbprint(RFC_PUBLIC_X)).toBe(RFC_THUMBPRINT);
  });

  it('serialises signature parameters byte-for-byte as the Web Bot Auth vector does', () => {
    const params = serializeSignatureParams(['"@authority"', '"signature-agent"'], {
      created: VECTOR.created,
      expires: VECTOR.expires,
      keyId: RFC_THUMBPRINT,
      nonce: VECTOR.nonce,
      tag: SIGNATURE_TAG_REQUEST,
    });
    expect(params).toBe(VECTOR.signatureInput);
  });

  it('builds a signature base that the published signature verifies against', async () => {
    const base = buildSignatureBase(
      [
        ['"@authority"', VECTOR.authority],
        ['"signature-agent"', VECTOR.agent],
      ],
      VECTOR.signatureInput,
    );
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: RFC_PUBLIC_X },
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const signature = Uint8Array.from(atob(VECTOR.signature), (c) => c.charCodeAt(0));
    expect(await crypto.subtle.verify('Ed25519', publicKey, signature, new TextEncoder().encode(base))).toBe(true);
  });

  it('computes Content-Digest with the standard SHA-256 answers', async () => {
    expect(await contentDigest('')).toBe('sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:');
    expect(await contentDigest('abc')).toBe('sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:');
  });
});

describe('signOutboundRequest — headers [@security]', () => {
  it('signs a request with a body: exact Signature-Input, quoted Signature-Agent, Content-Digest', async () => {
    const s = await signed();
    expect(Object.keys(s.headers).sort()).toEqual([
      'content-digest',
      'signature',
      'signature-agent',
      'signature-input',
    ]);
    expect(s.headers['signature-agent']).toBe(`"${AGENT_URL}"`);
    expect(s.headers['content-digest']).toBe(await contentDigest(s.body!));
    expect(s.headers['signature-input']).toBe(
      'sig1=("@method" "@authority" "@path" "@query" "signature-agent" "content-digest")' +
        `;created=${NOW};keyid="${RFC_THUMBPRINT}";alg="ed25519";expires=${NOW + REQUEST_SIGNATURE_TTL_SEC}` +
        `;nonce="${NONCE}";tag="web-bot-auth"`,
    );
    expect(s.headers['signature']).toMatch(/^sig1=:[A-Za-z0-9+/]{86}==:$/);
  });

  it('signs a request without a body: no Content-Digest header and none covered', async () => {
    const s = await signed({ method: 'GET' });
    expect(Object.keys(s.headers).sort()).toEqual(['signature', 'signature-agent', 'signature-input']);
    expect(parseSignatureInput(s.headers['signature-input']!)!.components).toEqual([
      '"@method"',
      '"@authority"',
      '"@path"',
      '"@query"',
      '"signature-agent"',
    ]);
  });

  it('uses a fresh random nonce for every signature when none is supplied', async () => {
    const id = await identity();
    const req = { method: 'GET', url: 'https://shop.example.com/', body: undefined, nowSec: NOW };
    const a = parseSignatureInput((await signOutboundRequest(id, req))['signature-input']!)!.params.nonce as string;
    const b = parseSignatureInput((await signOutboundRequest(id, req))['signature-input']!)!.params.nonce as string;
    expect(atob(a)).toHaveLength(32);
    expect(atob(b)).toHaveLength(32);
    expect(a).not.toBe(b);
  });
});

describe('gateway signature verified by the independent merchant verifier [@security]', () => {
  it('verifies a signed POST and reports what was covered', async () => {
    const result = await verify(await signed());
    expect(result).toEqual({
      ok: true,
      agent: AGENT_URL,
      keyId: RFC_THUMBPRINT,
      components: ['@method', '@authority', '@path', '@query', 'signature-agent', 'content-digest'],
      created: NOW,
      expires: NOW + REQUEST_SIGNATURE_TTL_SEC,
    });
  });

  it('verifies a signed GET with no query string (the "?" form of @query)', async () => {
    const result = await verify(await signed({ method: 'GET', url: 'https://shop.example.com/products' }));
    expect(result.ok).toBe(true);
  });

  it('verifies when the URL has a non-default port, upper-case host and an encoded path', async () => {
    const result = await verify(
      await signed({ method: 'GET', url: 'https://SHOP.Example.com:8443/a%20b/c?x=1&y=%2F' }),
    );
    expect(result.ok).toBe(true);
  });

  // Each row replays a valid signature onto a request that differs in one
  // respect. All must be refused, or a captured signature could authorise a
  // different purchase inside its validity window.
  const tampered: Array<[string, Partial<Signed>, string]> = [
    ['a different method', { method: 'PUT' }, 'bad_signature'],
    ['a different host', { url: 'https://other.example.com/orders?ref=a1' }, 'bad_signature'],
    ['a different path', { url: 'https://shop.example.com/refunds?ref=a1' }, 'bad_signature'],
    ['a different query', { url: 'https://shop.example.com/orders?ref=b2' }, 'bad_signature'],
    ['a dropped query', { url: 'https://shop.example.com/orders' }, 'bad_signature'],
    ['a different body', { body: '{"sku":"coffee-1kg","quantity":200}' }, 'digest_mismatch'],
  ];
  it.each(tampered)('refuses a valid signature replayed onto %s', async (_name, tamper, reason) => {
    const result = await verify(await signed(), tamper);
    expect(result).toEqual({ ok: false, reason });
  });

  it('refuses a body swap even when the attacker also recomputes Content-Digest', async () => {
    const s = await signed();
    const body = '{"sku":"coffee-1kg","quantity":200}';
    const headers = { ...s.headers, 'content-digest': await contentDigest(body) };
    expect(await verify(s, { body, headers })).toEqual({ ok: false, reason: 'bad_signature' });
  });

  it('refuses a body attached to a request that was signed without one', async () => {
    const url = 'https://shop.example.com/orders';
    const headers = await signOutboundRequest(await identity(), {
      method: 'POST',
      url,
      body: undefined,
      nowSec: NOW,
      nonce: NONCE,
    });
    // Control: as signed (no body) it verifies, so the refusal below is caused by the body alone.
    expect((await verifyRequest(new Request(url, { method: 'POST', headers }), null, options())).ok).toBe(true);

    const body = '{"sku":"coffee-1kg","quantity":200}';
    const withBody = new Request(url, { method: 'POST', headers, body });
    expect(await verifyRequest(withBody, body, options())).toEqual({ ok: false, reason: 'body_not_signed' });
  });

  it('refuses a signature whose bytes were altered', async () => {
    const s = await signed();
    const sig = s.headers['signature']!;
    const flipped = sig.replace(/^sig1=:(.)/, (_m, c: string) => `sig1=:${c === 'A' ? 'B' : 'A'}`);
    expect(flipped).not.toBe(sig);
    expect(await verify(s, { headers: { ...s.headers, signature: flipped } })).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
  });
});

describe('merchant verifier — policy [@security]', () => {
  it('refuses a request with no signature headers as unsigned', async () => {
    const s = await signed();
    expect(await verify(s, { headers: { 'content-type': 'application/json' } })).toEqual({
      ok: false,
      reason: 'unsigned',
    });
  });

  it('refuses a valid signature from an agent that is not on the trust list', async () => {
    const result = await verify(await signed(), {}, { trustedAgents: ['https://someone-else.example'] });
    expect(result).toEqual({ ok: false, reason: 'untrusted_agent' });
  });

  it('refuses when the agent publishes no key with the signed keyid', async () => {
    const otherKey: DirectoryKey = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
    const result = await verify(await signed(), {}, { fetchKeys: async () => [otherKey] });
    expect(result).toEqual({ ok: false, reason: 'unknown_key' });
  });

  it('accepts a signature up to, and refuses it at, its expiry second', async () => {
    const s = await signed();
    expect((await verify(s, {}, { nowSec: NOW + REQUEST_SIGNATURE_TTL_SEC - 1 })).ok).toBe(true);
    expect(await verify(s, {}, { nowSec: NOW + REQUEST_SIGNATURE_TTL_SEC })).toEqual({ ok: false, reason: 'expired' });
  });

  it('refuses a signature created further in the future than the allowed clock skew', async () => {
    const s = await signed();
    expect((await verify(s, {}, { nowSec: NOW - 5 })).ok).toBe(true);
    expect(await verify(s, {}, { nowSec: NOW - 6 })).toEqual({ ok: false, reason: 'not_yet_valid' });
  });

  it('refuses a second use of the same nonce as a replay', async () => {
    const seen = new Set<string>();
    const rememberNonce = (nonce: string): boolean => {
      if (seen.has(nonce)) return false;
      seen.add(nonce);
      return true;
    };
    const s = await signed();
    expect((await verify(s, {}, { rememberNonce })).ok).toBe(true);
    expect(await verify(s, {}, { rememberNonce })).toEqual({ ok: false, reason: 'replayed' });
  });

  it('does not record the nonce of a request whose signature fails', async () => {
    const seen: string[] = [];
    const rememberNonce = (nonce: string): boolean => {
      seen.push(nonce);
      return true;
    };
    const s = await signed();
    await verify(s, { method: 'PUT' }, { rememberNonce });
    expect(seen).toEqual([]);
    await verify(s, {}, { rememberNonce });
    expect(seen).toEqual([NONCE]);
  });

  it('refuses the published Web Bot Auth vector for covering only the host, not the request', async () => {
    // The vector is a genuine, correctly signed message. It passes parsing, trust
    // and freshness, and is refused only because it does not bind method, path,
    // query or body — the minimum this merchant requires before taking an order.
    const req = new Request(`https://${VECTOR.authority}/orders`, {
      method: 'GET',
      headers: {
        'signature-agent': VECTOR.agent,
        'signature-input': `sig2=${VECTOR.signatureInput}`,
        signature: `sig2=:${VECTOR.signature}:`,
      },
    });
    const result = await verifyRequest(req, null, {
      trustedAgents: ['https://signature-agent.test'],
      nowSec: VECTOR.created + 10,
      maxLifetimeSec: 3600,
      fetchKeys: async () => KEYS,
    });
    expect(result).toEqual({ ok: false, reason: 'missing_required_component' });
  });

  it('refuses the same vector for its one-hour lifetime under the default limit', async () => {
    const req = new Request(`https://${VECTOR.authority}/orders`, {
      headers: {
        'signature-agent': VECTOR.agent,
        'signature-input': `sig2=${VECTOR.signatureInput}`,
        signature: `sig2=:${VECTOR.signature}:`,
      },
    });
    const result = await verifyRequest(req, null, {
      trustedAgents: ['https://signature-agent.test'],
      nowSec: VECTOR.created + 10,
      fetchKeys: async () => KEYS,
    });
    expect(result).toEqual({ ok: false, reason: 'lifetime_too_long' });
  });

  const malformed: Array<[string, Record<string, string>]> = [
    ['an unquoted Signature-Agent', { 'signature-agent': AGENT_URL }],
    ['an http Signature-Agent', { 'signature-agent': '"http://gateway.sphyr.test"' }],
    ['a Signature label that differs from Signature-Input', { signature: 'sig9=:AAAA:' }],
    ['a Signature-Input with no component list', { 'signature-input': 'sig1=;created=1;expires=2' }],
    ['two signatures in one Signature-Input', { 'signature-input': 'sig1=("@method");created=1, sig2=("@path")' }],
  ];
  it.each(malformed)('refuses %s as malformed', async (_name, override) => {
    const s = await signed();
    expect(await verify(s, { headers: { ...s.headers, ...override } })).toEqual({ ok: false, reason: 'malformed' });
  });
});

describe('getSigningIdentity / outboundSignatureHeaders — configuration [@security]', () => {
  const key = env.AGENT_SIGNING_KEY;
  const request = { method: 'GET', url: 'https://shop.example.com/', body: undefined, nowSec: NOW };

  it('has a real signing key in the test bindings (guards the cases below against a vacuous pass)', async () => {
    expect(typeof key).toBe('string');
    expect(Object.keys(await outboundSignatureHeaders(env, request)).sort()).toEqual([
      'signature',
      'signature-agent',
      'signature-input',
    ]);
  });

  const off: Array<[string, { AGENT_SIGNING_KEY?: string; SIGNATURE_AGENT_URL?: string }]> = [
    ['no key', { SIGNATURE_AGENT_URL: AGENT_URL }],
    ['an empty key', { AGENT_SIGNING_KEY: '', SIGNATURE_AGENT_URL: AGENT_URL }],
    ['no agent URL', { AGENT_SIGNING_KEY: key }],
    ['an http agent URL', { AGENT_SIGNING_KEY: key, SIGNATURE_AGENT_URL: 'http://gateway.sphyr.test' }],
    ['an agent URL with a path', { AGENT_SIGNING_KEY: key, SIGNATURE_AGENT_URL: 'https://gateway.sphyr.test/keys' }],
    [
      'an agent URL with credentials',
      { AGENT_SIGNING_KEY: key, SIGNATURE_AGENT_URL: 'https://u:p@gateway.sphyr.test' },
    ],
    ['an agent URL that is not a URL', { AGENT_SIGNING_KEY: key, SIGNATURE_AGENT_URL: 'gateway.sphyr.test' }],
    ['a key that is not valid PKCS8', { AGENT_SIGNING_KEY: 'bm90LWEta2V5', SIGNATURE_AGENT_URL: AGENT_URL }],
    ['a key that is not base64', { AGENT_SIGNING_KEY: '***', SIGNATURE_AGENT_URL: AGENT_URL }],
  ];
  it.each(off)('signs nothing, without throwing, given %s', async (_name, partialEnv) => {
    expect(await getSigningIdentity(partialEnv)).toBeNull();
    expect(await outboundSignatureHeaders(partialEnv, request)).toEqual({});
  });

  it('normalises a trailing slash on the agent URL to the bare origin', async () => {
    const id = await getSigningIdentity({ AGENT_SIGNING_KEY: key, SIGNATURE_AGENT_URL: `${AGENT_URL}/` });
    expect(id?.agentUrl).toBe(AGENT_URL);
  });
});
