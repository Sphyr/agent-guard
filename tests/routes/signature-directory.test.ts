// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Key directory route (gateway side) and the demo merchant Worker that consumes
// it. The merchant tests fetch the directory through a mock that replays the
// REAL route response, so the two halves are exercised against each other.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import {
  DIRECTORY_CACHE_MAX_AGE_SEC,
  DIRECTORY_SIGNATURE_TTL_SEC,
  SIGNATURE_DIRECTORY_CONTENT_TYPE,
  SIGNATURE_DIRECTORY_PATH,
  contentDigest,
  getSigningIdentity,
  signOutboundRequest,
} from '../../src/lib/http-signature';
import merchant, { _resetForTest, type MerchantEnv } from '../../examples/merchant-verifier/src/index';
import { parseSignatureInput, verifyDirectoryResponse } from '../../examples/merchant-verifier/src/verify';
import { fetchMock } from '../helpers/fetch-mock';
import { FIXED_MS, freezeClock, unfreezeClock } from '../helpers/frozen-clock';

// RFC 9421 Appendix B.1.4 test key — the api-pool AGENT_SIGNING_KEY binding.
const RFC_PUBLIC_X = 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs';
const RFC_THUMBPRINT = 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U';
const GATEWAY = 'https://gateway.sphyr.test';
const NOW = Math.floor(FIXED_MS / 1000);

async function getDirectory(origin = GATEWAY, bindings: typeof env = env): Promise<Response> {
  const ctx = createExecutionContext();
  const res = await app.fetch(new Request(`${origin}${SIGNATURE_DIRECTORY_PATH}`), bindings, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

beforeEach(() => {
  freezeClock();
});

afterEach(() => {
  unfreezeClock();
});

describe(`GET ${SIGNATURE_DIRECTORY_PATH} [@security]`, () => {
  it('serves the public key as a JWKS with the directory media type', async () => {
    const res = await getDirectory();
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toBe(SIGNATURE_DIRECTORY_CONTENT_TYPE);
    expect(res.headers.get('Cache-Control')).toBe(`public, max-age=${DIRECTORY_CACHE_MAX_AGE_SEC}`);
    expect(res.headers.get('Access-Control-Allow-Origin')).toBe('*');
    // Exact shape: no member beyond the public key, so a private `d` can never appear.
    expect(await res.json()).toEqual({
      keys: [{ kty: 'OKP', crv: 'Ed25519', x: RFC_PUBLIC_X, kid: RFC_THUMBPRINT }],
    });
  });

  it('signs the response for the directory tag, bound to the requested host', async () => {
    const res = await getDirectory();
    const input = parseSignatureInput(res.headers.get('Signature-Input') ?? '');
    expect(input).not.toBeNull();
    expect(input!.components).toEqual(['"@authority";req']);
    expect(input!.params).toMatchObject({
      tag: 'http-message-signatures-directory',
      keyid: RFC_THUMBPRINT,
      alg: 'ed25519',
      created: NOW,
      expires: NOW + DIRECTORY_SIGNATURE_TTL_SEC,
    });
  });

  it('verifies with an independent verifier for the host it was requested on', async () => {
    const keys = await verifyDirectoryResponse(await getDirectory(), 'gateway.sphyr.test', NOW);
    expect(keys).toHaveLength(1);
    expect(keys![0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', x: RFC_PUBLIC_X });
  });

  it('does not verify when presented as the directory of a different host (mirroring)', async () => {
    expect(await verifyDirectoryResponse(await getDirectory(), 'mirror.example.net', NOW)).toBeNull();
    // The binding follows the request: asked for on another host, it is signed for that host only.
    const viaOther = 'https://other.sphyr.test';
    expect(await verifyDirectoryResponse(await getDirectory(viaOther), 'gateway.sphyr.test', NOW)).toBeNull();
    expect(await verifyDirectoryResponse(await getDirectory(viaOther), 'other.sphyr.test', NOW)).toHaveLength(1);
  });

  it('stays valid for longer than it may be cached, and no longer verifies once expired', async () => {
    expect(DIRECTORY_SIGNATURE_TTL_SEC).toBeGreaterThan(DIRECTORY_CACHE_MAX_AGE_SEC);
    const lastValid = NOW + DIRECTORY_SIGNATURE_TTL_SEC - 1;
    expect(await verifyDirectoryResponse(await getDirectory(), 'gateway.sphyr.test', lastValid)).toHaveLength(1);
    expect(await verifyDirectoryResponse(await getDirectory(), 'gateway.sphyr.test', lastValid + 1)).toBeNull();
  });

  it('does not verify when the key in the body is swapped for another', async () => {
    const res = await getDirectory();
    const forged = new Response(
      JSON.stringify({ keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }] }),
      { status: 200, headers: res.headers },
    );
    expect(await verifyDirectoryResponse(forged, 'gateway.sphyr.test', NOW)).toBeNull();
  });

  it('returns 404 when signing is not configured', async () => {
    const res = await getDirectory(GATEWAY, { ...env, AGENT_SIGNING_KEY: undefined } as typeof env);
    expect(res.status).toBe(404);
    expect(res.headers.get('Signature')).toBeNull();
  });
});

describe('demo merchant Worker — orders require a gateway signature [@security]', () => {
  const MERCHANT = 'https://merchant.example.com';
  const TRUSTING: MerchantEnv = { TRUSTED_SIGNATURE_AGENTS: GATEWAY };
  const ORDER = '{"sku":"coffee-1kg","quantity":2}';

  beforeEach(() => {
    _resetForTest();
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.assertNoPendingInterceptors();
    fetchMock.deactivate();
  });

  /** Serves the gateway's real directory response to the merchant's next directory fetch. */
  async function mockDirectory(): Promise<void> {
    const res = await getDirectory();
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      headers[key] = value;
    });
    fetchMock
      .get(GATEWAY)
      .intercept({ path: SIGNATURE_DIRECTORY_PATH })
      .reply(200, await res.text(), { headers });
  }

  async function signedOrder(body = ORDER, nonce?: string): Promise<{ headers: Record<string, string>; body: string }> {
    const identity = await getSigningIdentity(env);
    const headers = await signOutboundRequest(identity!, {
      method: 'POST',
      url: `${MERCHANT}/orders`,
      body,
      nowSec: NOW,
      nonce,
    });
    return { headers: { 'content-type': 'application/json', ...headers }, body };
  }

  function order(req: { headers: Record<string, string>; body: string }, merchantEnv = TRUSTING): Promise<Response> {
    return merchant.fetch(new Request(`${MERCHANT}/orders`, { method: 'POST', ...req }), merchantEnv);
  }

  it('serves the catalogue without a signature', async () => {
    const res = await merchant.fetch(new Request(`${MERCHANT}/products`), TRUSTING);
    expect(res.status).toBe(200);
    const body = await res.json<{ products: Array<{ sku: string }> }>();
    expect(body.products.map((p) => p.sku)).toEqual(['coffee-1kg', 'filters-100']);
  });

  it('refuses an unsigned order with 401 and says what to sign, without contacting any agent', async () => {
    // No directory interceptor is registered and net connect is disabled, so a
    // directory fetch here would throw rather than return 401.
    const res = await order({ headers: { 'content-type': 'application/json' }, body: ORDER });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ error: 'signature_required', reason: 'unsigned' });
    expect(res.headers.get('Accept-Signature')).toBe(
      'sig1=("@method" "@authority" "@path" "@query" "signature-agent" "content-digest")',
    );
  });

  it('accepts a gateway-signed order and returns a receipt naming the verified agent', async () => {
    await mockDirectory();
    const res = await order(await signedOrder());
    expect(res.status).toBe(201);
    const receipt = await res.json<Record<string, unknown>>();
    expect(receipt).toMatchObject({
      status: 'accepted',
      sku: 'coffee-1kg',
      quantity: 2,
      total_usd: 37,
      verified: {
        agent: GATEWAY,
        key_id: RFC_THUMBPRINT,
        signed_components: ['@method', '@authority', '@path', '@query', 'signature-agent', 'content-digest'],
        signature_created: NOW,
      },
    });
    expect(receipt.order_id).toMatch(/^ord_[0-9a-f-]{36}$/);
  });

  it('refuses the same signed order a second time as a replay', async () => {
    await mockDirectory(); // fetched once, then cached
    const req = await signedOrder();
    expect((await order(req)).status).toBe(201);
    const second = await order(req);
    expect(second.status).toBe(401);
    expect(await second.json()).toMatchObject({ reason: 'replayed' });
  });

  it('refuses an order whose quantity was changed after signing', async () => {
    const req = await signedOrder();
    const res = await order({ headers: req.headers, body: '{"sku":"coffee-1kg","quantity":100}' });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ reason: 'digest_mismatch' });
  });

  it('refuses a changed order even when Content-Digest is recomputed to match', async () => {
    await mockDirectory();
    const req = await signedOrder();
    const body = '{"sku":"coffee-1kg","quantity":100}';
    const res = await order({ headers: { ...req.headers, 'content-digest': await contentDigest(body) }, body });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ reason: 'bad_signature' });
  });

  it('refuses a correctly signed order from an agent it has not chosen to trust', async () => {
    const res = await order(await signedOrder(), { TRUSTED_SIGNATURE_AGENTS: 'https://another-gateway.example' });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ reason: 'untrusted_agent' });
  });

  it('refuses every order when no agent is trusted (unset configuration fails closed)', async () => {
    const res = await order(await signedOrder(), {});
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ reason: 'untrusted_agent' });
  });

  it('ignores an unsigned key directory, so an order cannot be verified against it', async () => {
    const directory = await getDirectory();
    fetchMock
      .get(GATEWAY)
      .intercept({ path: SIGNATURE_DIRECTORY_PATH })
      .reply(200, await directory.text(), { headers: { 'content-type': SIGNATURE_DIRECTORY_CONTENT_TYPE } });
    const res = await order(await signedOrder());
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ reason: 'unknown_key' });
  });

  it('validates the order itself only after the signature: a signed order for an unknown item is 400', async () => {
    await mockDirectory();
    const res = await order(await signedOrder('{"sku":"no-such-item","quantity":1}'));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_order' });
  });
});
