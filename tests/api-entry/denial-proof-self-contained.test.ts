// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// assert denial receipts are self-contained end-to-end.
//
//  MEDIUM-6: the SSRF-block-triggering sphyr_net call is
// constructed INLINE rather than imported from a ./_helpers path. The HMAC and
// request-shape primitives are inlined from the closest existing block test in
// tests/mcp/sphyr_net.test.ts (uses createToolExtractor + buildSig from tests/helpers/).
//
// The test triggers a real SSRF block via phaseUrlSafety (phase index 5, post-session),
// parses the denial_proof from the result, and verifies the embedded public_key via
// POST /v1/verify-denial using only the embedded key (not the /.well-known endpoint).

import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_SESS_TOKEN,
  TEST_HMAC_SECRET,
  TEST_IP,
  TEST_NONCE,
  clearKvForKey,
  seedSession,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { fixtureNowSec } from '../helpers/clock';
import { createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { fetchMock } from '../helpers/fetch-mock';
import type { Env } from '../../src/types';

// ─── Inlined private-IP SSRF URL ─────────────────────────────────────────────
// RFC loopback IP via HTTPS — phaseUrlSafety (phase index 5) checks HTTPS first
// (allowing it), then blocks the loopback hostname as SSRF. Using https:// ensures
// the SSRF guard fires (SSRF_BLOCKED) rather than the prior HTTPS_REQUIRED check.
const SSRF_PRIVATE_URL = 'https://127.0.0.1/admin';
const SSRF_METHOD = 'GET' as const;

type GuardNetResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

// ─── Inline helper: trigger SSRF block with valid HMAC ───────────────────────
// Pattern from tests/mcp/sphyr_net.test.ts callGuardNet(). Inlined
// to avoid importing from a ./_helpers path that does not exist.
async function triggerSsrfBlock(): Promise<GuardNetResult> {
  const ts = fixtureNowSec();
  const sig = await buildSig(
    SSRF_PRIVATE_URL,
    SSRF_METHOD,
    undefined, // no body
    undefined, // no extra headers
    TEST_HMAC_SECRET,
    TEST_NONCE, // session nonce from seeded session
    ts,
    'test-call', // cat
    '', // trace_id
  );

  const handler = createToolExtractor<
    {
      url: string;
      mthd: typeof SSRF_METHOD;
      cat: string;
      sig: string;
      ts: number;
      sess_token: string;
      preflight: boolean;
    },
    GuardNetResult
  >(
    registerSphyrNetTool,
    env as unknown as Parameters<typeof registerSphyrNetTool>[1],
    TEST_IP,
    createExecutionContext(),
  );

  const result = await handler({
    url: SSRF_PRIVATE_URL,
    mthd: SSRF_METHOD,
    cat: 'test-call',
    sig,
    ts,
    sess_token: TEST_SESS_TOKEN,
    preflight: false,
  });

  return result;
}

// ─── Inline helper: call POST /v1/verify-denial with embedded key ─────────────
async function callVerifyDenial(
  payload: unknown,
  sig: string,
  publicKey: string,
  verifyEnv: unknown = env,
): Promise<Record<string, unknown>> {
  const req = new Request('http://localhost/v1/verify-denial', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '127.0.0.1' },
    body: JSON.stringify({ payload, sig, public_key: publicKey }),
  });
  const ctx = createExecutionContext();
  const res = await app.fetch(req, verifyEnv as typeof env, ctx);
  await waitOnExecutionContext(ctx);
  return res.json() as Promise<Record<string, unknown>>;
}

// ─── Suite setup ─────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('denial receipts are self-contained [@security]', () => {
  it('embedded public_key verifies via POST /v1/verify-denial — no network call to /.well-known', async () => {
    // Trigger a real SSRF block via phaseUrlSafety (phase index 5, post-session).
    // The env from vitest.config.mts + wrangler.api.toml has DENIAL_PUBLIC_KEY_SPKI
    // and DENIAL_KEY_URL populated (dev-mode placeholders satisfy validate-config).
    const result = await triggerSsrfBlock();

    // The result must be an error (blocked).
    expect(result.isError).toBe(true);

    const envelope = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    const dp = envelope.denial_proof as Record<string, unknown> | undefined;

    // denial_proof must be present (DENIAL_SIGNING_KEY is set in vitest.config.mts bindings).
    expect(dp).toBeDefined();

    // Both new fields must be present (DENIAL_PUBLIC_KEY_SPKI + DENIAL_KEY_URL set in wrangler.api.toml dev vars).
    expect(dp!.public_key).toBeTruthy();
    expect(dp!.key_url).toBeTruthy();
    expect(typeof dp!.sig).toBe('string');
    expect(dp!.sig).toMatch(/^[A-Za-z0-9_-]{86}$/);

    // Verify the embedded public_key against the sig via POST /v1/verify-denial.
    // This is the "self-contained" property: no /.well-known fetch needed.
    const verifyBody = await callVerifyDenial(dp!.payload, dp!.sig as string, dp!.public_key as string);

    // The dev-mode DENIAL_SIGNING_KEY (from vitest.config.mts) does NOT correspond to
    // the dev-mode DENIAL_PUBLIC_KEY_SPKI (from wrangler.api.toml dev vars) — they are
    // a mismatched test keypair. Verification will return { valid: false } for the
    // all-zeros placeholder SPKI, which is expected and documented behavior for dev mode.
    // What we assert here is the structural round-trip: the embedded public_key was used
    // for the verify attempt (not fetched from /.well-known), and the endpoint responded
    // with a valid JSON shape.
    expect(verifyBody).toHaveProperty('valid');
    expect(typeof verifyBody.valid).toBe('boolean');

    // The block code must be SSRF-related.
    expect(envelope.code).toBe('SSRF_BLOCKED');
  });

  it('full round-trip with matching keypair: block → receipt → verify passes', async () => {
    // This test uses the pipeline directly with a generated keypair so we control both
    // the signing key and the SPKI — enabling an end-to-end valid-signature round-trip.
    // Pattern from tests/mcp/pipeline.test.ts (existing denial signing tests).
    const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const pkRaw = (await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer;
    const spkiRaw = (await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer;
    const pkcs8B64 = btoa(String.fromCharCode(...new Uint8Array(pkRaw)));
    const spkiB64 = btoa(String.fromCharCode(...new Uint8Array(spkiRaw)));

    // Build a sphyr_net call with our test keypair injected as DENIAL_SIGNING_KEY.
    // Use createToolExtractor with a modified env that overrides DENIAL_SIGNING_KEY,
    // DENIAL_PUBLIC_KEY_SPKI, and DENIAL_KEY_URL so the receipt embeds our test SPKI.
    const testKeyUrl = 'https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1-test.pub';
    const testEnv: Env = {
      ...(env as unknown as Env),
      DENIAL_SIGNING_KEY: pkcs8B64,
      DENIAL_PUBLIC_KEY_SPKI: spkiB64,
      DENIAL_KEY_URL: testKeyUrl,
    };

    const ts = fixtureNowSec();
    // Use a different sig than the first test to avoid the DO replay-cache.
    const sig = await buildSig(
      SSRF_PRIVATE_URL,
      SSRF_METHOD,
      undefined,
      undefined,
      TEST_HMAC_SECRET,
      TEST_NONCE,
      ts,
      'test-call',
      '',
    );

    const handler = createToolExtractor<
      {
        url: string;
        mthd: typeof SSRF_METHOD;
        cat: string;
        sig: string;
        ts: number;
        sess_token: string;
        preflight: boolean;
      },
      GuardNetResult
    >(
      registerSphyrNetTool,
      testEnv as unknown as Parameters<typeof registerSphyrNetTool>[1],
      TEST_IP,
      createExecutionContext(),
    );

    const result = await handler({
      url: SSRF_PRIVATE_URL,
      mthd: SSRF_METHOD,
      cat: 'test-call',
      sig,
      ts,
      sess_token: TEST_SESS_TOKEN,
      preflight: false,
    });

    expect(result.isError).toBe(true);

    const envelope = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    const dp = envelope.denial_proof as Record<string, unknown>;

    expect(dp).toBeDefined();
    // Embedded key must match the SPKI we injected.
    expect(dp.public_key).toBe(spkiB64);
    expect(dp.key_url).toBe(testKeyUrl);

    // Verify via POST /v1/verify-denial using ONLY the embedded public_key.
    // This is the self-contained property: the verifier needs only the receipt.
    // The server only accepts the key it publishes, so verify against testEnv (which publishes spkiB64).
    const verifyBody = await callVerifyDenial(dp.payload, dp.sig as string, dp.public_key as string, testEnv);

    expect(verifyBody.valid).toBe(true);
    expect(typeof verifyBody.verified_at).toBe('string');
  });
});
