// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * WP4b: a refusal receipt names the session by a salted reference, never by its token.
 *
 * The session token is a bearer credential. A refusal receipt is meant to be handed to
 * outsiders and its payload is stored in request_logs, so neither may carry the token.
 * Every request here goes through the real sphyr_net tool and the 12-phase pipeline,
 * with a real session token seeded in KV.
 *
 * - the receipt and the stored payload contain no substring equal to the session token;
 * - the receipt's session_id equals the request_logs.sess_token_hash of the same request;
 * - the receipt still verifies with the gateway verifier, POST /v1/verify-denial and the
 *   TS SDK verifier (the 5-key canonical form is unchanged);
 * - a receipt issued before WP4b (raw token in session_id, same 5 keys) still verifies.
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_IP,
  TEST_NONCE,
  seedSession,
  clearKvForKey,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import {
  _resetHmacSecretCacheForTesting,
  SORTED_KEYS,
  signEd25519,
  verifyEd25519,
  type DenialPayload,
} from '../../src/lib/crypto';
import { verifyDenialProofLocally } from '../../sdk/ts/verify';
import type { Env } from '../../src/types';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);
const REFUSED_URL = 'https://127.0.0.1/admin';

type Args = {
  url: string;
  mthd: 'GET' | 'POST';
  cat: string;
  sig: string;
  ts: number;
  sess_token: string;
  trace_id?: string;
};
type Result = { content: Array<{ type: string; text: string }>; isError?: boolean };
type Receipt = { payload: DenialPayload; sig: string; public_key?: string; key_url?: string };

let pkcs8B64: string;
let spkiB64: string;
let verifyCalls = 0;

/** One refused request through the real tool; returns the raw response text. */
async function refuse(envOverrides: Partial<Env> = {}): Promise<string> {
  const sig = await buildSig(
    REFUSED_URL,
    'GET',
    undefined,
    undefined,
    TEST_HMAC_SECRET,
    TEST_NONCE,
    FIXED_SEC,
    'test',
    '',
  );
  const ctx = createExecutionContext();
  const testEnv = {
    ...(env as unknown as Env),
    DENIAL_SIGNING_KEY: pkcs8B64,
    DENIAL_PUBLIC_KEY_SPKI: spkiB64,
    ...envOverrides,
  };
  const handler = createToolExtractor<Args, Result>(registerSphyrNetTool, testEnv, TEST_IP, ctx, 'req-wp4b-test');
  const result = await handler({
    url: REFUSED_URL,
    mthd: 'GET',
    cat: 'test',
    sig,
    ts: FIXED_SEC,
    sess_token: TEST_SESS_TOKEN,
    trace_id: '',
  });
  await waitOnExecutionContext(ctx);
  return result.content[0]!.text;
}

async function postVerifyDenial(body: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  // A distinct caller IP per call keeps the endpoint's 10-per-IP rate limit out of the way.
  verifyCalls += 1;
  const req = new Request('http://localhost/v1/verify-denial', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': `198.51.100.${verifyCalls}` },
    body: JSON.stringify(body),
  });
  const ctx = createExecutionContext();
  // The server verifies only against the key it publishes, so publish the test key.
  const verifyEnv = { ...(env as unknown as Env), DENIAL_PUBLIC_KEY_SPKI: spkiB64 };
  const res = await app.fetch(req, verifyEnv as unknown as typeof env, ctx);
  await waitOnExecutionContext(ctx);
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

beforeAll(async () => {
  await applySchema();
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  pkcs8B64 = btoa(
    String.fromCharCode(...new Uint8Array((await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer)),
  );
  spkiB64 = btoa(
    String.fromCharCode(...new Uint8Array((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer)),
  );
});

beforeEach(async () => {
  _resetHmacSecretCacheForTesting();
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();
});

afterEach(() => {
  vi.useRealTimers();
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('refusal receipt carries no session token [@security]', () => {
  it('the token went through the pipeline, and appears nowhere in the response', async () => {
    // The session exists under this token: the refusal is a post-session one (SSRF), not SESS_INVALID.
    expect(await (env as unknown as Env).SESSIONS.get(`sess:${TEST_SESS_TOKEN}`)).not.toBeNull();
    const text = await refuse();
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body.code).toBe('SSRF_BLOCKED');
    expect(body.denial_proof).toBeDefined();
    expect(text).not.toContain(TEST_SESS_TOKEN);
    expect(JSON.stringify(body.denial_proof)).not.toContain(TEST_SESS_TOKEN);
  });

  it('session_id is the request_logs.sess_token_hash of the same request', async () => {
    const body = JSON.parse(await refuse()) as Record<string, unknown>;
    const dp = body.denial_proof as Receipt;
    const rows = await (env as unknown as Env).DB.prepare(
      'SELECT sess_token_hash, denial_proof_payload, denial_proof_sig FROM request_logs WHERE key_id = ? AND denial_proof_payload IS NOT NULL',
    )
      .bind(TEST_KEY_ID)
      .all<{ sess_token_hash: string; denial_proof_payload: string; denial_proof_sig: string }>();
    expect(rows.results).toHaveLength(1);
    const row = rows.results[0]!;
    expect(row.sess_token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(dp.payload.session_id).toBe(row.sess_token_hash);
    expect(dp.payload.session_id).not.toBe(TEST_SESS_TOKEN);
  });

  it('the stored log payload carries no session token and matches the receipt', async () => {
    const body = JSON.parse(await refuse()) as Record<string, unknown>;
    const dp = body.denial_proof as Receipt;
    const rows = await (env as unknown as Env).DB.prepare(
      'SELECT denial_proof_payload, denial_proof_sig FROM request_logs WHERE key_id = ? AND denial_proof_payload IS NOT NULL',
    )
      .bind(TEST_KEY_ID)
      .all<{ denial_proof_payload: string; denial_proof_sig: string }>();
    expect(rows.results).toHaveLength(1);
    const row = rows.results[0]!;
    expect(row.denial_proof_payload).not.toContain(TEST_SESS_TOKEN);
    expect(JSON.parse(row.denial_proof_payload)).toEqual(dp.payload);
    expect(row.denial_proof_sig).toBe(dp.sig);
  });
});

describe('no salt, no receipt [@security]', () => {
  it('omits the proof when LOG_SALT is empty; the refusal itself stands', async () => {
    const text = await refuse({ LOG_SALT: '' });
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body.code).toBe('SSRF_BLOCKED');
    expect(body.denial_proof).toBeUndefined();
    expect(text).not.toContain(TEST_SESS_TOKEN);
  });
});

describe('the new receipt still verifies everywhere [@security]', () => {
  it('with the gateway verifier, POST /v1/verify-denial and the TS SDK verifier', async () => {
    const body = JSON.parse(await refuse()) as Record<string, unknown>;
    const dp = body.denial_proof as Receipt;
    expect(Object.keys(dp.payload).sort()).toEqual([...SORTED_KEYS]);
    expect(dp.public_key).toBe(spkiB64);

    expect(await verifyEd25519(spkiB64, dp.sig, dp.payload)).toBe(true);

    const res = await postVerifyDenial({ payload: dp.payload, sig: dp.sig, public_key: dp.public_key });
    expect(res.status).toBe(200);
    expect(res.json.valid).toBe(true);

    expect(
      await verifyDenialProofLocally(
        { payload: dp.payload, sig: dp.sig, publicKey: dp.public_key! },
        {
          trustedPublicKey: spkiB64,
        },
      ),
    ).toEqual({ valid: true });
  });

  it('putting the raw token back into session_id breaks the signature', async () => {
    const body = JSON.parse(await refuse()) as Record<string, unknown>;
    const dp = body.denial_proof as Receipt;
    const swapped = { ...dp.payload, session_id: TEST_SESS_TOKEN };
    expect(await verifyEd25519(spkiB64, dp.sig, swapped)).toBe(false);
    const res = await postVerifyDenial({ payload: swapped, sig: dp.sig, public_key: spkiB64 });
    expect(res.status).toBe(200);
    expect(res.json.valid).toBe(false);
  });
});

describe('a receipt issued before WP4b still verifies [@security]', () => {
  // The old format: the same 5 signed keys, with the raw session token in session_id.
  const oldPayload = (): DenialPayload => ({
    block_reason: 'SSRF_BLOCKED',
    kid: 'k1',
    request_id: 'req-issued-before-wp4b',
    session_id: TEST_SESS_TOKEN,
    timestamp: FIXED_SEC,
  });

  it('with the gateway verifier, POST /v1/verify-denial and the TS SDK verifier', async () => {
    const payload = oldPayload();
    const sig = await signEd25519(pkcs8B64, payload);

    expect(await verifyEd25519(spkiB64, sig, payload)).toBe(true);

    const res = await postVerifyDenial({ payload, sig, public_key: spkiB64 });
    expect(res.status).toBe(200);
    expect(res.json.valid).toBe(true);

    expect(await verifyDenialProofLocally({ payload, sig, publicKey: spkiB64 })).toEqual({ valid: true });
  });
});
