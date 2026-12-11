// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Signed action records (WP4): every request through the real sphyr_net tool and the
 * 12-phase pipeline, with DNS and the upstream mocked.
 *
 * - a forwarded request carries a record that verifies (RECEIPTS_FOR_ALLOWED = "true");
 * - changing any one field breaks verification (one case per field, count pinned);
 * - a refusal's denial_proof still verifies with the unchanged 5-field verifier, and the
 *   refusal also carries a record;
 * - the record never carries the URL, body, header values or the session token (F-18).
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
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
  saltedHash,
  sessionReference,
  signEd25519Message,
  verifyEd25519,
  verifyEd25519Message,
  type DenialPayload,
} from '../../src/lib/crypto';
import {
  RECORD_V1_FIELDS,
  RECORD_V2_FIELDS,
  RECORD_V3_FIELDS,
  canonicalRecordJson,
  verifyActionRecord,
  type SignedActionRecord,
} from '../../src/lib/records';
import { verifyRecordLocally } from '../../sdk/ts/verify';
import type { Env } from '../../src/types';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);
const CF_DOH = 'https://cloudflare-dns.com';
const HOST = 'external.example.com';
// The query value, body and header value are distinctive so their absence from the
// record is a real check: each is sent through the pipeline first.
const QUERY_VALUE = 'qv-7f3a9c-do-not-record';
const URL_ALLOWED = `https://${HOST}/orders/42?token=${QUERY_VALUE}`;
const BODY = '{"note":"body-5e1d-do-not-record"}';
const HEADER_VALUE = 'hv-2b8e-do-not-record';
const KEY_URL = 'https://local-development.invalid/signing-key-not-archived';

type Args = {
  url: string;
  mthd: 'GET' | 'POST';
  cat: string;
  sig: string;
  ts: number;
  sess_token: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
};
type Result = { content: Array<{ type: string; text: string }>; isError?: boolean };

let pkcs8B64: string;
let spkiB64: string;

function mockDoh(): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(HOST)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
}

function mockUpstream(status: number): void {
  fetchMock.get(`https://${HOST}`).intercept({ path: /.*/ }).reply(status, '{"ok":true}');
}

async function call(
  url: string,
  envOverrides: Partial<Env>,
  extra: { mthd?: 'GET' | 'POST'; body?: string; headers?: Record<string, string> } = {},
): Promise<Record<string, unknown>> {
  const mthd = extra.mthd ?? 'GET';
  const sig = await buildSig(url, mthd, extra.body, extra.headers, TEST_HMAC_SECRET, TEST_NONCE, FIXED_SEC, 'test', '');
  const ctx = createExecutionContext();
  const testEnv = { ...(env as unknown as Env), ...envOverrides };
  const handler = createToolExtractor<Args, Result>(registerSphyrNetTool, testEnv, TEST_IP, ctx, 'req-wp4-test');
  const result = await handler({
    url,
    mthd,
    cat: 'test',
    sig,
    ts: FIXED_SEC,
    sess_token: TEST_SESS_TOKEN,
    trace_id: '',
    ...(extra.body !== undefined ? { body: extra.body } : {}),
    ...(extra.headers !== undefined ? { headers: extra.headers } : {}),
  });
  await waitOnExecutionContext(ctx);
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

const signingEnv = (): Partial<Env> => ({
  DENIAL_SIGNING_KEY: pkcs8B64,
  DENIAL_PUBLIC_KEY_SPKI: spkiB64,
  DENIAL_KEY_URL: KEY_URL,
});

/** A forwarded POST with a query value, a body and a header, receipts on. */
async function forwardedRecord(status = 200): Promise<{ body: Record<string, unknown>; record: SignedActionRecord }> {
  mockDoh();
  mockUpstream(status);
  const body = await call(
    URL_ALLOWED,
    { ...signingEnv(), RECEIPTS_FOR_ALLOWED: 'true' },
    { mthd: 'POST', body: BODY, headers: { 'X-Custom': HEADER_VALUE } },
  );
  expect(body.error).toBeUndefined();
  expect(body.record).toBeDefined();
  return { body, record: body.record as SignedActionRecord };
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

describe('record for a forwarded request [@security]', () => {
  it('carries a record that verifies with the gateway key and with the SDK verifier', async () => {
    const { body, record } = await forwardedRecord();
    expect(body.status).toBe(200);
    expect(await verifyActionRecord(spkiB64, record.sig, record.payload)).toBe(true);
    expect(record.public_key).toBe(spkiB64);
    expect(record.key_url).toBe(KEY_URL);
    expect(await verifyRecordLocally(record, { trustedPublicKey: spkiB64 })).toEqual({ valid: true });
  });

  it('holds exactly the version-3 fields, with the values of this request', async () => {
    const { record } = await forwardedRecord(201);
    const p = record.payload as unknown as Record<string, unknown>;
    expect(Object.keys(p).sort()).toEqual([...RECORD_V3_FIELDS]);
    expect(p).toEqual({
      v: 3,
      kid: 'k1',
      outcome: 'ALLOWED',
      rule: null,
      key_id: TEST_KEY_ID,
      request_id: 'req-wp4-test',
      ts: FIXED_SEC,
      method: 'POST',
      url_hash: await saltedHash(URL_ALLOWED, (env as unknown as Env).LOG_SALT, 'url'),
      upstream_status: 201,
      card_fingerprint: null,
      owner: null,
      ancestor_key_id: null,
      session_ref: await sessionReference(TEST_SESS_TOKEN, (env as unknown as Env).LOG_SALT),
      seq: 1,
      scope: 'all',
    });
  });

  it('url_hash matches the request_logs row for the same request', async () => {
    const { record } = await forwardedRecord();
    const row = await (env as unknown as Env).DB.prepare(
      "SELECT url_hash FROM request_logs WHERE key_id = ? AND outcome = 'ALLOWED'",
    )
      .bind(TEST_KEY_ID)
      .all<{ url_hash: string }>();
    expect(row.results).toHaveLength(1);
    expect(record.payload.url_hash).toBe(row.results[0]!.url_hash);
  });

  it('carries no URL, query value, body, header value or session token', async () => {
    const { body, record } = await forwardedRecord();
    // The values did go through: the upstream got the request and the agent got a result.
    expect(body.status).toBe(200);
    const text = JSON.stringify(record);
    for (const forbidden of [HOST, '/orders/42', QUERY_VALUE, 'body-5e1d', HEADER_VALUE, 'X-Custom', TEST_SESS_TOKEN]) {
      expect(text).not.toContain(forbidden);
    }
  });

  it('changing any one field makes verification fail', async () => {
    const { record } = await forwardedRecord();
    const original = record.payload as unknown as Record<string, unknown>;
    const changes: Record<string, unknown> = {
      card_fingerprint: 'sha256:0000',
      key_id: 'key_someone_else',
      kid: 'k2',
      method: 'GET',
      outcome: 'REFUSED',
      request_id: 'req-other',
      rule: 'SSRF_BLOCKED',
      ts: FIXED_SEC + 1,
      upstream_status: 500,
      url_hash: '0'.repeat(64),
      v: 1,
      owner: 'someone-else',
      ancestor_key_id: 'key_some_ancestor',
      session_ref: 'f'.repeat(64),
      seq: 2,
      scope: 'refused',
    };
    // One change per field; a new field must add a case here.
    expect(Object.keys(changes).sort()).toEqual([...RECORD_V3_FIELDS]);
    const results: Array<[string, boolean]> = [];
    for (const [field, value] of Object.entries(changes)) {
      expect(original[field]).not.toEqual(value);
      results.push([field, await verifyActionRecord(spkiB64, record.sig, { ...original, [field]: value })]);
    }
    expect(results).toHaveLength(16);
    expect(results.filter(([, ok]) => ok)).toEqual([]);
  });

  it('adding or removing a field makes verification fail', async () => {
    const { record } = await forwardedRecord();
    const original = record.payload as unknown as Record<string, unknown>;
    expect(await verifyActionRecord(spkiB64, record.sig, { ...original, extra: 'someone' })).toBe(false);
    const { card_fingerprint: _dropped, ...withoutField } = original;
    expect(await verifyActionRecord(spkiB64, record.sig, withoutField)).toBe(false);
  });

  it('rejects a record missing a version-1 field even when its signature covers what is there', async () => {
    const { record } = await forwardedRecord();
    const { card_fingerprint: _dropped, ...partial } = record.payload as unknown as Record<string, unknown>;
    const sig = await signEd25519Message(pkcs8B64, canonicalRecordJson(partial));
    expect(await verifyEd25519Message(spkiB64, sig, canonicalRecordJson(partial))).toBe(true);
    expect(await verifyActionRecord(spkiB64, sig, partial)).toBe(false);
  });

  it('rejects a version this gateway does not know, even when correctly signed', async () => {
    const { record } = await forwardedRecord();
    const future = { ...(record.payload as unknown as Record<string, unknown>), v: 4 };
    const sig = await signEd25519Message(pkcs8B64, canonicalRecordJson(future));
    expect(await verifyEd25519Message(spkiB64, sig, canonicalRecordJson(future))).toBe(true);
    expect(await verifyActionRecord(spkiB64, sig, future)).toBe(false);
  });

  it('a version-1 record (made before owners existed) still verifies, on the gateway and in the SDK', async () => {
    const { record } = await forwardedRecord();
    const full = record.payload as unknown as Record<string, unknown>;
    const v1 = { ...Object.fromEntries(RECORD_V1_FIELDS.map((f) => [f, full[f]])), v: 1 };
    expect(Object.keys(v1).sort()).toEqual([...RECORD_V1_FIELDS]);
    const sig = await signEd25519Message(pkcs8B64, canonicalRecordJson(v1));
    expect(await verifyActionRecord(spkiB64, sig, v1)).toBe(true);
    const sdk = await verifyRecordLocally({ payload: v1, sig, public_key: spkiB64 } as unknown as SignedActionRecord, {
      trustedPublicKey: spkiB64,
    });
    expect(sdk).toEqual({ valid: true });
  });

  it('rejects a version-2 record without owner even when its signature covers what is there', async () => {
    const { record } = await forwardedRecord();
    const full = record.payload as unknown as Record<string, unknown>;
    const partial = {
      ...Object.fromEntries(RECORD_V2_FIELDS.filter((f) => f !== 'owner').map((f) => [f, full[f]])),
      v: 2,
    };
    const sig = await signEd25519Message(pkcs8B64, canonicalRecordJson(partial));
    expect(await verifyEd25519Message(spkiB64, sig, canonicalRecordJson(partial))).toBe(true);
    expect(await verifyActionRecord(spkiB64, sig, partial)).toBe(false);
    expect(
      await verifyRecordLocally({ payload: partial, sig } as unknown as SignedActionRecord, {
        trustedPublicKey: spkiB64,
      }),
    ).toEqual({
      valid: false,
      reason: 'MISSING_FIELD',
    });
  });

  it('a 404 from upstream is recorded as 404', async () => {
    const { record } = await forwardedRecord(404);
    expect(record.payload.upstream_status).toBe(404);
    expect(record.payload.outcome).toBe('ALLOWED');
  });

  it('carries no record when RECEIPTS_FOR_ALLOWED is unset (default)', async () => {
    mockDoh();
    mockUpstream(200);
    // Explicitly unset: a local .dev.vars (written by the quickstart) also reaches the test pool.
    const body = await call(URL_ALLOWED, { ...signingEnv(), RECEIPTS_FOR_ALLOWED: undefined });
    expect(body.status).toBe(200);
    expect(body.record).toBeUndefined();
  });
});

describe('record for a refused request [@security]', () => {
  const REFUSED_URL = 'https://127.0.0.1/admin';

  it('the denial_proof still verifies with the unchanged 5-field verifier', async () => {
    const body = await call(REFUSED_URL, signingEnv());
    expect(body.code).toBe('SSRF_BLOCKED');
    const dp = body.denial_proof as { payload: DenialPayload; sig: string };
    expect(Object.keys(dp.payload).sort()).toEqual(['block_reason', 'kid', 'request_id', 'session_id', 'timestamp']);
    expect(await verifyEd25519(spkiB64, dp.sig, dp.payload)).toBe(true);
  });

  it('also carries a record naming the key and the rule, which verifies', async () => {
    // Explicitly unset (a local .dev.vars can reach the pool): records cover refusals only.
    const body = await call(REFUSED_URL, { ...signingEnv(), RECEIPTS_FOR_ALLOWED: undefined });
    const record = body.record as SignedActionRecord;
    expect(record.payload).toMatchObject({
      v: 3,
      outcome: 'REFUSED',
      rule: 'SSRF_BLOCKED',
      key_id: TEST_KEY_ID,
      method: 'GET',
      upstream_status: null,
      card_fingerprint: null,
      owner: null,
      ancestor_key_id: null,
      seq: 1,
      scope: 'refused',
    });
    expect(await verifyActionRecord(spkiB64, record.sig, record.payload)).toBe(true);
    expect(JSON.stringify(record)).not.toContain('127.0.0.1');
    expect(JSON.stringify(record)).not.toContain(TEST_SESS_TOKEN);
  });

  it('carries neither proof nor record when no signing key is set (fail-open, unchanged)', async () => {
    const body = await call(REFUSED_URL, { DENIAL_SIGNING_KEY: '' });
    expect(body.code).toBe('SSRF_BLOCKED');
    expect(body.denial_proof).toBeUndefined();
    expect(body.record).toBeUndefined();
  });
});
