// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Run bundles (WP8): one file for one session's records, verified offline.
 *
 * A real run: four requests through the real sphyr_net tool and 12-phase pipeline (two
 * forwarded to a mocked upstream, two refused), signed with a key generated here. The
 * records the client got back are bundled with the SDK's buildRunBundle and checked with
 * verifyRunBundle against that key alone, as `public-keys/` would supply it.
 *
 * Then: an edited record, a removed record (middle and first) and a moved record each
 * make the bundle fail, with the exact problem pinned. Version-1 and version-2 records
 * still verify one by one, and a bundle holding one says it has no sequence number.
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
  sessionReference,
  signEd25519Message,
  type DenialPayload,
} from '../../src/lib/crypto';
import {
  RECORD_V1_FIELDS,
  RECORD_V2_FIELDS,
  RECORD_V3_FIELDS,
  allocateRecordSeq,
  canonicalRecordJson,
  verifyActionRecord,
  type SignedActionRecord,
} from '../../src/lib/records';
import { verifyRecordLocally } from '../../sdk/ts/verify';
import { buildRunBundle, verifyRunBundle, type RunBundle } from '../../sdk/ts/run-bundle';
import type { ActionRecord } from '../../sdk/ts/errors';
import type { Env } from '../../src/types';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);
const CF_DOH = 'https://cloudflare-dns.com';
const HOST = 'external.example.com';
const SSRF_HOST = '127.0.0.1';

type Args = { url: string; mthd: 'GET'; cat: string; sig: string; ts: number; sess_token: string; trace_id?: string };
type Result = { content: Array<{ type: string; text: string }>; isError?: boolean };

let pkcs8B64: string;
let spkiB64: string;

/** DNS answers are cached by the gateway after the first lookup, so only the first forward needs them. */
function mockForward(status: number, dns = true): void {
  if (dns) mockDns();
  fetchMock.get(`https://${HOST}`).intercept({ path: /.*/ }).reply(status, '{"ok":true}');
}

function mockDns(): void {
  const answer = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
  const empty = JSON.stringify({ Status: 0, Answer: [] });
  const byName = { path: new RegExp(`dns-query.*name=${encodeURIComponent(HOST)}`) };
  fetchMock.get(CF_DOH).intercept(byName).reply(200, answer);
  fetchMock.get(CF_DOH).intercept(byName).reply(200, empty);
}

async function call(url: string, envOverrides: Partial<Env>, requestId: string): Promise<Record<string, unknown>> {
  const sig = await buildSig(url, 'GET', undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, FIXED_SEC, 'test', '');
  const ctx = createExecutionContext();
  const testEnv = { ...(env as unknown as Env), ...envOverrides };
  const handler = createToolExtractor<Args, Result>(registerSphyrNetTool, testEnv, TEST_IP, ctx, requestId);
  const result = await handler({
    url,
    mthd: 'GET',
    cat: 'test',
    sig,
    ts: FIXED_SEC,
    sess_token: TEST_SESS_TOKEN,
    trace_id: '',
  });
  await waitOnExecutionContext(ctx);
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

const signingEnv = (allowed: boolean): Partial<Env> => ({
  DENIAL_SIGNING_KEY: pkcs8B64,
  DENIAL_PUBLIC_KEY_SPKI: spkiB64,
  RECEIPTS_FOR_ALLOWED: allowed ? 'true' : undefined,
});

/**
 * A real run of four requests in one session: forwarded, refused, forwarded (404), refused.
 * Each URL differs so the per-request signatures differ (the replay cache is real).
 * Returns what the client got back, in the order it got it.
 */
async function realRun(): Promise<{ bodies: Array<Record<string, unknown>>; records: SignedActionRecord[] }> {
  const bodies: Array<Record<string, unknown>> = [];
  mockForward(200);
  bodies.push(await call(`https://${HOST}/a`, signingEnv(true), 'req-run-1'));
  bodies.push(await call(`https://${SSRF_HOST}/b`, signingEnv(true), 'req-run-2'));
  mockForward(404, false);
  bodies.push(await call(`https://${HOST}/c`, signingEnv(true), 'req-run-3'));
  bodies.push(await call(`https://${SSRF_HOST}/d`, signingEnv(true), 'req-run-4'));
  const records = bodies.map((b) => b.record as SignedActionRecord);
  expect(records).toHaveLength(4);
  for (const r of records) expect(r).toBeDefined();
  return { bodies, records };
}

/** The bundle as written to disk and read back: a deep copy the tests can tamper with. */
function asFile(bundle: RunBundle): RunBundle {
  return JSON.parse(JSON.stringify(bundle)) as RunBundle;
}

async function verify(bundle: unknown): ReturnType<typeof verifyRunBundle> {
  return verifyRunBundle(bundle, { k1: spkiB64 });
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
  await clearKvForKey(); // also resets the key's SessionGuardDO shard, record counters included
  await seedSession({ owner: 'team-payments', card_fingerprint: `sha256:${'c'.repeat(64)}` });
});

afterEach(() => {
  vi.useRealTimers();
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('a real run verifies as one bundle [@security]', () => {
  it('numbers the records of a session 1..n and binds each to the session', async () => {
    const { bodies, records } = await realRun();
    expect(bodies.map((b) => b.code ?? b.status)).toEqual([200, 'SSRF_BLOCKED', 404, 'SSRF_BLOCKED']);
    const sessionRef = await sessionReference(TEST_SESS_TOKEN, (env as unknown as Env).LOG_SALT);
    expect(records.map((r) => r.payload.seq)).toEqual([1, 2, 3, 4]);
    for (const r of records) {
      expect(Object.keys(r.payload).sort()).toEqual([...RECORD_V3_FIELDS]);
      expect(r.payload).toMatchObject({ v: 3, session_ref: sessionRef, scope: 'all', key_id: TEST_KEY_ID });
      expect(await verifyActionRecord(spkiB64, r.sig, r.payload)).toBe(true);
    }
    // The refusal receipt and the record name the same session, and neither holds the token.
    const dp = bodies[1]!.denial_proof as { payload: DenialPayload };
    expect(dp.payload.session_id).toBe(sessionRef);
    expect(JSON.stringify(records)).not.toContain(TEST_SESS_TOKEN);
  });

  it('the bundle of that run verifies offline with only the public key', async () => {
    const { records } = await realRun();
    // The client may hold its records in any order; the bundle puts them in sequence.
    const bundle = asFile(buildRunBundle([records[2], records[0], records[3], records[1]]));
    expect(bundle.records).toHaveLength(4);
    expect(bundle).toMatchObject({
      key_id: TEST_KEY_ID,
      owner: 'team-payments',
      card_fingerprint: `sha256:${'c'.repeat(64)}`,
      scope: 'all',
    });
    const result = await verify(bundle);
    expect(result).toEqual({
      valid: true,
      summary: {
        keyId: TEST_KEY_ID,
        sessionRef: bundle.session_ref,
        owner: 'team-payments',
        cardFingerprint: `sha256:${'c'.repeat(64)}`,
        scope: 'all',
        count: 4,
        allowed: 2,
        refused: 2,
        firstTs: FIXED_SEC,
        lastTs: FIXED_SEC,
        cancellations: 0,
        unresolvedCancellations: [],
      },
    });
  });

  it('fails against any other key', async () => {
    const { records } = await realRun();
    const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const otherSpki = btoa(
      String.fromCharCode(...new Uint8Array((await crypto.subtle.exportKey('spki', other.publicKey)) as ArrayBuffer)),
    );
    const result = await verifyRunBundle(asFile(buildRunBundle(records)), { k1: otherSpki });
    expect(result.valid).toBe(false);
    if (result.valid) return;
    expect(result.problems).toHaveLength(4);
    expect(result.problems.every((p) => p.reason === 'RECORD_INVALID' && p.detail === 'KEY_MISMATCH')).toBe(true);
  });
});

describe('tampering with the bundle is detected [@security]', () => {
  it('an edited record fails its signature', async () => {
    const { records } = await realRun();
    const bundle = asFile(buildRunBundle(records));
    expect(bundle.records).toHaveLength(4);
    // Turn the second record (a refusal) into a forwarded request.
    bundle.records[1]!.payload.outcome = 'ALLOWED';
    bundle.records[1]!.payload.rule = null;
    // Its number is no longer trusted either, so number 2 is reported missing as well.
    expect(await verify(bundle)).toEqual({
      valid: false,
      problems: [
        { reason: 'RECORD_INVALID', index: 1, detail: 'SIGNATURE_MISMATCH' },
        { reason: 'SEQUENCE_GAP', missing: [2] },
      ],
    });
  });

  it('a removed record leaves a gap', async () => {
    const { records } = await realRun();
    const bundle = asFile(buildRunBundle(records));
    expect(bundle.records).toHaveLength(4);
    bundle.records.splice(1, 1);
    expect(bundle.records).toHaveLength(3);
    expect(await verify(bundle)).toEqual({ valid: false, problems: [{ reason: 'SEQUENCE_GAP', missing: [2] }] });
  });

  it('removing the first record is detected too: a session starts at 1', async () => {
    const { records } = await realRun();
    const bundle = asFile(buildRunBundle(records));
    expect(bundle.records).toHaveLength(4);
    bundle.records.shift();
    expect(bundle.records).toHaveLength(3);
    expect(await verify(bundle)).toEqual({ valid: false, problems: [{ reason: 'SEQUENCE_GAP', missing: [1] }] });
  });

  it('a moved record is out of order', async () => {
    const { records } = await realRun();
    const bundle = asFile(buildRunBundle(records));
    expect(bundle.records).toHaveLength(4);
    const [second, third] = [bundle.records[1]!, bundle.records[2]!];
    bundle.records[1] = third;
    bundle.records[2] = second;
    expect(bundle.records.map((r) => r.payload.seq)).toEqual([1, 3, 2, 4]);
    expect(await verify(bundle)).toEqual({ valid: false, problems: [{ reason: 'OUT_OF_ORDER', index: 2 }] });
  });

  it('a header that does not match the signed records is detected', async () => {
    const { records } = await realRun();
    const bundle = asFile(buildRunBundle(records));
    bundle.owner = 'someone-else';
    const result = await verify(bundle);
    expect(result.valid).toBe(false);
    if (result.valid) return;
    expect(result.problems).toHaveLength(4);
    expect(result.problems).toEqual(
      [0, 1, 2, 3].map((index) => ({ reason: 'HEADER_MISMATCH', index, field: 'owner' })),
    );
  });
});

describe('scope, counters and older records', () => {
  it('a gateway that records refusals only says so in every record', async () => {
    const body = await call(`https://${SSRF_HOST}/x`, signingEnv(false), 'req-scope');
    const record = body.record as SignedActionRecord;
    expect(record.payload).toMatchObject({ seq: 1, scope: 'refused' });
    const result = await verify(asFile(buildRunBundle([record])));
    expect(result.valid).toBe(true);
    if (result.valid) expect(result.summary.scope).toBe('refused');
  });

  it('counts each session separately, starting at 1, in the key shard', async () => {
    const ns = (env as unknown as Env).SESSION_GUARD;
    expect(await allocateRecordSeq(ns, TEST_KEY_ID, 'sess-ref-a')).toBe(1);
    expect(await allocateRecordSeq(ns, TEST_KEY_ID, 'sess-ref-a')).toBe(2);
    expect(await allocateRecordSeq(ns, TEST_KEY_ID, 'sess-ref-b')).toBe(1);
    expect(await allocateRecordSeq(ns, TEST_KEY_ID, 'sess-ref-a')).toBe(3);
  });

  it('returns null, never throws, when the counter cannot be reached', async () => {
    const broken = {
      idFromName: () => {
        throw new Error('unreachable');
      },
    } as unknown as Env['SESSION_GUARD'];
    expect(await allocateRecordSeq(broken, TEST_KEY_ID, 'sess-ref-a')).toBeNull();
  });

  it('version-1 and version-2 records still verify one by one, and a bundle of them has no sequence', async () => {
    const { records } = await realRun();
    const full = records[0]!.payload as unknown as Record<string, unknown>;
    const pick = (fields: readonly string[]): Record<string, unknown> =>
      Object.fromEntries(fields.map((f) => [f, full[f]]));
    const v1 = { ...pick(RECORD_V1_FIELDS), v: 1 };
    const v2 = { ...pick(RECORD_V2_FIELDS), v: 2 };
    const older: SignedActionRecord[] = [];
    for (const payload of [v1, v2]) {
      const sig = await signEd25519Message(pkcs8B64, canonicalRecordJson(payload));
      expect(await verifyActionRecord(spkiB64, sig, payload)).toBe(true);
      const record = { payload, sig, public_key: spkiB64 } as unknown as SignedActionRecord;
      expect(await verifyRecordLocally(record, { trustedPublicKey: spkiB64 })).toEqual({ valid: true });
      older.push(record);
    }
    expect(older).toHaveLength(2);
    const bundle = asFile(buildRunBundle(records));
    bundle.records = [older[0] as unknown as ActionRecord, ...bundle.records];
    expect(await verify(bundle)).toEqual({ valid: false, problems: [{ reason: 'NO_SEQUENCE', index: 0 }] });
  });
});
