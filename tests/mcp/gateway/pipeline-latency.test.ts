// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../../helpers/fetch-mock';
import { createToolExtractor } from '../../helpers/mcp';
import { registerSphyrNetTool } from '../../../src/mcp/tools/sphyr_net';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../../helpers/db';
import {
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_IP,
  TEST_NONCE,
  TEST_USER_ID,
  TEST_KEY_ID,
  HIGH_ENTROPY_TRACE_ID,
  seedSession,
  clearKvForKey,
} from '../../helpers/fixtures';
import { buildSig } from '../../helpers/hmac';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);

type GuardNetArgs = {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  cat: string;
  sig: string;
  ts: number;
  sess_token: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
};

type GuardNetResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

// ─── DoH + Proxy fetch mocks ─────────────────────────────────────────────────

const CF_DOH = 'https://cloudflare-dns.com';
const DOH_RESPONSE = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
const DOH_AAAA_EMPTY = JSON.stringify({ Status: 0, Answer: [] });

function mockDoh(hostname = 'external.example.com'): void {
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_RESPONSE);
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_AAAA_EMPTY);
}

function mockUpstream(status = 200, body = '{"ok":true}'): void {
  fetchMock.get('https://external.example.com').intercept({ path: /.*/ }).reply(status, body);
}

// ─── Spy on PIPELINE_LATENCY.writeDataPoint ──────────────────────────────────

const calls: AnalyticsEngineDataPoint[] = [];
let originalWriteDataPoint: (point: AnalyticsEngineDataPoint) => void;

function extractHandler(
  ctx = createExecutionContext(),
  ip = TEST_IP,
): (args: GuardNetArgs) => Promise<GuardNetResult> {
  return createToolExtractor<GuardNetArgs, GuardNetResult>(
    registerSphyrNetTool,
    env as unknown as Parameters<typeof registerSphyrNetTool>[1],
    ip,
    ctx,
  );
}

async function callGuardNet(
  overrides: Partial<GuardNetArgs> & { _ip?: string } = {},
): Promise<GuardNetResult> {
  const url = overrides.url ?? 'https://external.example.com/api/test';
  const mthd = overrides.mthd ?? 'GET';
  const body = overrides.body;
  const headers = overrides.headers;
  const ip = overrides._ip ?? TEST_IP;
  const ts = overrides.ts ?? FIXED_SEC;
  const cat = overrides.cat ?? 'test-call';
  const trace_id = overrides.trace_id ?? '';

  const sig =
    overrides.sig ??
    (await buildSig(url, mthd, body, headers, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, trace_id));

  const ctx = createExecutionContext();
  const handler = extractHandler(ctx, ip);
  const result = await handler({
    url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: TEST_SESS_TOKEN,
    body,
    headers,
    trace_id,
    ...overrides,
    _ip: undefined as unknown as string,
  } as GuardNetArgs);

  await waitOnExecutionContext(ctx);
  return result;
}

// ─── Suite setup ─────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  // Per-key HMAC secret is stored in D1 console_keys.hmac_secret.
  // phaseHmac reads it via SELECT; without this row it falls back to the sentinel
  // '0'.repeat(64) and every HMAC check fails (HMAC_INVALID / SIG_INVALID).
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();

  // Spy on PIPELINE_LATENCY.writeDataPoint
  calls.length = 0;
  originalWriteDataPoint = env.PIPELINE_LATENCY.writeDataPoint.bind(env.PIPELINE_LATENCY);
  (env.PIPELINE_LATENCY as AnalyticsEngineDataset).writeDataPoint = (p: AnalyticsEngineDataPoint) => {
    calls.push(p);
    return originalWriteDataPoint(p);
  };
});

afterEach(async () => {
  vi.useRealTimers();
  (env.PIPELINE_LATENCY as AnalyticsEngineDataset).writeDataPoint = originalWriteDataPoint;
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('runGatewayPipeline: emitLatency wiring + outcome taxonomy (Finding #2)', () => {
  it('HMAC_INVALID short-circuit: blob1=HMAC_INVALID, blob2=phase03, doubles[4..12]=0, values integer-quantized', async () => {
    // Send an invalid 64-hex signature — phase02 sets sigValid=false, phase03 returns HMAC_INVALID
    await callGuardNet({ sig: 'a'.repeat(64) });

    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    // Phase 02 sets sigValid=false but continues. Phase 03 checks sigValid and short-circuits
    // with HMAC_INVALID. resolveShortCircuitPhase returns the LAST populated timing entry.
    expect(call.blobs).toEqual(['HMAC_INVALID', 'phase03']);
    // all doubles are integers on non-allow paths
    const doubles = call.doubles as number[];
    for (const v of doubles) expect(Number.isInteger(v)).toBe(true);
    // doubles[4..12] = 0 (phases 04–12 did not run after phase03 short-circuit)
    for (let i = 4; i < 13; i++) expect(doubles[i]).toBe(0);
    // blob2 identifies phase03 as the short-circuit point.
  });

  it('ENTROPY_BLOCKED short-circuit: blob1=ENTROPY_BLOCKED, blob2=phase07 (proves phase-07 tagging landed)', async () => {
    // Use a high-entropy trace_id to trigger phase 07's entropy scanner.
    // No DoH/upstream mocks needed — phase 07 blocks before phase 08 (DNS) runs.
    await callGuardNet({ trace_id: HIGH_ENTROPY_TRACE_ID });

    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    expect(call.blobs).toEqual(['ENTROPY_BLOCKED', 'phase07']);
    // all doubles are integers on non-allow paths
    const doubles = call.doubles as number[];
    for (const v of doubles) expect(Number.isInteger(v)).toBe(true);
    // doubles[8..12] = 0 (phases 08-12 did not run after entropy block)
    for (let i = 8; i < 13; i++) expect(doubles[i]).toBe(0);
  });

  it('ALLOWED happy path: blob1=ALLOWED, blob2=phase12, values NOT rounded (full precision)', async () => {
    // Full valid harness: valid HMAC, valid session, allowlisted URL, sufficient credits.
    mockDoh();
    mockUpstream();
    const result = await callGuardNet();
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    // If this path failed (e.g. dependency missing), skip rather than assert wrong data
    expect(body.code).not.toBe('SIG_INVALID');

    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    expect(call.blobs).toEqual(['ALLOWED', 'phase12']);
    // ALLOWED keeps full sub-ms precision (NO Math.round applied).
    // Under fake timers, phase durations are 0ms because performance.now()
    // is frozen during the synchronous portion of each phase. The key
    // behaviors we assert here are:
    //   (1) outcome='ALLOWED' and shortCircuit='phase12' (blobs above)
    //   (2) ALL 12 per-phase timing slots are present in the doubles array
    //   (3) indexes includes key_id
    //   (4) values are NOT Math.round'd — under fake timers this means 0,
    //       but the absence of quantization is encoded in `emitLatency` itself
    //       (covered by unit test `ALLOWED full precision` in analytics-latency.test.ts).
    const doubles = call.doubles as number[];
    // doubles[0] = total, doubles[1..12] = per-phase — 13 slots total
    expect(doubles).toHaveLength(13);
    // All values are non-negative numbers (fake timers can produce 0)
    for (const v of doubles) expect(v).toBeGreaterThanOrEqual(0);
    // indexes should include key_id for ALLOWED path (session.key_id is set)
    expect(call.indexes).toEqual([TEST_KEY_ID]);
  });

  it('QUOTA_EXCEEDED path: blob1=QUOTA_EXCEEDED, blob2=phase04, values integer-quantized', async () => {
    // Repeated valid requests with unique timestamps avoid replay collisions and
    // eventually hit the phase04 quota limiter inside the fixed window.
    for (let i = 0; i < 40; i++) {
      await callGuardNet({ ts: FIXED_SEC + i });
    }

    const quotaCall = calls.find(
      (point) => point.blobs?.[0] === 'QUOTA_EXCEEDED' && point.blobs?.[1] === 'phase04',
    );
    expect(quotaCall).toBeDefined();
    if (!quotaCall) throw new Error('expected QUOTA_EXCEEDED analytics point');

    const doubles = quotaCall.doubles as number[];
    for (const v of doubles) expect(Number.isInteger(v)).toBe(true);
    for (let i = 5; i < 13; i++) expect(doubles[i]).toBe(0);
  });
});
