import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_USER_ID, TEST_KEY_ID, TEST_HMAC_SECRET, TEST_SESS_TOKEN, TEST_IP, TEST_NONCE,
  seedSession,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { TIMEOUTS } from '../../src/lib/constants';
import { _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';

// frozen test clock — see tests/mcp/sphyr_net.test.ts:97-114 for the
// canonical pattern. FIXED_EPOCH is the project convention name (per 92-PATTERNS.md).
const FIXED_EPOCH = new Date('2025-01-15T12:00:00.000Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);

function extractHandler(ip = TEST_IP): { handler: any; ctx: any } {
  const ctx = createExecutionContext();
  const handler = createToolExtractor<any, any>(
    registerSphyrNetTool,
    env as any,
    ip,
    ctx,
  );
  return { handler, ctx };
}

function mockDohAndUpstream() {
  fetchMock.get('https://cloudflare-dns.com')
.intercept({ path: /.*/ })
.reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
  fetchMock.get('https://external.example.com')
.intercept({ path: /.*/ })
.reply(200, '{"ok":true}');
}

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  _resetHmacSecretCacheForTesting(); // sphyr_net uses getHmacSecret — clear isolate cache before each test
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await resetTestState();
  await seedUser(TEST_USER_ID, 10.0);
  // seed console_keys.hmac_secret matching TEST_HMAC_SECRET so
  // phaseHmac's per-key D1 lookup returns the same value buildSig() uses to sign.
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await seedSession();
});

afterAll(() => {
  fetchMock.deactivate();
});

afterEach(() => {
  vi.useRealTimers();
  fetchMock.assertNoPendingInterceptors();
});

describe('Deterministic Replay Cases', () => {
  it('blocks a verbatim replay of the same signature (sequential) [@security]', async () => {
    mockDohAndUpstream(); // consumed by the first (successful) invocation

    const url = 'https://external.example.com/api/seq-replay';
    const mthd = 'GET';
    const ts = FIXED_SEC;
    const cat = 'test-call';
    const sig = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, '');

    // First invocation — should succeed
    const { handler: h1, ctx: ctx1 } = extractHandler();
    const first = await h1({
      url, mthd, cat, sig, ts, sess_token: TEST_SESS_TOKEN,
      body: undefined, headers: undefined, trace_id: ''
    });
    await waitOnExecutionContext(ctx1);
    expect(first.isError).toBeFalsy();

    // Second invocation with the exact same sig — must be blocked as SIG_INVALID
    const { handler: h2, ctx: ctx2 } = extractHandler();
    const second = await h2({
      url, mthd, cat, sig, ts, sess_token: TEST_SESS_TOKEN,
      body: undefined, headers: undefined, trace_id: ''
    });
    await waitOnExecutionContext(ctx2);

    expect(second.isError).toBe(true);
    const body = JSON.parse(second.content[0].text);
    expect(body.code).toBe('SIG_INVALID');
  });

  it('returns SIG_PROCESSING_ERROR when DO throws during replay check (fail-closed) [@security]', async () => {
    const url = 'https://external.example.com/api/kv-fail';
    const mthd = 'GET';
    const ts = FIXED_SEC;
    const cat = 'test-call';
    const sig = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, '');

    // Inject DO failure for SESSION_GUARD — session lookup (SESSIONS) still works
    const realSessionGuard = (env as any).SESSION_GUARD;
    (env as any).SESSION_GUARD = {
      idFromName: (_name: string) => ({ toString: () => 'fake-id' }),
      get: (_id: unknown) => ({
        claim: async (_sig: string, _ttlSec: number): Promise<boolean> => {
          throw new Error('DO unavailable');
        },
      }),
    };

    try {
      const { handler, ctx } = extractHandler();
      const result = await handler({
        url, mthd, cat, sig, ts, sess_token: TEST_SESS_TOKEN,
        body: undefined, headers: undefined, trace_id: ''
      });
      await waitOnExecutionContext(ctx);

      expect(result.isError).toBe(true);
      const body = JSON.parse(result.content[0].text);
      expect(body.code).toBe('SIG_PROCESSING_ERROR');
    } finally {
      (env as any).SESSION_GUARD = realSessionGuard;
    }
    // Note: no assertNoPendingInterceptors — no upstream mock was registered because
    // the pipeline fails at the replay cache (phase 02) before reaching the upstream call.
  });

  it('rejects a cross-session replay (valid sig for session A used in session B) [@security]', async () => {
    mockDohAndUpstream();

    // Session B: different token, different nonce
    const SESSION_B_TOKEN = 'sess_b_token_32bytes_padding_xxx';
    const SESSION_B_NONCE = 'nonce_b_different_from_test_nonce_32b';

    // seedSession stores under sess:${TEST_SESS_TOKEN} — seed B directly via KV
    const sessionAValue = await (env as any).SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    const parsed = JSON.parse(sessionAValue!);
    parsed.nonce = SESSION_B_NONCE;
    await (env as any).SESSIONS.put(`sess:${SESSION_B_TOKEN}`, JSON.stringify(parsed), {
      expirationTtl: 1800,
    });

    const url = 'https://external.example.com/api/cross-session';
    const mthd = 'GET';
    const ts = FIXED_SEC;
    const cat = 'test-call';

    // Build sig with session A's nonce (TEST_NONCE) — valid for session A
    const sig = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, '');

    // Send the sig with session B's token — pipeline looks up session B, finds nonce_B
    const { handler, ctx } = extractHandler();
    const result = await handler({
      url, mthd, cat, sig, ts,
      sess_token: SESSION_B_TOKEN,
      body: undefined, headers: undefined, trace_id: ''
    });
    await waitOnExecutionContext(ctx);

    expect(result.isError).toBe(true);
    const body = JSON.parse(result.content[0].text);
    // HMAC verification fails because nonce_B ≠ nonce_A in the HMAC payload
    expect(body.code).toBe('SIG_INVALID');

    // The upstream mock was not consumed because the pipeline fails at HMAC phase.
    // Reset interceptors before afterEach assertNoPendingInterceptors fires.
    fetchMock.deactivate();
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  it('enforces the TTL boundary: near-expiry sig accepted, just-expired sig rejected as SIG_EXPIRED ( item 4) [@security]', async () => {
    // RESEARCH.md Open Question #3: the TTL boundary is exercised by
    // constructing signatures at the edge of the CLOCK_SKEW_WINDOW_SEC window,
    // not by manipulating time. EPSILON (10s) is the jitter buffer to ensure
    // the near-expiry case is unambiguously inside and the just-expired case
    // is unambiguously outside, even under test runner latency.
    const EPSILON_SEC = 10;
    const windowSec = TIMEOUTS.CLOCK_SKEW_WINDOW_SEC;

    const url = 'https://external.example.com/api/ttl-boundary';
    const mthd = 'GET';
    const cat = 'test-call';

    // ── Sub-case (a): near-expiry — just INSIDE the window → should be ALLOWED
    mockDohAndUpstream();
    const tsNear = FIXED_SEC - windowSec + EPSILON_SEC;
    const sigNear = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, tsNear, cat, '');

    const { handler: hNear, ctx: ctxNear } = extractHandler();
    const nearResult = await hNear({
      url, mthd, cat, sig: sigNear, ts: tsNear, sess_token: TEST_SESS_TOKEN,
      body: undefined, headers: undefined, trace_id: ''
    });
    await waitOnExecutionContext(ctxNear);

    // Near-expiry sig passes timestamp phase (still inside window) and enters
    // the replay cache as a fresh request. Upstream call succeeds.
    expect(nearResult.isError).toBeFalsy();

    // ── Sub-case (b): just-expired — just OUTSIDE the window → should be REJECTED
    // No mockDohAndUpstream() here — phase 01 fails before reaching upstream.
    const tsExpired = FIXED_SEC - windowSec - EPSILON_SEC;
    const sigExpired = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, tsExpired, cat, '');

    const { handler: hExpired, ctx: ctxExpired } = extractHandler();
    const expiredResult = await hExpired({
      url, mthd, cat, sig: sigExpired, ts: tsExpired, sess_token: TEST_SESS_TOKEN,
      body: undefined, headers: undefined, trace_id: ''
    });
    await waitOnExecutionContext(ctxExpired);

    expect(expiredResult.isError).toBe(true);
    const expiredBody = JSON.parse(expiredResult.content[0].text);
    // CRITICAL: the error must be SIG_EXPIRED (from phase 01 timestamp gate),
    // NOT SIG_INVALID (from phase 02 replay cache). This proves the TTL bound
    // is enforced end-to-end by the timestamp phase and an expired sig cannot
    // reach the replay cache at all.
    expect(expiredBody.code).toBe('SIG_EXPIRED');
  });
});

// ─── TOCTOU correctness test  ────────────────────────────────
// ReplayCacheDO.claim() is backed by a Durable Object with input gate serialization.
// All 50 concurrent requests to the same key_id shard queue and execute sequentially.
// Exactly 1 claim() call returns notReplay=true (first to run); the remaining 49
// see the entry as already claimed and return notReplay=false (SIG_INVALID).
// The assertion successes === 1 is now architecturally correct and load-bearing.
describe('Chaos Audit: Replay Race Condition', () => {
  it('attempts to trigger a TOCTOU race condition for replay protection [@security]', async () => {
    mockDohAndUpstream(); // exactly 1 mock needed; DO input gate guarantees exactly 1 claim() succeeds

    const url = 'https://external.example.com/api/test';
    const mthd = 'GET';
    const ts = FIXED_SEC;
    const cat = 'test-call';

    // Identical signature for 50 concurrent requests
    const sig = await buildSig(url, mthd, undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, '');

    const concurrency = 50;
    const reqs = Array.from({ length: concurrency }).map(() => {
      const { handler, ctx } = extractHandler();
      const promise = handler({
        url, mthd, cat, sig, ts, sess_token: TEST_SESS_TOKEN, body: undefined, headers: undefined, trace_id: ''
      });
      return { promise, ctx };
    });

    const results = await Promise.all(reqs.map(r => r.promise));
    await Promise.all(reqs.map(r => waitOnExecutionContext(r.ctx)));

    let successes = 0;
    let replays = 0;

    for (const res of results) {
      if (!res.isError) {
        successes++;
      } else {
        const body = JSON.parse(res.content[0].text);
        if (body.code === 'SIG_INVALID') replays++;
      }
    }

    // DO input gate serializes — exactly 1 claim() succeeds.
    // If this assertion fails, replays=${replays} and successes=${successes} reveal whether
    // the DO input gate is broken (successes>1) or claims are never succeeding (successes=0).
    expect(successes).toBe(1); // DO input gate must serialize concurrent replays

    // Clear any unconsumed interceptors (only successes consume DoH+upstream mocks;
    // replays are blocked before reaching DNS). Reset before afterEach drain fires.
    fetchMock.deactivate();
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });
});
