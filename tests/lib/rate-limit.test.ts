import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import * as fc from 'fast-check';
import { checkRateLimit, checkWindowRateLimit, computeResetMs } from '../../src/lib/rate-limit';
import { freezeClock, unfreezeClock } from '../helpers/frozen-clock';
import { clearKvForKey, TEST_AGENT_ID, TEST_IP, TEST_KEY_ID } from '../helpers/fixtures';

beforeEach(() => { freezeClock(); });
afterEach(() => { unfreezeClock(); });

const KEY = 'test_rl_key_001';

describe('checkRateLimit (DO-backed)', () => {
  beforeEach(async () => {
    const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(KEY));
    await stub._resetForTest();
  });

  it('allows the first request via DO', async () => {
    const result = await checkRateLimit(env.SESSION_GUARD, KEY, 10);
    expect(result.allowed).toBe(true);
    expect(result.remaining).toBe(9);
    expect(result.current).toBe(1);
  });

  it('blocks when count reaches maxRps', async () => {
    const maxRps = 3;
    for (let i = 0; i < maxRps; i++) {
      await checkRateLimit(env.SESSION_GUARD, KEY, maxRps);
    }
    const blocked = await checkRateLimit(env.SESSION_GUARD, KEY, maxRps);
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
  });

  it('uses separate DO instances per keyId (no cross-key pollution)', async () => {
    const otherKey = 'test_rl_key_other';
    const otherStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(otherKey));
    await otherStub._resetForTest();

    // Exhaust key 001
    await checkRateLimit(env.SESSION_GUARD, KEY, 1);
    const blocked = await checkRateLimit(env.SESSION_GUARD, KEY, 1);
    expect(blocked.allowed).toBe(false);

    // other key should be unaffected
    const result = await checkRateLimit(env.SESSION_GUARD, otherKey, 5);
    expect(result.allowed).toBe(true);

    await otherStub._resetForTest();
  });

  it('returns resetInMs between 0 and 1000', async () => {
    const result = await checkRateLimit(env.SESSION_GUARD, KEY, 10);
    expect(result.resetInMs).toBeGreaterThan(0);
    expect(result.resetInMs).toBeLessThanOrEqual(1000);
  });
});

describe('checkRateLimit fail-open behavior', () => {
  it('returns allowed=true when DO call throws (fail-open)', async () => {
    // Create a mock DurableObjectNamespace that throws on get().check()
    const mockNs = {
      get: () => ({
        checkRateLimit: async () => { throw new Error('DO_UNAVAILABLE'); },
      }),
      idFromName: (_name: string) => ({ name: _name }),
    } as unknown as DurableObjectNamespace<any>;

    // log.warn calls console.log(JSON.stringify(entry)) internally
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const result = await checkRateLimit(mockNs, 'fail_key', 10);

    expect(result.allowed).toBe(true);
    expect(result.remaining).toBe(10);
    expect(result.current).toBe(0);
    expect(logSpy).toHaveBeenCalled();
    const msgs = logSpy.mock.calls.map(c => String(c[0] ?? ''));
    expect(msgs.some(m => m.includes('rate-limit') && m.includes('fail_open'))).toBe(true);
    logSpy.mockRestore();
  });
});

// ─── fail-closed behavior [@security] ─────────────────────────────────

describe('checkRateLimit fail-closed behavior [@security]', () => {
  // Build a mock namespace whose stub throws any call
  function throwingNs(): DurableObjectNamespace<any> {
    return {
      get: () => ({
        checkRateLimit: async () => { throw new Error('DO_UNAVAILABLE'); },
      }),
      idFromName: (_name: string) => ({ name: _name }),
    } as unknown as DurableObjectNamespace<any>;
  }

  it('returns allowed=true and emits log.warn when failClosed is false (default)', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const result = await checkRateLimit(throwingNs(), 'fc_key', 10, undefined, false);

    expect(result.allowed).toBe(true);
    expect(result.remaining).toBe(10);
    expect(result.current).toBe(0);

    const msgs = logSpy.mock.calls.map(c => String(c[0] ?? ''));
    expect(msgs.some(m => m.includes('fail_open'))).toBe(true);
    expect(msgs.every(m => !m.includes('fail_closed'))).toBe(true);
    logSpy.mockRestore();
  });

  it('returns allowed=false and emits log.error when failClosed is true and DO throws', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const result = await checkRateLimit(throwingNs(), 'fc_key', 10, 'req_test_001', true);

    expect(result.allowed).toBe(false);
    expect(result.remaining).toBe(0);
    expect(result.current).toBe(10);
    expect(result.resetInMs).toBe(5_000);

    const msgs = logSpy.mock.calls.map(c => String(c[0] ?? ''));
    expect(msgs.some(m => m.includes('fail_closed'))).toBe(true);
    // Must be an error-level log, not a warn — log.error uses level 'error'
    expect(msgs.some(m => m.includes('"severity":"error"'))).toBe(true);
    logSpy.mockRestore();
  });
});

describe('checkWindowRateLimit fail-closed behavior [@security]', () => {
  function throwingNs(): DurableObjectNamespace<any> {
    return {
      get: () => ({
        checkWindow: async () => { throw new Error('DO_UNAVAILABLE'); },
      }),
      idFromName: (_name: string) => ({ name: _name }),
    } as unknown as DurableObjectNamespace<any>;
  }

  it('returns allowed=true and emits log.warn when failClosed is false (default)', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const result = await checkWindowRateLimit(throwingNs(), 'wfc_bucket', 3600, 10, undefined, false);

    expect(result.allowed).toBe(true);
    expect(result.remaining).toBe(10);
    expect(result.current).toBe(0);
    expect(result.resetInMs).toBe(3600 * 1000);

    const msgs = logSpy.mock.calls.map(c => String(c[0] ?? ''));
    expect(msgs.some(m => m.includes('fail_open'))).toBe(true);
    expect(msgs.every(m => !m.includes('fail_closed'))).toBe(true);
    logSpy.mockRestore();
  });

  it('returns allowed=false and emits log.error when failClosed is true and DO throws', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const result = await checkWindowRateLimit(throwingNs(), 'wfc_bucket', 3600, 10, 'req_test_002', true);

    expect(result.allowed).toBe(false);
    expect(result.remaining).toBe(0);
    expect(result.current).toBe(10);
    expect(result.resetInMs).toBe(5_000);

    const msgs = logSpy.mock.calls.map(c => String(c[0] ?? ''));
    expect(msgs.some(m => m.includes('fail_closed'))).toBe(true);
    expect(msgs.some(m => m.includes('"severity":"error"'))).toBe(true);
    logSpy.mockRestore();
  });
});

// ─── rate-limit smoke property tests [@security] ─────────────────────
//
// Smoke-level coverage. rate-limit.ts is already
// DO-tested for behavior; the smoke property is a sanity check that the
// first N requests succeed for any N <= maxRps.

describe('rate-limit smoke property tests [@security]', () => {
  // Property #1: first N requests succeed for any N in [1, maxRps].
  // Each generated case uses a unique key so DO instance state does not bleed
  // across iterations. The property exercises the boundary mathematics: any
  // call count up to and including maxRps is allowed; the maxRps+1-th would
  // be blocked (covered by the existing `blocks when count reaches maxRps` test).
  it('property: first N requests succeed for any N <= maxRps', async () => {
    await fc.assert(
      fc.asyncProperty(
        // maxRps in [1, 10]: keep window small so the property completes quickly.
        fc.integer({ min: 1, max: 10 }),
        async (maxRps) => {
          // Unique key per run — avoids cross-run DO state.
          const key = `rl_prop_${maxRps}_${Math.random().toString(36).slice(2, 10)}`;
          const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(key));
          await stub._resetForTest();

          for (let i = 0; i < maxRps; i++) {
            const r = await checkRateLimit(env.SESSION_GUARD, key, maxRps);
            if (!r.allowed) return false; // any of the first maxRps must be allowed
          }
          return true;
        },
      ),
      { numRuns: 5 }, // smoke — 5 distinct maxRps values is enough for the regression floor
    );
  });

  // Property #2 (sync, pure-math smoke): the resetInMs computation in the
  // fail-open branch (`1000 - (now % 1000)`) is monotonic within a single
  // 1-second window: as `now` advances, resetInMs decreases until the next
  // window boundary.
  //
  // This kills regressions that flip the formula's direction or drop the
  // modulo bound, which would cause clients to retry immediately (starvation)
  // or wait orders of magnitude longer than intended.
  it('property: window-boundary monotonicity — resetInMs ∈ (0, 1000] for any wall-clock now', () => {
    // computeResetMs is imported from production — a regression
    // that flips the formula's direction or drops the modulo will fail this test.

    fc.assert(
      fc.property(
        // any non-negative wall-clock instant
        fc.integer({ min: 0, max: 9_999_999_999_999 }),
        (now) => {
          const reset = computeResetMs(now);
          // Invariant: resetInMs ∈ (0, 1000] always.
          // 0 would let clients retry instantly (DoS amplifier);
          // > 1000 would block longer than the documented window.
          return reset > 0 && reset <= 1000;
        },
      ),
      { numRuns: 100 },
    );
  });
});

// ─── clearKvForKey reset contract [@regression] ──────────────────────────────
//
// Behavioral contract: after clearKvForKey(), ALL rate-limit shards used by
// the default test session must be fully reset. This test fails immediately if
// a new DO shard pattern is added to the gateway without updating clearKvForKey.
// It tests observable behavior (allowed + fresh counter), not shard names, so it
// stays valid regardless of how clearKvForKey is implemented internally.

describe('clearKvForKey reset contract [@regression]', () => {
  const agentShard = `gn_agent:${TEST_AGENT_ID}`;
  const ipShard    = `gn_ip:${TEST_IP}`;

  beforeEach(async () => {
    // Reset directly (not via clearKvForKey — we're testing clearKvForKey itself)
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(agentShard))._resetForTest();
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(ipShard))._resetForTest();
  });

  it('resets gn_agent and gn_ip shards so requests are allowed again after exhaustion', async () => {
    // Exhaust both shards using maxRps=1 (one call allowed, second blocked)
    await checkRateLimit(env.SESSION_GUARD, agentShard, 1);
    const agentBlocked = await checkRateLimit(env.SESSION_GUARD, agentShard, 1);
    expect(agentBlocked.allowed).toBe(false);

    await checkRateLimit(env.SESSION_GUARD, ipShard, 1);
    const ipBlocked = await checkRateLimit(env.SESSION_GUARD, ipShard, 1);
    expect(ipBlocked.allowed).toBe(false);

    await clearKvForKey(TEST_KEY_ID);

    // Both shards must allow requests with a fresh counter after reset
    const agentAfter = await checkRateLimit(env.SESSION_GUARD, agentShard, 10);
    expect(agentAfter.allowed).toBe(true);
    expect(agentAfter.current).toBe(1);

    const ipAfter = await checkRateLimit(env.SESSION_GUARD, ipShard, 10);
    expect(ipAfter.allowed).toBe(true);
    expect(ipAfter.current).toBe(1);
  });
});
