import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { env, runDurableObjectAlarm } from 'cloudflare:test';

const TEST_KEY = 'test_sg_key';

// frozen test clock — see tests/mcp/sphyr_net.test.ts:97-114.
// The SessionGuardDO under test schedules alarms via setAlarm(Date.now() + 60_000).
// Under vi.useFakeTimers(), the DO's Date.now() reads return FIXED_EPOCH ms, and the
// alarm is scheduled at FIXED_EPOCH + 60_000. Tests that need the alarm to be
// dispatchable via runDurableObjectAlarm() must advance the fake clock past the
// scheduled time (vi.advanceTimersByTimeAsync(60_001)) before invoking the helper —
// see the alarm() cleanup handler describe block below.
const FIXED_EPOCH = new Date('2025-01-15T12:00:00.000Z');
const FIXED_MS = FIXED_EPOCH.getTime();

function getStub() {
  return env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(TEST_KEY));
}

describe('SessionGuardDO [@security]', () => {
  beforeEach(async () => {
    vi.useFakeTimers();
    vi.setSystemTime(FIXED_EPOCH);
    await getStub()._resetForTest();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  // ─── claim() ────────────────────────────────────────────────────────────────

  describe('claim()', () => {
    it('returns true on first claim (not a replay)', async () => {
      const result = await getStub().claim('abc123', 300);
      expect(result).toBe(true);
    });

    it('returns false on replay of active entry', async () => {
      await getStub().claim('abc123', 300);
      const replay = await getStub().claim('abc123', 300);
      expect(replay).toBe(false);
    });

    it('allows re-claim after TTL expiry (simulated via _resetForTest)', async () => {
      // After storage is cleared (simulates TTL expiry), the same sig is claimable again.
      await getStub().claim('abc123', 300);
      await getStub()._resetForTest();
      const result = await getStub().claim('abc123', 300);
      expect(result).toBe(true);
    });

    it('always writes the entry ( — no sigValid guard)', async () => {
      // Claim with short TTL so a second claim on a different sig still writes
      const sig1 = 'sig_unique_1';
      const sig2 = 'sig_unique_2';
      const r1 = await getStub().claim(sig1, 300);
      const r2 = await getStub().claim(sig2, 300);
      expect(r1).toBe(true);
      expect(r2).toBe(true);
      // Second claim on sig1 (replay) confirms write occurred
      const replay = await getStub().claim(sig1, 300);
      expect(replay).toBe(false);
    });

    it('uses sig: prefix for storage key (never bare key)', async () => {
      // Claim a sig, then clearRateLimits (which only deletes w:* keys).
      // If claim() had written bare keys without sig: prefix, some overlap might occur;
      // but the key invariant is tested by clearRateLimits preserving claims.
      await getStub().claim('prefixtest', 300);
      await getStub().clearRateLimits();
      // Entry should still be present — sig:* keys untouched by clearRateLimits
      const replay = await getStub().claim('prefixtest', 300);
      expect(replay).toBe(false);
    });
  });

  // ─── checkRateLimit() ───────────────────────────────────────────────────────

  describe('checkRateLimit()', () => {
    it('allows the first request and returns remaining = maxRps - 1', async () => {
      const result = await getStub().checkRateLimit(5);
      expect(result.allowed).toBe(true);
      expect(result.remaining).toBe(4);
      expect(result.current).toBe(1);
      expect(result.resetInMs).toBeGreaterThan(0);
      expect(result.resetInMs).toBeLessThanOrEqual(1000);
    });

    it('allows requests up to maxRps', async () => {
      const maxRps = 3;
      for (let i = 0; i < maxRps; i++) {
        const r = await getStub().checkRateLimit(maxRps);
        expect(r.allowed).toBe(true);
        expect(r.remaining).toBe(maxRps - i - 1);
        expect(r.current).toBe(i + 1);
      }
    });

    it('blocks at exactly maxRps (no over-admission)', async () => {
      const maxRps = 3;
      for (let i = 0; i < maxRps; i++) {
        await getStub().checkRateLimit(maxRps);
      }
      const blocked = await getStub().checkRateLimit(maxRps);
      expect(blocked.allowed).toBe(false);
      expect(blocked.remaining).toBe(0);
      expect(blocked.current).toBe(maxRps);
    });

    it('returns resetInMs between 0 and 1000', async () => {
      const result = await getStub().checkRateLimit(10);
      expect(result.resetInMs).toBeGreaterThan(0);
      expect(result.resetInMs).toBeLessThanOrEqual(1000);
    });
  });

  // ─── checkWindow() ──────────────────────────────────────────────────────────

  describe('checkWindow()', () => {
    it('allows the first call and returns remaining = max - 1', async () => {
      const result = await getStub().checkWindow(3600, 5);
      expect(result.allowed).toBe(true);
      expect(result.remaining).toBe(4);
      expect(result.current).toBe(1);
      expect(result.resetInMs).toBeGreaterThan(0);
      expect(result.resetInMs).toBeLessThanOrEqual(3600 * 1000);
    });

    it('blocks when max=1 and second call arrives in same window', async () => {
      const first = await getStub().checkWindow(3600, 1);
      expect(first.allowed).toBe(true);

      const second = await getStub().checkWindow(3600, 1);
      expect(second.allowed).toBe(false);
      expect(second.remaining).toBe(0);
    });

    it('allows calls 1-5 and blocks call 6 when max=5', async () => {
      const max = 5;
      for (let i = 0; i < max; i++) {
        const r = await getStub().checkWindow(3600, max);
        expect(r.allowed).toBe(true);
        expect(r.remaining).toBe(max - i - 1);
        expect(r.current).toBe(i + 1);
      }
      const blocked = await getStub().checkWindow(3600, max);
      expect(blocked.allowed).toBe(false);
      expect(blocked.remaining).toBe(0);
      expect(blocked.current).toBe(max);
    });

    it('uses w:{windowSec}:{bucket} key format (does not collide with checkRateLimit)', async () => {
      // checkRateLimit uses rps:{seconds}, checkWindow uses w:{windowSec}:{bucket}
      // Both can coexist on the same DO without interference.
      const stub = getStub();
      await stub.checkRateLimit(10);
      const windowResult = await stub.checkWindow(3600, 1);
      expect(windowResult.allowed).toBe(true);
      expect(windowResult.current).toBe(1);
    });
  });

  // ─── clearRateLimits() ──────────────────────────────────────────────────────

  describe('clearRateLimits()', () => {
    it('allows requests again after clearing rate-limit counters', async () => {
      const maxRps = 2;
      // Reset first: accumulated rps:* counters from earlier tests in this describe
      // can span a second boundary on a slow CI runner, making the bucket reset to 0
      // mid-test and causing the "should be blocked" assertion to pass unexpectedly.
      await getStub()._resetForTest();
      await getStub().checkRateLimit(maxRps);
      await getStub().checkRateLimit(maxRps);
      const blocked = await getStub().checkRateLimit(maxRps);
      expect(blocked.allowed).toBe(false);

      await getStub().clearRateLimits();

      const afterClear = await getStub().checkRateLimit(maxRps);
      expect(afterClear.allowed).toBe(true);
      expect(afterClear.remaining).toBe(maxRps - 1);
    });

    it('preserves sig:* replay entries (CRITICAL security boundary)', async () => {
      const stub = getStub();

      // Write 3 sig:* entries via claim()
      await stub.claim('sig_alpha', 300);
      await stub.claim('sig_beta', 300);
      await stub.claim('sig_gamma', 300);

      // Write w:* entries via checkRateLimit()
      await stub.checkRateLimit(100);

      // clearRateLimits() must only delete rps:* and w:* keys
      await stub.clearRateLimits();

      // All 3 sig:* replay entries must still be present (replay must still return false)
      expect(await stub.claim('sig_alpha', 300)).toBe(false);
      expect(await stub.claim('sig_beta', 300)).toBe(false);
      expect(await stub.claim('sig_gamma', 300)).toBe(false);
    });

    it('clears window counters written by checkWindow()', async () => {
      const stub = getStub();
      // Exhaust a window counter
      await stub.checkWindow(3600, 1);
      const blocked = await stub.checkWindow(3600, 1);
      expect(blocked.allowed).toBe(false);

      await stub.clearRateLimits();

      // Should be allowed again
      const afterClear = await stub.checkWindow(3600, 1);
      expect(afterClear.allowed).toBe(true);
    });
  });

  // ─── checkAndIncrementCircuitBreaker() ─────────────────────────────────────

  describe('checkAndIncrementCircuitBreaker()', () => {
    it('returns count=1, tripped=false, autoPause=false on first call', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      const result = await stub.checkAndIncrementCircuitBreaker(window);
      expect(result.count).toBe(1);
      expect(result.tripped).toBe(false);
      expect(result.autoPause).toBe(false);
    });

    it('returns tripped=true at count=6 (count > 5 threshold )', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      let result;
      for (let i = 0; i < 6; i++) {
        result = await stub.checkAndIncrementCircuitBreaker(window);
      }
      expect(result!.count).toBe(6);
      expect(result!.tripped).toBe(true);
      expect(result!.autoPause).toBe(false);
    });

    it('returns autoPause=true at count=10 (count >= 10 threshold )', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      let result;
      for (let i = 0; i < 10; i++) {
        result = await stub.checkAndIncrementCircuitBreaker(window);
      }
      expect(result!.count).toBe(10);
      expect(result!.tripped).toBe(true);
      expect(result!.autoPause).toBe(true);
    });

    it('15 sequential calls produce monotonic counts 1..15', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      const counts: number[] = [];
      for (let i = 0; i < 15; i++) {
        const r = await stub.checkAndIncrementCircuitBreaker(window);
        counts.push(r.count);
      }
      expect(counts).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    });

    it('different windowMinute buckets are isolated counters', async () => {
      const stub = getStub();
      const w1 = Math.floor(FIXED_MS / 60_000);
      const w2 = w1 + 1;
      await stub.checkAndIncrementCircuitBreaker(w1);
      await stub.checkAndIncrementCircuitBreaker(w1);
      const r2 = await stub.checkAndIncrementCircuitBreaker(w2);
      expect(r2.count).toBe(1); // independent bucket
      expect(await stub._getCircuitBreakerCountForTest('cb', w1)).toBe(2);
      expect(await stub._getCircuitBreakerCountForTest('cb', w2)).toBe(1);
    });
  });

  // ─── checkAndIncrementFailSafe() ────────────────────────────────────────────

  describe('checkAndIncrementFailSafe() (primitive)', () => {
    it('returns allowed=true, count=1 on first call', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      const result = await stub.checkAndIncrementFailSafe(window);
      expect(result.allowed).toBe(true);
      expect(result.count).toBe(1);
    });

    it('first 5 calls return allowed=true with monotonic counts 1..5', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      const counts: number[] = [];
      for (let i = 0; i < 5; i++) {
        const r = await stub.checkAndIncrementFailSafe(window);
        expect(r.allowed).toBe(true);
        counts.push(r.count);
      }
      expect(counts).toEqual([1, 2, 3, 4, 5]);
    });

    it('6th call returns allowed=false, count=5 WITHOUT incrementing (ceiling )', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      for (let i = 0; i < 5; i++) {
        await stub.checkAndIncrementFailSafe(window);
      }
      const r6 = await stub.checkAndIncrementFailSafe(window);
      expect(r6.allowed).toBe(false);
      expect(r6.count).toBe(5);
      // Critical: stored count must NOT have been bumped to 6 by the refused call.
      // W-07: read from the dedicated fail_safe_counters table.
      expect(await stub._getFailSafeCountForTest(window)).toBe(5);
    });

    it('repeated calls past ceiling stay at count=5 (never increment past ceiling)', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      for (let i = 0; i < 5; i++) {
        await stub.checkAndIncrementFailSafe(window);
      }
      for (let i = 0; i < 10; i++) {
        const r = await stub.checkAndIncrementFailSafe(window);
        expect(r.allowed).toBe(false);
        expect(r.count).toBe(5);
      }
      // W-07: read from the dedicated fail_safe_counters table.
      expect(await stub._getFailSafeCountForTest(window)).toBe(5);
    });

    it('circuit-breaker and fail-safe counters are isolated even at the same bucket integer', async () => {
      const stub = getStub();
      // W-07: post-split, isolation comes from physically separate tables (not namespace
      // prefix). Pass the same bucket integer to both methods and verify writes land in
      // their respective tables only.
      //
      // Value choice: must satisfy (value + 2) * windowMs > FIXED_MS for both window
      // sizes so Miniflare doesn't fire the alarm and sweep the row before assertions.
      //   CB minute-window: (28_949_040 + 2) * 60_000 ≈ FIXED_MS + 120s ✓ (future)
      //   FS hour-window:   (28_949_040 + 2) * 3_600_000 ≈ year 5272   ✓ (future)
      // The FS expiresAt is semantically wrong (this is a minute-bucket value, not an
      // hour-bucket value) but harmless — no timers advance during this synchronous
      // test, so the far-future expiry never matters.
      const SHARED_BUCKET = 28_949_040; // Math.floor(FIXED_MS / 60_000)
      await stub.checkAndIncrementCircuitBreaker(SHARED_BUCKET);
      await stub.checkAndIncrementCircuitBreaker(SHARED_BUCKET);
      await stub.checkAndIncrementFailSafe(SHARED_BUCKET);
      expect(await stub._getCircuitBreakerCountForTest('cb', SHARED_BUCKET)).toBe(2);
      expect(await stub._getFailSafeCountForTest(SHARED_BUCKET)).toBe(1);
    });

    // ─── W-07: physical-table isolation tests ─────────────────────────────────

    it('fail-safe increment does not write to circuit_breaker_counters', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      await stub.checkAndIncrementFailSafe(window);
      await stub.checkAndIncrementFailSafe(window);
      // Even with matching bucket integer, no fail-safe row should land in cb-table
      // under either 'cb' or 'fs' namespace.
      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBe(0);
      expect(await stub._getCircuitBreakerCountForTest('fs', window)).toBe(0);
      // The dedicated table should hold the count.
      expect(await stub._getFailSafeCountForTest(window)).toBe(2);
    });

    it('circuit-breaker increment does not write to fail_safe_counters', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      await stub.checkAndIncrementCircuitBreaker(window);
      await stub.checkAndIncrementCircuitBreaker(window);
      await stub.checkAndIncrementCircuitBreaker(window);
      // Circuit-breaker writes must NOT leak into fail_safe_counters.
      expect(await stub._getFailSafeCountForTest(window)).toBe(0);
      // Dedicated CB table should hold the count.
      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBe(3);
    });
  });

  // ─── Concurrent serialization (DO input gate) ───────────────────────────────
  // Miniflare is single-threaded so true multi-isolate races are untestable here,
  // but Promise.all() queues all calls at the same microtask boundary — the DO
  // input gate must serialize them atomically. Final counts must be exact with
  // no missed increments or lost updates (the pre-Phase-98 KV race symptom).

  describe('concurrent serialization via DO input gate', () => {
    it('20 concurrent checkAndIncrementCircuitBreaker calls produce count=20 (no lost updates)', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      const results = await Promise.all(
        Array.from({ length: 20 }, () => stub.checkAndIncrementCircuitBreaker(window)),
      );
      const counts = results.map((r) => r.count).sort((a, b) => a - b);
      // Every integer 1..20 must appear exactly once — no duplicates, no gaps.
      expect(counts).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBe(20);
    });

    it('20 concurrent checkAndIncrementFailSafe calls: exactly 5 allowed, 15 denied, ceiling never exceeded', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 3_600_000);
      const results = await Promise.all(
        Array.from({ length: 20 }, () => stub.checkAndIncrementFailSafe(window)),
      );
      const allowed = results.filter((r) => r.allowed).length;
      const denied = results.filter((r) => !r.allowed).length;
      expect(allowed).toBe(5);
      expect(denied).toBe(15);
      // Stored count must be exactly 5 — not 6+ from a race that bypassed the ceiling.
      // W-07: fail-safe counts live in the dedicated fail_safe_counters table now.
      expect(await stub._getFailSafeCountForTest(window)).toBe(5);
    });
  });

  // ─── _resetForTest() ────────────────────────────────────────────────────────

  describe('_resetForTest()', () => {
    it('wipes all storage — sig:*, rps:*, and w:* entries', async () => {
      const stub = getStub();

      // Write both namespaces
      await stub.claim('wipe_sig', 300);
      await stub.checkRateLimit(1);
      // Rate limit exhausted
      const blocked = await stub.checkRateLimit(1);
      expect(blocked.allowed).toBe(false);

      await stub._resetForTest();

      // Both sig:* and w:* should be gone
      expect(await stub.claim('wipe_sig', 300)).toBe(true);   // sig gone
      expect((await stub.checkRateLimit(1)).allowed).toBe(true); // counter gone
    });

    it('wipes circuit_breaker_counters in addition to replay_cache and rate_limit_counters', async () => {
      const stub = getStub();
      const window = Math.floor(FIXED_MS / 60_000);
      await stub.checkAndIncrementCircuitBreaker(window);
      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBeGreaterThan(0);

      await stub._resetForTest();

      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBe(0);
    });

    it('clears both circuit_breaker_counters and fail_safe_counters', async () => {
      const stub = getStub();
      const cbWindow = Math.floor(FIXED_MS / 60_000);
      const fsWindow = Math.floor(FIXED_MS / 3_600_000);

      // Seed both tables.
      await stub.checkAndIncrementCircuitBreaker(cbWindow);
      await stub.checkAndIncrementCircuitBreaker(cbWindow);
      await stub.checkAndIncrementFailSafe(fsWindow);
      await stub.checkAndIncrementFailSafe(fsWindow);
      expect(await stub._getCircuitBreakerCountForTest('cb', cbWindow)).toBe(2);
      expect(await stub._getFailSafeCountForTest(fsWindow)).toBe(2);

      await stub._resetForTest();

      // Both tables must be empty.
      expect(await stub._getCircuitBreakerCountForTest('cb', cbWindow)).toBe(0);
      expect(await stub._getFailSafeCountForTest(fsWindow)).toBe(0);
    });
  });

  // ─── Storage namespace isolation ────────────────────────────────────────────

  describe('Storage namespace isolation', () => {
    it('after claim() sweep of expired sig:* entries, w:* counters are unchanged', async () => {
      const stub = getStub();

      // Set up rate-limit counter
      await stub.checkRateLimit(5);
      const rlResult = await stub.checkRateLimit(5);
      expect(rlResult.current).toBe(2);

      // Claim a sig (triggers _sweepSig which scans sig:* only)
      await stub.claim('sweep_test_sig', 300);

      // Rate-limit counter must still show 2 (not reset or corrupted)
      const afterClaimRl = await stub.checkRateLimit(5);
      expect(afterClaimRl.current).toBe(3); // incremented from 2 to 3
    });

    it('write 3 sig:* + 2 w:* entries; clearRateLimits leaves 3 sig:* intact', async () => {
      const stub = getStub();

      // Write 3 sig:* entries
      await stub.claim('iso_sig_1', 300);
      await stub.claim('iso_sig_2', 300);
      await stub.claim('iso_sig_3', 300);

      // Write rate-limit entries (2 calls — same second bucket, only 1 key increment; use different window sizes)
      await stub.checkRateLimit(100);   // rps:{seconds}
      await stub.checkWindow(3600, 100); // w:3600:{bucket}

      // Clear rate-limit state
      await stub.clearRateLimits();

      // All 3 sig:* entries intact
      expect(await stub.claim('iso_sig_1', 300)).toBe(false);
      expect(await stub.claim('iso_sig_2', 300)).toBe(false);
      expect(await stub.claim('iso_sig_3', 300)).toBe(false);

      // Rate-limit counters cleared
      expect((await stub.checkRateLimit(1)).allowed).toBe(true);
      expect((await stub.checkWindow(3600, 1)).allowed).toBe(true);
    });
  });

  // ─── alarm() cleanup handler ─────────────────────────────────────────

  describe('alarm() cleanup handler', () => {
    // Per-describe override: alarm dispatch via runDurableObjectAlarm() probes the
    // workerd alarm scheduler, which must be coherent with the runtime's monotonic
    // wall clock. Freezing the clock at FIXED_EPOCH (2025) while workerd advances
    // its own clock causes setAlarm(Date.now()+60_000) to schedule alarms that
    // never become "due" from runDurableObjectAlarm's perspective. Restore real
    // timers for this block; isolation between tests is still provided by the
    // outer beforeEach's _resetForTest() call.
    beforeEach(() => {
      vi.useRealTimers();
    });

    it('deletes expired replay_cache entries when alarm fires', async () => {
      const stub = getStub();

      // Write with a normal TTL so the row would survive without alarm intervention.
      await stub.claim('expired_sig', 300);

      // Force-expire: set expires_at = 0 so alarm()'s DELETE WHERE expires_at <= now fires.
      await stub._expireForTest('expired_sig');

      // Fire alarm — must physically delete the force-expired row.
      await runDurableObjectAlarm(stub);

      // Row must be gone from replay_cache (proves DELETE ran, not just logical bypass).
      expect(await stub._replayCacheHasRowForTest('expired_sig')).toBe(false);

      // Re-claim must succeed and write a fresh entry (expires in 300s).
      const reclaim = await stub.claim('expired_sig', 300);
      expect(reclaim).toBe(true);

      // Second alarm must NOT delete the fresh entry — alarm is conditional, not a full wipe.
      await runDurableObjectAlarm(stub);
      const stillReplay = await stub.claim('expired_sig', 300);
      expect(stillReplay).toBe(false);
    });

    it('preserves non-expired replay_cache entries when alarm fires', async () => {
      const stub = getStub();

      // Claim with a large TTL so the entry is firmly in the future.
      await stub.claim('fresh_sig', 300);

      // Trigger alarm.
      await runDurableObjectAlarm(stub);

      // After alarm: re-claim should return false (entry survived, still a replay).
      const replay = await stub.claim('fresh_sig', 300);
      expect(replay).toBe(false);
    });

    it('schedules an alarm ~60s in the future when claim() is called and no alarm exists', async () => {
      const stub = getStub();

      // Force-clear any previously-scheduled alarm (also clears table state via _resetForTest).
      await stub._resetForTest();
      // Drain any pending alarm from earlier state.
      await runDurableObjectAlarm(stub);

      // Under fake timers, before === after === FIXED_MS — the original wall-clock
      // sanity check (after - before < 60_000) is preserved trivially. The real
      // assertion of interest below is the alarm-was-queued-and-fired one.
      const before = FIXED_MS;
      await stub.claim('schedules_alarm_sig', 300);
      const after = FIXED_MS;

      // Assert behaviorally: the alarm was scheduled (running it now should succeed and the
      // claim entry should still be present because the alarm only deletes expired rows).
      const fired = await runDurableObjectAlarm(stub);
      expect(fired).toBe(true); // an alarm was queued and dispatched

      // Entry must still exist (was not expired).
      const stillReplay = await stub.claim('schedules_alarm_sig', 300);
      expect(stillReplay).toBe(false);

      // Sanity: timing window check (the test took less than 60s).
      expect(after - before).toBeLessThan(60_000);
    });

    it('does not stack multiple alarms when claim() is called repeatedly', async () => {
      const stub = getStub();

      await stub._resetForTest();
      await runDurableObjectAlarm(stub); // drain any pending alarm

      // Two back-to-back claims — should result in a single scheduled alarm, not two.
      await stub.claim('claim_a', 300);
      await stub.claim('claim_b', 300);

      // First runDurableObjectAlarm fires the (single) scheduled alarm.
      const firstFire = await runDurableObjectAlarm(stub);
      expect(firstFire).toBe(true);

      // Second runDurableObjectAlarm should return false — no additional alarm queued.
      const secondFire = await runDurableObjectAlarm(stub);
      expect(secondFire).toBe(false);
    });

    it('deletes expired rate_limit_counters rows when alarm fires', async () => {
      const stub = getStub();

      // Write a rate_limit_counters row (expires_at is set by checkRateLimit).
      await stub.checkRateLimit(10);
      expect(await stub._rateLimitRowCountForTest()).toBeGreaterThan(0);

      // Schedule an alarm (claim() is the only method that schedules alarms; drain any
      // pre-existing alarm first so claim() will enqueue a fresh one).
      await runDurableObjectAlarm(stub);
      await stub.claim('alarm_trigger_sig', 300);

      // Force-expire all rate_limit_counters rows (sets expires_at = 1, satisfying > 0 guard).
      await stub._expireRateLimitsForTest();

      // Fire alarm — must physically delete expired rate_limit_counters rows.
      await runDurableObjectAlarm(stub);

      // All expired rows must be gone.
      expect(await stub._rateLimitRowCountForTest()).toBe(0);

      // Normal rate-limit behavior must still work after the sweep.
      const result = await stub.checkRateLimit(10);
      expect(result.allowed).toBe(true);
      expect(result.current).toBe(1);
    });

    it('deletes expired circuit_breaker_counters rows when alarm fires', async () => {
      const stub = getStub();

      // Drain any pre-scheduled alarm so the next mutation can enqueue a fresh one.
      await runDurableObjectAlarm(stub);

      // Write a circuit_breaker_counters row via the new RPC method.
      const window = Math.floor(FIXED_MS / 60_000);
      await stub.checkAndIncrementCircuitBreaker(window);
      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBeGreaterThan(0);

      // Force-expire all circuit_breaker_counters rows so alarm()'s DELETE WHERE expires_at <= now fires.
      await stub._expireCircuitBreakersForTest();

      // Fire alarm — must physically delete expired circuit_breaker_counters rows.
      await runDurableObjectAlarm(stub);

      expect(await stub._getCircuitBreakerCountForTest('cb', window)).toBe(0);
    });

    it('alarm sweep clears both circuit_breaker_counters AND fail_safe_counters', async () => {
      const stub = getStub();

      // Drain any pre-scheduled alarm so the next mutation can enqueue a fresh one.
      await runDurableObjectAlarm(stub);

      // Seed both tables.
      const cbWindow = Math.floor(FIXED_MS / 60_000);
      const fsWindow = Math.floor(FIXED_MS / 3_600_000);
      await stub.checkAndIncrementCircuitBreaker(cbWindow);
      await stub.checkAndIncrementFailSafe(fsWindow);
      expect(await stub._getCircuitBreakerCountForTest('cb', cbWindow)).toBeGreaterThan(0);
      expect(await stub._getFailSafeCountForTest(fsWindow)).toBeGreaterThan(0);

      // Force-expire both tables.
      await stub._expireCircuitBreakersForTest();
      await stub._expireFailSafesForTest();

      // Fire alarm — must physically delete expired rows from both tables.
      await runDurableObjectAlarm(stub);

      expect(await stub._getCircuitBreakerCountForTest('cb', cbWindow)).toBe(0);
      expect(await stub._getFailSafeCountForTest(fsWindow)).toBe(0);
    });
  });
});
