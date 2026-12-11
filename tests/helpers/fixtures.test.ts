import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import { clearKvForKey, TEST_KEY_ID } from './fixtures';
import { freezeClock, unfreezeClock } from './frozen-clock';

// Helper: get the DO stub for the test key's SessionGuard shard.
// SESSION_GUARD uses bare keyId (no rl: prefix).
function getSessionGuardStub() {
  return env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(TEST_KEY_ID));
}

describe('clearKvForKey()', () => {
  beforeEach(async () => {
    // checkRateLimit() counts per wall-clock second. On the real clock, a second
    // boundary falling between two calls starts a new window and the "blocked"
    // assertions below fail (seen in CI). Freeze time so every call shares a window.
    freezeClock();
    // Start each test from a known clean state.
    await getSessionGuardStub()._resetForTest();
  });

  afterEach(() => {
    unfreezeClock();
  });

  it('resets the SessionGuardDO shard so requests are allowed again', async () => {
    const maxRps = 1;

    // Drive the shard to its limit — the next request will be blocked.
    await getSessionGuardStub().checkRateLimit(maxRps);
    const blocked = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(blocked.allowed).toBe(false);

    // clearKvForKey() must call _resetForTest() on the keyId shard.
    await clearKvForKey(TEST_KEY_ID);

    // After clearing, the shard counter is wiped — requests must be allowed again.
    const afterClear = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(afterClear.allowed).toBe(true);
  });

  it('resets the shard each time it is called — repeated calls are idempotent', async () => {
    const maxRps = 2;

    // Exhaust the shard.
    await getSessionGuardStub().checkRateLimit(maxRps);
    await getSessionGuardStub().checkRateLimit(maxRps);
    const blocked = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(blocked.allowed).toBe(false);

    // First clearKvForKey() resets the shard.
    await clearKvForKey(TEST_KEY_ID);
    const afterFirst = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(afterFirst.allowed).toBe(true);

    // Exhaust again.
    await getSessionGuardStub().checkRateLimit(maxRps);
    const blockedAgain = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(blockedAgain.allowed).toBe(false);

    // Second clearKvForKey() call also resets the shard.
    await clearKvForKey(TEST_KEY_ID);
    const afterSecond = await getSessionGuardStub().checkRateLimit(maxRps);
    expect(afterSecond.allowed).toBe(true);
  });
});
