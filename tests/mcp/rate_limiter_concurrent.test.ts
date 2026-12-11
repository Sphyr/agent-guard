// Concurrent enforcement test for SessionGuardDO.checkRateLimit().
// Proves that the DO input gate serializes checkRateLimit() calls, so exactly maxRps
// requests pass under simultaneous load — no over-admission race is possible.
// SESSION_GUARD binding uses bare keyId, no rl: prefix.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { freezeClock, unfreezeClock } from '../helpers/frozen-clock';

beforeEach(() => { freezeClock(); });
afterEach(() => { unfreezeClock(); });

const TEST_KEY = 'concurrent_rl_key';

function getStub() {
  return env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(TEST_KEY));
}

describe('SessionGuardDO concurrent enforcement', () => {
  beforeEach(async () => {
    await getStub()._resetForTest();
  });

  it('enforces exact threshold under concurrent load', async () => {
    const maxRps = 5;
    const extra = 5;
    const total = maxRps + extra;

    const results = await Promise.all(
      Array.from({ length: total }, () =>
        getStub().checkRateLimit(maxRps)
      )
    );

    const allowed = results.filter((r) => r.allowed).length;
    const blocked = results.filter((r) => !r.allowed).length;

    expect(allowed).toBe(maxRps);
    expect(blocked).toBe(extra);
  });

  it('all blocked responses have remaining = 0', async () => {
    const maxRps = 3;
    const results = await Promise.all(
      Array.from({ length: maxRps + 3 }, () =>
        getStub().checkRateLimit(maxRps)
      )
    );

    const blockedResults = results.filter((r) => !r.allowed);
    for (const r of blockedResults) {
      expect(r.remaining).toBe(0);
    }
  });
});
