// Shared frozen-clock helper.
// Replaces inline copy-paste of FIXED_EPOCH + vi.useFakeTimers() across test files.
// The four files that already inline this pattern (session-guard.test.ts,
// chaos_replay.test.ts, sphyr_net.test.ts, and one DO suite) are intentionally
// NOT being refactored — touching them risks regressions. New test files and
// affected test files must import from here instead of calling vi.useFakeTimers() inline.

import { vi } from 'vitest';

/** Mid-day UTC, mid-month — chosen for clean derived bucket values.
 *  Canonical project convention for frozen-clock tests.
 *  Matches session-guard.test.ts and chaos_replay.test.ts.
 *
 *  NOTE: Do NOT use freezeClock() inside describe blocks that call
 *  runDurableObjectAlarm() — workerd alarm dispatch requires real timers.
 *  Override with a nested beforeEach(() => vi.useRealTimers()) in that block.
 */
export const FIXED_EPOCH = new Date('2025-01-15T12:00:00.000Z');
export const FIXED_MS = FIXED_EPOCH.getTime();

/** Call in beforeEach. Freezes Date.now() at FIXED_EPOCH for deterministic
 *  time-bucketed tests. Pairs with unfreezeClock() in afterEach.
 */
export function freezeClock(): void {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
}

/** Call in afterEach. Restores real wall-clock time. */
export function unfreezeClock(): void {
  vi.useRealTimers();
}
