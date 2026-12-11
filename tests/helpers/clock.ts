// Test-time clock helpers.
//
// These exist so that FIXTURE timestamps (values whose exact instant is irrelevant
// to the assertion) can be written without tripping the test-scoped `no-restricted-syntax`
// Date.now() ban (eslint.config.mjs) and without scattering inline eslint-disable
// comments across the suites. Helper files are NOT `*.test.ts`, so the ban does not
// apply here — this is the single sanctioned home for the wrapped wall-clock read.
//
// Decision rule for callers:
//   • "I just need a timestamp for setup" (DB row created_at, handshake ts, KV TTL,
//     a relative past/future instant) → use fixtureNowMs() / fixtureNowSec().
//   • "I am measuring how long an operation took" (elapsed-time / constant-time
//     assertions) → do NOT use these; use performance.now(), which is monotonic and
//     purpose-built for durations (and is not restricted by the rule).
//   • "The test asserts on a specific wall-clock instant / time bucket" → freeze time
//     with freezeClock()/FIXED_MS from ./frozen-clock instead.

/**
 * Wall-clock milliseconds for FIXTURE SEEDING — timestamps whose exact value is not
 * under test (created_at, updated_at, KV expiry math, etc.).
 *
 * NOT for timing assertions. Measure elapsed time with performance.now().
 */
export const fixtureNowMs = (): number => Date.now();

/**
 * Fixture wall-clock seconds (Unix epoch seconds) — convenience for the common
 * `Math.floor(Date.now() / 1000)` handshake/timestamp idiom.
 *
 * NOT for timing assertions. See fixtureNowMs().
 */
export const fixtureNowSec = (): number => Math.floor(fixtureNowMs() / 1000);
