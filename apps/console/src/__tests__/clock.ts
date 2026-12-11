// Test-time fixture clock for the console SPA test suite.
//
// Mirrors tests/helpers/clock.ts (root suite). Exists so fixture timestamps can be
// written without tripping the test-scoped `no-restricted-syntax` Date.now() ban
// (eslint.config.mjs) and without inline eslint-disable comments. This module is not
// a `*.test.ts(x)` file, so the ban does not apply here.
//
// Use for FIXTURE timestamps (mock-data created_at/last_used/expiry, relative instants).
// For elapsed-time assertions use performance.now(); for a frozen instant use fake timers.

/** Wall-clock milliseconds for fixture seeding (value not under test). */
export const fixtureNowMs = (): number => Date.now();

/** Fixture wall-clock seconds (Unix epoch) — convenience for Math.floor(Date.now()/1000). */
export const fixtureNowSec = (): number => Math.floor(fixtureNowMs() / 1000);
