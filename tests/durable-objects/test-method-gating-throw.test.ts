// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// M-17: Throw-path tests for SessionGuardDO test-method NODE_ENV gate.
//
// This test file is included by two separate configs:
//   - vitest.do-gating-throw.config.mts   → NODE_ENV = "production" (from wrangler.api.toml)
//   - vitest.do-gating-staging.config.mts → NODE_ENV = "staging" (explicit override)
//
// In both configs, the DO's _*ForTest gate:
//   `if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging')` → true
// so _resetForTest() must throw immediately.
//
// The tests have no beforeEach cleanup because calling _resetForTest() in beforeEach
// would itself throw under these configs. Each test is self-contained.
//
// Run (production): npx vitest run --config vitest.do-gating-throw.config.mts
// Run (staging):    npx vitest run --config vitest.do-gating-staging.config.mts

import { describe, it, expect } from 'vitest';
import { env } from 'cloudflare:test';
import type { SessionGuardDO } from '../../src/durable-objects/session-guard';

function getSessionStub() {
  // Unique key so these tests are isolated from the main gating test suite.
  return env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName('test_gating_throw_key'));
}

describe('SessionGuardDO test-method NODE_ENV gate — throw path [@security]', () => {
  it('_resetForTest throws when NODE_ENV is production', async () => {
    // Verifies the gate blocks when NODE_ENV = "production".
    // This test passes under vitest.do-gating-throw.config.mts (NODE_ENV from wrangler.api.toml = "production").
    // It also passes under vitest.do-gating-staging.config.mts (NODE_ENV = "staging" → same throw).
    const stub = getSessionStub();
    await expect(stub._resetForTest()).rejects.toThrow(
      'Test-only DO method invoked outside test environment',
    );
  });

  it('_resetForTest throws when NODE_ENV is staging', async () => {
    // Verifies the gate blocks when NODE_ENV = "staging".
    // This test passes under vitest.do-gating-staging.config.mts (NODE_ENV = "staging").
    // It also passes under vitest.do-gating-throw.config.mts (NODE_ENV = "production" → same throw).
    const stub = getSessionStub();
    await expect(stub._resetForTest()).rejects.toThrow(
      'Test-only DO method invoked outside test environment',
    );
  });
});
