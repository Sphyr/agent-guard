// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// — AdminGuardDO surface parity test.
//
// Closes the silent behavioral-drift gap left by.admin-guard-stub-hash:
// a future commit could refresh the hash file (so plan 102-01's CI gate stays
// green) AND forget to add a new public method to the inline AdminGuardDO stub
// in vitest.config.mts. This test fails fast in the existing `test` job
// by enumerating AdminGuardDO.prototype at runtime and asserting
// the stub covers every non-private public name.
//
// VALUE import (not `import type`): prototype enumeration requires the class
// to reach runtime. `import type` strips the import at compile time.
//
// Underscore filter: TypeScript `private _sweep` is JS-visible (TS `private`
// is compile-time only) — see Pitfall 2. The underscore
// prefix is the runtime convention for "test infrastructure or internal
// helper, not part of the required public surface".

import { describe, it, expect } from 'vitest';
import { AdminGuardDO } from '../../src/durable-objects/admin-guard';

// Source of truth: the public methods the inline stub at vitest.config.mts
// lines ~42-56 implements. When admin-guard.ts gains a new non-underscore
// public method:
//   1. Add the method to the inline stub in vitest.config.mts
//   2. Add the name to this array
//   3. Run `npm run refresh:stubs` (refreshes.admin-guard-stub-hash)
//   4. Commit all three together
//
// _resetForTest is intentionally absent — it is stub-only test infrastructure,
// excluded by the underscore filter applied to AdminGuardDO.prototype below.
const ADMIN_GUARD_STUB_METHODS = ['checkAndIncrement', 'resetIp'];

describe('AdminGuardDO stub surface parity (vitest.config.mts)', () => {
  it('stub implements every non-private public method of the real AdminGuardDO', () => {
    const realMethods = Object.getOwnPropertyNames(AdminGuardDO.prototype).filter(
      (m) => m !== 'constructor' && !m.startsWith('_'),
    );

    // Sanity: filter must produce a non-empty surface; otherwise this test
    // is silently passing on an empty set (actionable failure).
    expect(realMethods.length).toBeGreaterThan(0);

    for (const method of realMethods) {
      expect(
        ADMIN_GUARD_STUB_METHODS,
        `AdminGuardDO stub missing method: ${method}(). Add it to the inline stub in vitest.config.mts and update ADMIN_GUARD_STUB_METHODS in tests/durable-objects/stub-parity.test.ts.`,
      ).toContain(method);
    }
  });
});
