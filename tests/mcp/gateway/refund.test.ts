// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// NOTE: This is a smoke test for refundCredits. The no-op path (creditFailSafe=true) is
// exercised without DB setup. The happy-path exercises adjustCredits + insertCreditLedger via
// the api Workers pool. The full refund matrix (spend_limit, hourly_limit branches) is covered
// by integration tests in tests/mcp/sphyr_net.test.ts.

import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser, setBalance } from '../../helpers/db';
import { fixtureNowMs } from '../../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_NONCE } from '../../helpers/fixtures';
import { refundCredits } from '../../../src/mcp/gateway/refund';
import { getCreditBalance } from '../../../src/lib/db/credits';
import log from '../../../src/lib/log';
import type { GatewayContext } from '../../../src/mcp/gateway/context';
import type { SessionData } from '../../../src/types';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

function makeGctx(overrides: Partial<GatewayContext>): GatewayContext {
  const ctx = createExecutionContext();
  const session: SessionData = {
    key_id: TEST_KEY_ID,
    user_id: TEST_USER_ID,
    risk_score: 0,
    created_at: fixtureNowMs(),
    nonce: TEST_NONCE,
    has_spend_limit: false,
    has_hourly_limit: false,
  };
  return {
    env: env as unknown as GatewayContext['env'],
    ip: '1.2.3.4',
    ctx,
    now: fixtureNowMs(),
    hourBucket: Math.floor(fixtureNowMs() / 3_600_000),
    logId: 'test-log-id',
    rawPurgeAt: fixtureNowMs() + 86400000,
    retainUntil: fixtureNowMs() + 86400000,
    args: {} as GatewayContext['args'],
    session,
    urlForHash: '',
    domainHash: '',
    logIndex: 0,
    dryRunFaults: [],
    creditFailSafe: false,
    creditRefunded: false,
    gatewayHeaders: {},
    cachedUrlHash: null,
    cachedIpHash: null,
    cachedSessTokenHash: null,
    sigValid: false,
    rl: null,
    entropyAllowlist: null,
    honeytokenDomain: null,

    urlObj: null,
    resolvedIp: null,
    creditCost: 1,
    deductResult: null,
    spendCheck: { allowed: true, remaining: null },
    proxyRes: null,
    ...overrides,
  } as GatewayContext;
}

describe('refundCredits — Pt 1 rollback + WR-01 guard', () => {
  // These tests control adjustCredits behavior via DB spy (matching sphyr_net.test.ts pattern).
  // They run in the Workers pool with real Miniflare DB, simulating transient failures and
  // success:false scenarios that cannot be reproduced by simply seeding data.
  //
  // IMPORTANT: DB spies are installed AFTER seeding and restored BEFORE the global
  // beforeEach/afterEach cleanup that touches credit_balances — avoiding spy bleed.

  it('rolls back creditRefunded when adjustCredits throws', async () => {
    // catch branch must reset optimistic flag to false before re-throw.
    // Spy on DB.prepare AFTER resetTestState (called by the outer beforeEach) completes.
    const originalPrepare = env.DB.prepare.bind(env.DB);
    const dbSpy = vi.spyOn(env.DB, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('credit_balances')) {
        throw new Error('D1 transient');
      }
      return originalPrepare(sql);
    });

    try {
      const gctx = makeGctx({ creditFailSafe: false, creditRefunded: false, creditCost: 5 });
      await expect(refundCredits(gctx, 'test')).rejects.toThrow('D1 transient');

      // After the throw, optimistic flag must be rolled back.
      expect(gctx.creditRefunded).toBe(false);
    } finally {
      dbSpy.mockRestore();
    }
  });

  it('does not call refundKeySpend when adjustCredits throws', async () => {
    // if adjustCredits throws before the success branch, refundKeySpend
    // must not be called — the spend counter only moves when the ledger entry is committed.
    // Seed BEFORE installing DB spy so seedUser can touch credit_balances freely.
    await seedUser(TEST_USER_ID, 5.0);

    const originalPrepare = env.DB.prepare.bind(env.DB);
    const keyFlagsSql: string[] = [];
    const dbSpy = vi.spyOn(env.DB, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('credit_balances')) throw new Error('D1 transient');
      // refundKeySpend updates key_flags — capture any such SQL attempts.
      if (sql.includes('key_flags') && sql.includes('spend_used_credits')) keyFlagsSql.push(sql);
      return originalPrepare(sql);
    });

    try {
      const gctx = makeGctx({
        creditFailSafe: false,
        creditRefunded: false,
        creditCost: 3,
        session: {
          key_id: TEST_KEY_ID,
          user_id: TEST_USER_ID,
          risk_score: 0,
          created_at: fixtureNowMs(),
          nonce: TEST_NONCE,
          has_spend_limit: true,
          has_hourly_limit: false,
        },
      });

      await expect(refundCredits(gctx, 'test_key_guard')).rejects.toThrow('D1 transient');
      // key_flags (refundKeySpend) must NOT have been touched because we never entered success branch.
      expect(keyFlagsSql).toHaveLength(0);
    } finally {
      dbSpy.mockRestore();
    }
  });

  it('does not call refundKeySpend when adjustCredits returns success:false', async () => {
    // refundKeySpend must be inside the if(refund.success) guard.
    // Simulate success:false: credit_balances .first() returns null (user row not found).
    const originalPrepare = env.DB.prepare.bind(env.DB);
    const keyFlagsSql: string[] = [];
    const dbSpy = vi.spyOn(env.DB, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('credit_balances')) {
        // Return a mock statement where .first() resolves to null → adjustCredits returns success:false.
        return {
          bind: (..._args: unknown[]) => ({
            first: async () => null,
            run: async () => ({
              success: true,
              meta: { rows_written: 0, changed_db: false, last_row_id: 0, duration: 0, size_after: 0 },
            }),
            all: async () => ({
              success: true,
              results: [],
              meta: { rows_read: 0, rows_written: 0, changed_db: false, last_row_id: 0, duration: 0, size_after: 0 },
            }),
          }),
        } as unknown as ReturnType<D1Database['prepare']>;
      }
      // refundKeySpend updates key_flags — capture any such SQL attempts.
      if (sql.includes('key_flags') && sql.includes('spend_used_credits')) keyFlagsSql.push(sql);
      return originalPrepare(sql);
    });

    try {
      const gctx = makeGctx({
        creditFailSafe: false,
        creditRefunded: false,
        creditCost: 7,
        session: {
          key_id: TEST_KEY_ID,
          user_id: TEST_USER_ID,
          risk_score: 0,
          created_at: fixtureNowMs(),
          nonce: TEST_NONCE,
          has_spend_limit: true,
          has_hourly_limit: false,
        },
      });

      await refundCredits(gctx, 'wr01_test');

      // key_flags (refundKeySpend) must NOT have been touched on success:false.
      expect(keyFlagsSql).toHaveLength(0);
    } finally {
      dbSpy.mockRestore();
    }
  });

  it('emits log.error on adjustCredits success:false with {creditCost, reason} payload, no user_id', async () => {
    // log.error must be called with only {creditCost, reason} — no raw user_id.
    // Simulate success:false: credit_balances run() returns 0 rows_written.
    const logErrorSpy = vi.spyOn(log, 'error').mockImplementation(() => undefined);
    const originalPrepare = env.DB.prepare.bind(env.DB);
    const dbSpy = vi.spyOn(env.DB, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('credit_balances')) {
        return {
          bind: (..._args: unknown[]) => ({
            first: async () => null,
            run: async () => ({
              success: true,
              meta: { rows_written: 0, changed_db: false, last_row_id: 0, duration: 0, size_after: 0 },
            }),
            all: async () => ({
              success: true,
              results: [],
              meta: { rows_read: 0, rows_written: 0, changed_db: false, last_row_id: 0, duration: 0, size_after: 0 },
            }),
          }),
        } as unknown as ReturnType<D1Database['prepare']>;
      }
      return originalPrepare(sql);
    });

    try {
      const gctx = makeGctx({ creditFailSafe: false, creditRefunded: false, creditCost: 12345 });
      await refundCredits(gctx, 'unit_test_reason');

      // log.error must be called for the adjust_failed path.
      expect(logErrorSpy).toHaveBeenCalledWith(
        'refundCredits.adjust_failed',
        expect.objectContaining({ creditCost: 12345, reason: 'unit_test_reason' }),
      );
      // raw user_id must NOT be in the log payload.
      expect(logErrorSpy).toHaveBeenCalledWith(
        'refundCredits.adjust_failed',
        expect.not.objectContaining({ user_id: expect.anything() }),
      );
    } finally {
      dbSpy.mockRestore();
      logErrorSpy.mockRestore();
    }
  });

  it('calls refundKeySpend when adjustCredits succeeds and session has spend limit', async () => {
    // Regression test for WR-01: happy path must still work after the refactor.
    // Seed BEFORE installing DB spy.
    await seedUser(TEST_USER_ID, 10.0);
    await setBalance(TEST_USER_ID, 10.0);

    const ctx = createExecutionContext();
    const gctx = makeGctx({
      creditFailSafe: false,
      creditRefunded: false,
      creditCost: 1,
      ctx,
      session: {
        key_id: TEST_KEY_ID,
        user_id: TEST_USER_ID,
        risk_score: 0,
        created_at: fixtureNowMs(),
        nonce: TEST_NONCE,
        has_spend_limit: true,
        has_hourly_limit: false,
      },
    });

    // Spy on key_flags SQL to verify refundKeySpend IS called.
    // refundKeySpend UPDATEs key_flags with spend_used_credits field.
    const originalPrepare = env.DB.prepare.bind(env.DB);
    const keyFlagsSql: string[] = [];
    const keySpy = vi.spyOn(env.DB, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('key_flags') && sql.includes('spend_used_credits')) keyFlagsSql.push(sql);
      return originalPrepare(sql);
    });

    try {
      await refundCredits(gctx, 'happy_path_regression');
      await waitOnExecutionContext(ctx);

      //  happy-path regression: key_flags (refundKeySpend) must have been called once.
      expect(keyFlagsSql.length).toBeGreaterThanOrEqual(1);
    } finally {
      keySpy.mockRestore();
    }
  });
});

describe('refundCredits()', () => {
  it('no-op when creditFailSafe is true — does not throw and performs no DB writes', async () => {
    // No user seeded — any DB write would fail with FK error
    const gctx = makeGctx({ creditFailSafe: true, creditCost: 100 });
    // Should return without throwing (credits were never charged)
    await expect(refundCredits(gctx, 'test')).resolves.toBeUndefined();
  });

  it('refunds credits to user balance when creditFailSafe is false', async () => {
    await seedUser(TEST_USER_ID, 5.0);
    await setBalance(TEST_USER_ID, 5.0); // 5 credits = 1000 microcents
    const before = await getCreditBalance(env.DB, TEST_USER_ID);

    const ctx = createExecutionContext();
    const gctx = makeGctx({ creditFailSafe: false, creditCost: 1, ctx });
    await refundCredits(gctx, 'test-refund');
    await waitOnExecutionContext(ctx);

    const after = await getCreditBalance(env.DB, TEST_USER_ID);
    // balance should have increased by creditCost (1 credit)
    expect(after).toBeGreaterThan(before);
    expect(after - before).toBeCloseTo(1, 5);
  });

  it('@billing second call on same gctx is a no-op — F_A regression', async () => {
    await seedUser(TEST_USER_ID, 5.0);
    await setBalance(TEST_USER_ID, 5.0);

    const ctx = createExecutionContext();
    const gctx = makeGctx({ creditFailSafe: false, creditRefunded: false, creditCost: 1, ctx });

    await refundCredits(gctx, 'test-refund-first');
    await waitOnExecutionContext(ctx);

    expect(gctx.creditRefunded).toBe(true);

    const balAfterFirst = await getCreditBalance(env.DB, TEST_USER_ID);

    await refundCredits(gctx, 'test-refund-second');
    await waitOnExecutionContext(ctx);

    const balAfterSecond = await getCreditBalance(env.DB, TEST_USER_ID);
    expect(balAfterSecond).toBeCloseTo(balAfterFirst, 5);
    expect(gctx.creditRefunded).toBe(true);
  });
});
