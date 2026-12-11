// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// RED tests for Task 4 — credit-expiry-warning job.
// These tests will FAIL until src/jobs/credit-expiry-warning.ts is implemented.

import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Env } from '../../src/types';

// ─── Module mocks ─────────────────────────────────────────────────────────────

vi.mock('../../src/lib/customer-alert', () => ({
  dispatchCustomerAlert: vi.fn().mockResolvedValue({ statusCode: 200 }),
}));

vi.mock('../../src/lib/db/console-webhooks', () => ({
  getWebhookForDelivery: vi.fn().mockResolvedValue({
    secret: 'test-secret',
    url: 'https://hooks.example.com/notify',
    kind: 'webhook',
    label: 'Test Webhook',
  }),
  recordDelivery: vi.fn().mockResolvedValue(undefined),
  updateRuleLastFired: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../../src/lib/log', () => ({
  default: {
    warn: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
  },
}));

// ─── Test helpers ─────────────────────────────────────────────────────────────

const NOW_MS = 1_700_000_000_000; // fixed epoch for deterministic tests

function makeRule(overrides: Partial<{
  id: string;
  user_id: string;
  channel_id: string;
  threshold_value: number;
  dedup_window_seconds: number;
  last_fired_at: number | null;
}> = {}) {
  return {
    id: 'nr_rule001',
    user_id: 'user_123',
    channel_id: 'wh_chan001',
    threshold_value: 7,
    dedup_window_seconds: 86400,
    last_fired_at: null,
    trigger_type: 'CREDIT_EXPIRY_WARNING' as const,
    key_id: null,
    window_seconds: null,
    created_at: NOW_MS - 100_000,
    active: 1 as const,
    ...overrides,
  };
}

/**
 * Builds a minimal mock D1Database that returns the provided rules and expiry row.
 * Tracks all SQL strings passed to `.prepare()` for assertion.
 */
function makeDb(
  rules: ReturnType<typeof makeRule>[],
  expiryMs: number | null,
): { db: D1Database; prepareSqlLog: string[] } {
  const prepareSqlLog: string[] = [];

  const makeStmt = (sql: string, _bindArgs: unknown[] = []) => {
    const stmt = {
      _sql: sql,
      _bindArgs,
      bind: vi.fn().mockImplementation((...args: unknown[]) => {
        const s = makeStmt(sql, args);
        return s;
      }),
      all: vi.fn().mockImplementation(() => {
        if (/FROM notification_rules/i.test(sql)) {
          return Promise.resolve({ results: rules });
        }
        return Promise.resolve({ results: [] });
      }),
      first: vi.fn().mockImplementation(() => {
        if (/FROM credit_purchases/i.test(sql)) {
          return Promise.resolve(expiryMs !== null ? { expiry: expiryMs } : null);
        }
        return Promise.resolve(null);
      }),
      run: vi.fn().mockResolvedValue({ meta: { changes: 1 } }),
    };
    return stmt;
  };

  const db = {
    prepare: vi.fn().mockImplementation((sql: string) => {
      prepareSqlLog.push(sql);
      return makeStmt(sql);
    }),
    batch: vi.fn().mockResolvedValue([]),
    exec: vi.fn().mockResolvedValue(undefined),
    dump: vi.fn().mockResolvedValue(undefined),
    withSession: vi.fn().mockReturnThis(),
  } as unknown as D1Database;

  return { db, prepareSqlLog };
}

function makeEnv(db: D1Database): Env {
  return {
    DB: db,
    HMAC_ENCRYPTION_KEY: 'test-encryption-key',
    CONSOLE_URL: 'https://console.sphyr.io',
  } as unknown as Env;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('runCreditExpiryWarningCheck', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('exact-match milestone fires dispatch (threshold=7, expiry=now+7days exactly)', async () => {
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    const expiryMs = NOW_MS + 7 * 86_400_000;
    const rule = makeRule({ threshold_value: 7 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.evaluated).toBe(1);
    expect(result.dispatched).toBe(1);
    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();
  });

  it('non-match does NOT fire (threshold=7, expiry=now+5days)', async () => {
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    const expiryMs = NOW_MS + 5 * 86_400_000;
    const rule = makeRule({ threshold_value: 7 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.evaluated).toBe(1);
    expect(result.dispatched).toBe(0);
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
  });

  it('NULL threshold_value is skipped with a warn, never fires', async () => {
    const log = (await import('../../src/lib/log')).default;
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    // Rule reachable (valid expiry) but with no threshold — schema allows NULL and a
    // PATCH can null an existing rule. Must skip + warn, not silently never fire.
    const expiryMs = NOW_MS + 7 * 86_400_000;
    const rule = makeRule({ threshold_value: null as unknown as number });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.evaluated).toBe(1);
    expect(result.dispatched).toBe(0);
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledWith(
      'credit_expiry_warning.rule_missing_threshold',
      expect.objectContaining({ rule_id: rule.id }),
    );
  });

  it('dedup suppresses fire when last_fired_at within dedup_window_seconds', async () => {
    const log = (await import('../../src/lib/log')).default;
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    const expiryMs = NOW_MS + 7 * 86_400_000;
    // last_fired_at = 10 seconds ago → within 86400s dedup window
    const rule = makeRule({ threshold_value: 7, last_fired_at: NOW_MS - 10_000 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.dispatched).toBe(0);
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledWith('notifications.dedup_suppressed', expect.objectContaining({
      rule_id: rule.id,
      trigger_type: 'CREDIT_EXPIRY_WARNING',
    }));
  });

  it('successful dispatch updates last_fired_at via updateRuleLastFired', async () => {
    const { updateRuleLastFired } = await import('../../src/lib/db/console-webhooks');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    const expiryMs = NOW_MS + 7 * 86_400_000;
    const rule = makeRule({ threshold_value: 7 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    await runCreditExpiryWarningCheck(makeEnv(db));

    expect(updateRuleLastFired).toHaveBeenCalledWith(db, rule.id, NOW_MS);
  });

  it('non-2xx dispatch does NOT call updateRuleLastFired', async () => {
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const { updateRuleLastFired } = await import('../../src/lib/db/console-webhooks');
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    vi.mocked(dispatchCustomerAlert).mockResolvedValueOnce({ statusCode: 500 });

    const expiryMs = NOW_MS + 7 * 86_400_000;
    const rule = makeRule({ threshold_value: 7 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.dispatched).toBe(0);
    expect(updateRuleLastFired).not.toHaveBeenCalled();
  });

  it('missing channel (getWebhookForDelivery returns null) skips silently without throw', async () => {
    const { getWebhookForDelivery } = await import('../../src/lib/db/console-webhooks');
    const { dispatchCustomerAlert } = await import('../../src/lib/customer-alert');
    const log = (await import('../../src/lib/log')).default;
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    vi.mocked(getWebhookForDelivery).mockResolvedValueOnce(null);

    const expiryMs = NOW_MS + 7 * 86_400_000;
    const rule = makeRule({ threshold_value: 7 });
    const { db } = makeDb([rule], expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.dispatched).toBe(0);
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    expect(log.warn).not.toHaveBeenCalledWith('credit_expiry_warning.rule_eval_failed', expect.anything());
  });

  it('returns {evaluated, dispatched} counts correctly across multiple rules', async () => {
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    // Rule 1: matches (threshold=7, expiry=now+7d)
    // Rule 2: does not match (threshold=14, expiry=now+7d)
    const rules = [
      makeRule({ id: 'nr_r1', threshold_value: 7 }),
      makeRule({ id: 'nr_r2', threshold_value: 14 }),
    ];
    const expiryMs = NOW_MS + 7 * 86_400_000;
    const { db } = makeDb(rules, expiryMs);

    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    const result = await runCreditExpiryWarningCheck(makeEnv(db));

    expect(result.evaluated).toBe(2);
    expect(result.dispatched).toBe(1);
  });

  it('REVIEWS Gemini+Cursor MEDIUM 5: first DB prepare() call queries FROM notification_rules', async () => {
    const { runCreditExpiryWarningCheck } = await import('../../src/jobs/credit-expiry-warning');

    const { db, prepareSqlLog } = makeDb([], null);
    vi.spyOn(Date, 'now').mockReturnValue(NOW_MS);

    await runCreditExpiryWarningCheck(makeEnv(db));

    // The first SQL issued must be the notification_rules query, NOT users/keys
    expect(prepareSqlLog.length).toBeGreaterThan(0);
    expect(prepareSqlLog[0]).toMatch(/FROM notification_rules/i);
    expect(prepareSqlLog[0]).not.toMatch(/FROM users/i);
    expect(prepareSqlLog[0]).not.toMatch(/FROM console_keys/i);
  });
});
