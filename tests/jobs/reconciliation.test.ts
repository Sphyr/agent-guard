// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import { runLedgerReconciliation } from '../../src/jobs/hardening';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { TEST_USER_ID } from '../helpers/fixtures';
import { CREDIT_SCALE } from '../../src/lib/constants';
import { fetchMock } from '../helpers/fetch-mock';
import { fixtureNowMs } from '../helpers/clock';

/** Convert float credits to integer microcents for direct D1 inserts in tests. */
const toMicro = (credits: number) => Math.round(credits * CREDIT_SCALE);

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await resetTestState();
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
  fetchMock.deactivate();
});

describe('runLedgerReconciliation', () => {
  it('detects drift when credit_balances.balance does not match ledger sum', async () => {
    fetchMock.get('https://hooks.example.com').intercept({ path: '/test-alerts', method: 'POST' }).reply(200, '');
    // Seed user with balance 6.0 but insert ledger rows summing to 4.5 (microcents in D1)
    await seedUser(TEST_USER_ID, 6.0);
    const now = fixtureNowMs();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
           VALUES ('led-001', ?, ?, ?, 'stripe_topup', ?)`,
      ).bind(TEST_USER_ID, toMicro(10.0), toMicro(10.0), now),
      env.DB.prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
           VALUES ('led-002', ?, ?, ?, 'request_debit', ?)`,
      ).bind(TEST_USER_ID, toMicro(-5.5), toMicro(4.5), now),
    ]);
    // credit_balances.balance = 6 * 200 = 1200 microcents, ledger sum = (10 - 5.5) * 200 = 900 → drift = 300

    const report = await runLedgerReconciliation(env as unknown as Parameters<typeof runLedgerReconciliation>[0]);

    expect(report.drifted_users).toBe(1);
    expect(report.drifts).toHaveLength(1);
    expect(report.drifts[0]!.user_id).toBe(TEST_USER_ID);
    expect(report.drifts[0]!.balance).toBeCloseTo(6.0, 5);
    expect(report.drifts[0]!.ledger_sum).toBeCloseTo(4.5, 5);
    expect(report.drifts[0]!.drift).toBeCloseTo(1.5, 5);
  });

  it('reports zero drift when balance matches ledger sum exactly', async () => {
    await seedUser(TEST_USER_ID, 4.5);
    const now = fixtureNowMs();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
           VALUES ('led-003', ?, ?, ?, 'stripe_topup', ?)`,
      ).bind(TEST_USER_ID, toMicro(10.0), toMicro(10.0), now),
      env.DB.prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
           VALUES ('led-004', ?, ?, ?, 'request_debit', ?)`,
      ).bind(TEST_USER_ID, toMicro(-5.5), toMicro(4.5), now),
    ]);
    // credit_balances.balance = 4,500,000 microcents, ledger sum = 4,500,000 → no drift

    const report = await runLedgerReconciliation(env as unknown as Parameters<typeof runLedgerReconciliation>[0]);

    expect(report.drifted_users).toBe(0);
    expect(report.drifts).toHaveLength(0);
  });
});
