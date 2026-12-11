// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser, seedCreditPurchase, seedReconcilerRun } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { runFifoReconciler } from '../../src/jobs/fifo-reconciler';

const UID = 'user_reconciler_test_01';

beforeAll(applySchema);
beforeEach(async () => {
  await resetTestState();
});

// Helper: get current balance from D1 (in microcents)
async function getBalanceMicro(userId: string): Promise<number> {
  const row = await env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
    .bind(userId)
    .first<{ balance: number }>();
  return row?.balance ?? 0;
}

// Helper: get balance_remaining for a purchase by id
async function getPurchaseRemaining(purchaseId: string): Promise<number | null> {
  const row = await env.DB.prepare('SELECT balance_remaining_microcents FROM credit_purchases WHERE id = ?')
    .bind(purchaseId)
    .first<{ balance_remaining_microcents: number }>();
  return row?.balance_remaining_microcents ?? null;
}

// Helper: get warning_sent_at for a purchase by id
async function getWarningSentAt(purchaseId: string): Promise<number | null | undefined> {
  const row = await env.DB.prepare('SELECT warning_sent_at FROM credit_purchases WHERE id = ?')
    .bind(purchaseId)
    .first<{ warning_sent_at: number | null }>();
  return row?.warning_sent_at;
}

// Helper: today as YYYY-MM-DD string (matches reconciler's key)
function todayStr(): string {
  return new Date().toISOString().slice(0, 10);
}

// ─── Step 0: Idempotency Gate ─────────────────────────────────────────────────

describe('fifo-reconciler: Step 0 — idempotency gate', () => {
  it('Test 17: second run on same day skips (returns { skipped: true })', async () => {
    await seedUser(UID, 1.0);
    await seedCreditPurchase(UID, 1.0);

    // Seed a completed run for today
    await seedReconcilerRun(todayStr(), fixtureNowMs());

    const result = await runFifoReconciler(env as any);

    expect(result.skipped).toBe(true);
    expect(result.reason).toBe('already_ran');
    expect(result.customers_processed).toBe(0);
  });

  it('Test 18: crash recovery — a STALE incomplete run (completed_at IS NULL) is taken over', async () => {
    await seedUser(UID, 1.0);
    await seedCreditPurchase(UID, 1.0);

    // Seed a crashed run: completed_at IS NULL AND started_at older than the stale window.
    await seedReconcilerRun(todayStr(), null, fixtureNowMs() - 31 * 60 * 1000);

    const result = await runFifoReconciler(env as any);

    // Should NOT be skipped — stale crashed runs must be retried
    expect(result.skipped).toBeUndefined();
    expect(result.customers_processed).toBe(1);
  });

  it('Test 18b: a FRESH incomplete run is presumed in-progress and skipped [SEC-2026-06-20]', async () => {
    await seedUser(UID, 1.0);
    await seedCreditPurchase(UID, 1.0);

    // completed_at IS NULL but started recently — a concurrent run is likely still
    // executing; a second invocation must skip to avoid a double-applied breakage.
    await seedReconcilerRun(todayStr(), null, fixtureNowMs() - 60 * 1000);

    const result = await runFifoReconciler(env as any);

    expect(result.skipped).toBe(true);
  });
});

// ─── Step 2: Bi-Directional Drift Reconciliation ─────────────────────────────

describe('fifo-reconciler: Step 2 — positive drift (FIFO burn)', () => {
  it('Test 19: FIFO burn distributes to oldest purchase first', async () => {
    // Setup: user has 2 purchases, balance is LESS than total purchase remaining
    // This simulates positive drift (unreconciled burn from hot path)
    await seedUser(UID, 0.5); // 500_000 microcents actual balance

    const now = fixtureNowMs();
    // Oldest purchase (expires sooner — must be burned first)
    const oldId = await seedCreditPurchase(UID, 0.7, {
      expiresAt: now + 10 * 24 * 60 * 60 * 1000, // 10 days from now
      balanceRemaining: 0.7,
    });
    // Newer purchase (expires later — FIFO spares this one)
    const newId = await seedCreditPurchase(UID, 0.5, {
      expiresAt: now + 200 * 24 * 60 * 60 * 1000, // 200 days from now
      balanceRemaining: 0.5,
    });

    // Total ledger: 140 + 100 = 240 microcents (CREDIT_SCALE=200)
    // Actual balance: 100 microcents
    // Drift = 240 - 100 = 140 microcents
    // FIFO: oldest purchase should be burned first (140 → 0), newer untouched

    const result = await runFifoReconciler(env as any);

    expect(result.customers_processed).toBe(1);
    expect(result.drift_violations).toBe(0);

    // Oldest purchase should be zeroed
    const oldRemaining = await getPurchaseRemaining(oldId);
    expect(oldRemaining).toBe(0);

    // Newer purchase should be untouched
    const newRemaining = await getPurchaseRemaining(newId);
    expect(newRemaining).toBe(100);
  });
});

describe('fifo-reconciler: Step 2 — negative drift (LIFO restore)', () => {
  it('Test 20: LIFO restore adds to newest purchase first', async () => {
    // Setup: user has balance GREATER than total purchase remaining
    // This simulates negative drift (escrow returns / optimistic refund pending)
    await seedUser(UID, 1.5); // 1_500_000 microcents actual balance

    const now = fixtureNowMs();
    // Older purchase (purchased 30 days ago — LIFO skips this one)
    const oldId = await seedCreditPurchase(UID, 1.0, {
      expiresAt: now + 10 * 24 * 60 * 60 * 1000,
      purchasedAt: now - 30 * 24 * 60 * 60 * 1000, // 30 days ago
      balanceRemaining: 0.5, // partially burned — 500_000 microcents remaining
    });
    // Newer purchase (purchased now — LIFO restores this one first)
    const newId = await seedCreditPurchase(UID, 1.0, {
      expiresAt: now + 200 * 24 * 60 * 60 * 1000,
      purchasedAt: now, // most recent
      balanceRemaining: 0.5, // partially burned — 500_000 microcents remaining
    });

    // Total ledger: 100 + 100 = 200 microcents (CREDIT_SCALE=200)
    // Actual balance: 300 microcents
    // Drift = 200 - 300 = -100 microcents (negative)
    // LIFO: newest purchase gets restored first (up to its original amount)

    const result = await runFifoReconciler(env as any);

    expect(result.customers_processed).toBe(1);
    expect(result.lifo_restored_microcents).toBe(100);

    // Newer purchase should be restored toward its original 200
    const newRemaining = await getPurchaseRemaining(newId);
    expect(newRemaining).toBe(200); // fully restored to original

    // Older purchase should be untouched (LIFO stops when drift is resolved)
    const oldRemaining = await getPurchaseRemaining(oldId);
    expect(oldRemaining).toBe(100);
  });
});

// ─── Step 3: Breakage ─────────────────────────────────────────────────────────

describe('fifo-reconciler: Step 3 — breakage', () => {
  it('Test 21: expired purchases zeroed, balance decremented absolutely (no floor)', async () => {
    // Setup: user has 1.0 credits in balance, 0.3 credits in an EXPIRED purchase
    await seedUser(UID, 1.0); // 1_000_000 microcents

    const pastExpiry = fixtureNowMs() - 1000; // already expired
    const expiredId = await seedCreditPurchase(UID, 0.3, {
      expiresAt: pastExpiry,
      balanceRemaining: 0.3,
    });
    // Non-expired purchase — should NOT be touched
    const activeId = await seedCreditPurchase(UID, 0.7, {
      expiresAt: fixtureNowMs() + 365 * 24 * 60 * 60 * 1000,
      balanceRemaining: 0.7,
    });

    // Drift = (60 + 140) - 200 = 0 (no drift, CREDIT_SCALE=200)
    // Step 3 should zero expired purchase and deduct 60 from balance absolutely

    const result = await runFifoReconciler(env as any);

    expect(result.customers_processed).toBe(1);
    expect(result.breakage_total_microcents).toBe(60);

    // Expired purchase zeroed
    const expiredRemaining = await getPurchaseRemaining(expiredId);
    expect(expiredRemaining).toBe(0);

    // Active purchase untouched
    const activeRemaining = await getPurchaseRemaining(activeId);
    expect(activeRemaining).toBe(140);

    // Balance decremented absolutely: 200 - 60 = 140
    const balanceMicro = await getBalanceMicro(UID);
    expect(balanceMicro).toBe(140);

    // Ledger entry created for breakage
    const ledgerRow = await env.DB.prepare(
      "SELECT reason, delta FROM credit_ledger WHERE user_id = ? AND reason = 'breakage'",
    )
      .bind(UID)
      .first<{ reason: string; delta: number }>();
    expect(ledgerRow?.reason).toBe('breakage');
    expect(ledgerRow?.delta).toBe(-60);
  });

  it('Test 22: breakage runs even when drift violations exist', async () => {
    // Setup: user has MORE balance than all purchase rows combined (negative drift)
    // AND all purchases are at their original amount (no headroom for LIFO restore)
    // → This produces a DRIFT_VIOLATION
    await seedUser(UID, 2.0); // 2_000_000 microcents

    const pastExpiry = fixtureNowMs() - 1000; // expired
    const expiredId = await seedCreditPurchase(UID, 0.5, {
      expiresAt: pastExpiry,
      balanceRemaining: 0.5, // fully at original — no headroom for LIFO
    });

    // Drift = 100 - 400 = -300 (negative, no LIFO headroom → violation, CREDIT_SCALE=200)
    // Step 3 MUST still run and zero the expired purchase

    const result = await runFifoReconciler(env as any);

    expect(result.drift_violations).toBeGreaterThan(0);
    expect(result.breakage_total_microcents).toBe(100);

    // Expired purchase must still be zeroed even though drift violated
    const remaining = await getPurchaseRemaining(expiredId);
    expect(remaining).toBe(0);
  });
});

// ─── Step 4: Expiry Warnings ─────────────────────────────────────────────────

describe('fifo-reconciler: Step 4 — expiry warnings', () => {
  it('Test 23: warning_sent_at set for purchases expiring within 30 days', async () => {
    await seedUser(UID, 1.0);

    // Purchase expiring in 15 days (within 30-day warning window)
    const expiringId = await seedCreditPurchase(UID, 1.0, {
      expiresAt: fixtureNowMs() + 15 * 24 * 60 * 60 * 1000,
    });

    await runFifoReconciler(env as any);

    const warningSentAt = await getWarningSentAt(expiringId);
    expect(warningSentAt).not.toBeNull();
    expect(typeof warningSentAt).toBe('number');
    expect(warningSentAt!).toBeGreaterThan(0);
  });

  it('Test 24: already-warned purchases (warning_sent_at NOT NULL) are skipped', async () => {
    await seedUser(UID, 1.0);

    const now = fixtureNowMs();
    const expiringId = await seedCreditPurchase(UID, 1.0, {
      expiresAt: now + 15 * 24 * 60 * 60 * 1000,
    });

    // Pre-set warning_sent_at to simulate already-warned purchase
    const originalWarnTime = now - 1000;
    await env.DB.prepare('UPDATE credit_purchases SET warning_sent_at = ? WHERE id = ?')
      .bind(originalWarnTime, expiringId)
      .run();

    await runFifoReconciler(env as any);

    // warning_sent_at should remain at the original value (not updated again)
    const warningSentAt = await getWarningSentAt(expiringId);
    expect(warningSentAt).toBe(originalWarnTime);
  });
});

// ─── Drift Invariant ─────────────────────────────────────────────────────────

describe('fifo-reconciler: drift invariant', () => {
  it('Test 25: after reconciliation, SUM(balance_remaining) >= balance (pre-breakage)', async () => {
    // Setup: two purchases with positive drift (hot path burned but ledger not yet updated)
    await seedUser(UID, 0.8); // 800_000 microcents — less than total purchase sum

    const now = fixtureNowMs();
    await seedCreditPurchase(UID, 0.6, {
      expiresAt: now + 100 * 24 * 60 * 60 * 1000,
      balanceRemaining: 0.6,
    });
    await seedCreditPurchase(UID, 0.6, {
      expiresAt: now + 200 * 24 * 60 * 60 * 1000,
      balanceRemaining: 0.6,
    });

    // Total ledger: 1_200_000, balance: 800_000 → drift = 400_000 (positive)
    // After FIFO reconciliation, oldest purchase should be reduced by 400_000

    await runFifoReconciler(env as any);

    // After reconciliation: SUM(balance_remaining) should >= balance
    const purchases = await env.DB.prepare(
      'SELECT SUM(balance_remaining_microcents) as total FROM credit_purchases WHERE user_id = ? AND expires_at > ?',
    )
      .bind(UID, fixtureNowMs())
      .first<{ total: number }>();
    const balance = await env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
      .bind(UID)
      .first<{ balance: number }>();

    expect(purchases!.total).toBeGreaterThanOrEqual(balance!.balance);
  });
});
