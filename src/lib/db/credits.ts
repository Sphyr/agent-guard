// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { generateId } from '../crypto';
import { CREDIT_SCALE, MICROCENTS_PER_CREDIT, SIGNUP_BONUS_CREDITS, MS_PER_YEAR } from '../constants';
import { SphyrError } from '../server-error';

// ─── Microcent conversion helpers ────────────────────────────────────────────
// D1 stores financial values as INTEGER microcents (1 credit = 200 microcents).
// These helpers convert at the db.ts boundary — callers work with credit counts.

/** Convert credits → integer microcents for D1 writes. (1 credit = 200 microcents) */
export function toMicro(credits: number): number {
  return Math.round(credits * CREDIT_SCALE);
}

/** Convert integer microcents from D1 → credits for callers. (1 credit = 1 request) */
export function fromMicro(microcents: number): number {
  return microcents / CREDIT_SCALE;
}

// Suppress unused-import warning during transition period — MICROCENTS_PER_CREDIT
// is re-exported for callers that want to reference the canonical constant directly.
export { MICROCENTS_PER_CREDIT };

// ─── Credit helpers ───────────────────────────────────────────────────────────

export async function getCreditBalance(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
    .bind(userId)
    .first<{ balance: number }>();
  return row ? fromMicro(row.balance) : 0;
}

/**
 * Atomically adjusts credits via 4 distinct SQL paths based on operation type.
 *
 * Path 1 — request_debit: Floor-guarded atomic decrement (hot path, O(1)).
 *   Returns { success: false } if balance is insufficient — no negative balances.
 *
 * Path 2 — stripe_topup | signup_bonus | admin_grant: Relative increment.
 *   The credit_purchases row is written by the call site via db.batch().
 *
 * Path 3 — refund: Absolute decrement, NO floor guard (Stripe refund must succeed).
 *   The credit_purchases row zeroing is done by handleChargeRefunded's db.batch().
 *
 * Path 4 — request_debit_refund: Optimistic reversal relative increment.
 *   Used by gateway refund path when upstream fails.
 */
export async function adjustCredits(
  db: D1Database,
  userId: string,
  delta: number,
  operation: 'request_debit' | 'stripe_topup' | 'signup_bonus' | 'admin_grant' | 'refund' | 'request_debit_refund',
): Promise<{ success: boolean; balance_after: number }> {
  const now = Date.now();
  const microDelta = toMicro(Math.abs(delta));

  if (operation === 'request_debit') {
    // Path 1: Floor-guarded atomic decrement — rejects if balance < cost
    const updateRow = await db
      .prepare(
        `UPDATE credit_balances
         SET balance = balance - ?, updated_at = ?
         WHERE user_id = ? AND balance >= ?
         RETURNING balance`,
      )
      .bind(microDelta, now, userId, microDelta)
      .first<{ balance: number }>();

    if (!updateRow) {
      return { success: false, balance_after: await getCreditBalance(db, userId) };
    }
    return { success: true, balance_after: fromMicro(updateRow.balance) };
  }

  if (operation === 'stripe_topup' || operation === 'signup_bonus' || operation === 'admin_grant') {
    // Path 2: Relative increment — credit_purchases row written by call site
    const updateRow = await db
      .prepare(`UPDATE credit_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ? RETURNING balance`)
      .bind(microDelta, now, userId)
      .first<{ balance: number }>();

    if (!updateRow) {
      return { success: false, balance_after: 0 };
    }
    return { success: true, balance_after: fromMicro(updateRow.balance) };
  }

  if (operation === 'refund') {
    // Path 3: Absolute decrement — no floor guard (refund must always succeed)
    // credit_purchases zeroing is handled by handleChargeRefunded's db.batch()
    const updateRow = await db
      .prepare(`UPDATE credit_balances SET balance = balance - ?, updated_at = ? WHERE user_id = ? RETURNING balance`)
      .bind(microDelta, now, userId)
      .first<{ balance: number }>();

    if (!updateRow) {
      return { success: false, balance_after: 0 };
    }
    return { success: true, balance_after: fromMicro(updateRow.balance) };
  }

  if (operation === 'request_debit_refund') {
    // Path 4: Optimistic reversal — relative increment, no credit_purchases touch
    const updateRow = await db
      .prepare(`UPDATE credit_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ? RETURNING balance`)
      .bind(microDelta, now, userId)
      .first<{ balance: number }>();

    if (!updateRow) {
      return { success: false, balance_after: 0 };
    }
    return { success: true, balance_after: fromMicro(updateRow.balance) };
  }

  throw new SphyrError('INVALID_OPERATION', { fn: 'adjustCredits', received: operation });
}

/**
 * Appends a record to the credit ledger for audit trail.
 * PERFORMANCE NOTE: Split from adjustCredits to allow async deferral via ctx.waitUntil.
 * CAVEAT: A worker crash mid-execution will leave a ledger gap (best-effort audit).
 */
export async function insertCreditLedger(
  db: D1Database,
  userId: string,
  delta: number,
  balanceAfter: number,
  reason: string,
  stripeEventId?: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO credit_ledger
         (id, user_id, delta, balance_after, reason, stripe_event_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(generateId(), userId, toMicro(delta), toMicro(balanceAfter), reason, stripeEventId ?? null, Date.now())
    .run();
}

export async function hasCreditLedgerEntry(db: D1Database, stripeEventId: string): Promise<boolean> {
  const row = await db
    .prepare('SELECT 1 FROM credit_ledger WHERE stripe_event_id = ? LIMIT 1')
    .bind(stripeEventId)
    .first();
  return row !== null;
}

// ─── User bootstrap ───────────────────────────────────────────────────────────

/**
 * Ensures a user row and a credit_balances row exist.
 * Safe to call repeatedly — both statements use INSERT OR IGNORE.
 * Called from audit_sess (first API call) and the Stripe webhook (first payment).
 *
 * Returns { isNew: true } when the user row was just created (first call).
 * On first call, also grants the SIGNUP_BONUS (1,000 free requests = $0.20).
 */
export async function createUser(
  db: D1Database,
  opts: { id: string; stripeId?: string | null },
): Promise<{ isNew: boolean }> {
  const now = Date.now();
  const results = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO users
           (id, stripe_id, status, tier, created_at, updated_at)
         VALUES (?, ?, 'active', 'free', ?, ?)`,
      )
      .bind(opts.id, opts.stripeId ?? null, now, now),
    db
      .prepare(
        `INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at)
         VALUES (?, 0, ?)`,
      )
      .bind(opts.id, now),
  ]);

  const isNew = (results[0]?.meta?.changes ?? 0) > 0;

  if (isNew) {
    // Grant signup bonus atomically via db.batch() — credit_purchases + balance + ledger
    // in a single atomic operation. SIGNUP_BONUS_CREDITS requests × 200 microcents/request.
    const microBonus = toMicro(SIGNUP_BONUS_CREDITS); // 1,000 requests × 200 microcents/request = 200,000
    const bonusNow = Date.now();
    const expiresAt = bonusNow + MS_PER_YEAR; // 12 months

    await db.batch([
      db
        .prepare(
          `INSERT INTO credit_purchases
             (id, user_id, source, amount_microcents, balance_remaining_microcents,
              purchased_at, expires_at, created_at)
           VALUES (?, ?, 'signup_bonus', ?, ?, ?, ?, ?)`,
        )
        .bind(generateId(), opts.id, microBonus, microBonus, bonusNow, expiresAt, bonusNow),
      db
        .prepare(`UPDATE credit_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ?`)
        .bind(microBonus, bonusNow, opts.id),
      db
        .prepare(
          `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
           VALUES (?, ?, ?, (SELECT balance FROM credit_balances WHERE user_id = ?), 'signup_bonus', ?)`,
        )
        .bind(generateId(), opts.id, microBonus, opts.id, bonusNow),
    ]);
  }

  return { isNew };
}
