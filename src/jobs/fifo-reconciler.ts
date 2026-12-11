// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import log from '../lib/log';
import { MS_PER_30_DAYS } from '../lib/constants';
import { generateId, saltedHash } from '../lib/crypto';
import { SphyrError } from '../lib/server-error';

/**
 * Result returned by runFifoReconciler().
 *
 * When `skipped` is true, the reconciler detected it had already run today
 * (idempotency gate) and returned without processing.
 */
export interface ReconcilerResult {
  skipped?: boolean;
  reason?: string;
  customers_processed: number;
  breakage_total_microcents: number;
  drift_violations: number;
  lifo_restored_microcents: number;
}

interface PurchaseRow {
  id: string;
  amount_microcents: number;
  balance_remaining_microcents: number;
  expires_at: number;
  purchased_at: number;
  calculated_drift: number;
}

interface CustomerResult {
  driftViolations: number;
  lifoRestoredMicro: number;
  breakageMicro: number;
}

// ── Step helpers ──────────────────────────────────────────────────────────────

/**
 * Step 0: Insert the run row for today (idempotency gate).
 * Returns false if today's run already completed (skip); true if this run should proceed.
 * Recovers from a previous crashed run by updating the stale row's id.
 */
// A run is considered "crashed" (safe to take over) only after this long without
// completing. Below it, an existing incomplete run is presumed still in progress and
// a second invocation must skip — preventing a concurrent double-apply of breakage. The
// reconciler iterates all users but completes well within 30 min. [SEC-2026-06-20]
const RECONCILER_STALE_MS = 30 * 60 * 1000;

async function acquireReconcilerRun(
  db: D1Database,
  today: string,
  runId: string,
  request_id: string,
): Promise<boolean> {
  const gateResult = await db
    .prepare(`INSERT OR IGNORE INTO reconciler_runs (id, run_date, started_at) VALUES (?, ?, ?)`)
    .bind(runId, today, Date.now())
    .run();

  if (gateResult.meta.changes === 0) {
    const existing = await db
      .prepare(`SELECT started_at, completed_at FROM reconciler_runs WHERE run_date = ?`)
      .bind(today)
      .first<{ started_at: number; completed_at: number | null }>();

    if (existing?.completed_at !== null && existing?.completed_at !== undefined) {
      log.info('fifo-reconciler.idempotency_skip', { request_id, date: today });
      return false;
    }

    // completed_at IS NULL means EITHER a crashed run OR one still in progress. Only take
    // over a STALE run; otherwise assume it is still running and skip to avoid two
    // concurrent runs both deducting breakage from the same not-yet-zeroed rows.
    if (Date.now() - (existing?.started_at ?? 0) < RECONCILER_STALE_MS) {
      log.warn('fifo-reconciler.in_progress_skip', { request_id, date: today });
      return false;
    }

    // Stale (presumed crashed) — take over the row with the new runId and a fresh
    // started_at so a third overlapping invocation also sees it as in-progress.
    await db
      .prepare(`UPDATE reconciler_runs SET id = ?, started_at = ? WHERE run_date = ? AND completed_at IS NULL`)
      .bind(runId, Date.now(), today)
      .run();
    log.warn('fifo-reconciler.previous_run_crashed', { request_id, date: today });
  }
  return true;
}

/**
 * Step 1: Measure drift for one customer via a single atomic window query.
 * Returns all purchase rows (sorted expires_at ASC) and the calculated drift value.
 */
async function step1MeasureDrift(
  db: D1Database,
  userId: string,
): Promise<{ rows: PurchaseRow[]; calculatedDrift: number }> {
  const driftQuery = await db
    .prepare(
      `SELECT
         p.id, p.amount_microcents, p.balance_remaining_microcents, p.expires_at, p.purchased_at,
         (SUM(p.balance_remaining_microcents) OVER () - b.balance) AS calculated_drift
       FROM credit_purchases p
       JOIN credit_balances b ON p.user_id = b.user_id
       WHERE p.user_id = ?
       ORDER BY p.expires_at ASC`,
    )
    .bind(userId)
    .all<PurchaseRow>();

  const rows = driftQuery.results ?? [];
  const calculatedDrift = rows[0]?.calculated_drift ?? 0;
  return { rows, calculatedDrift };
}

/**
 * Step 2: Bi-directional drift reconciliation.
 * Positive drift → FIFO burn (oldest purchase first).
 * Negative drift → LIFO restore (newest purchase first).
 * Returns the per-customer drift violation count and lifo-restored microcents.
 */
async function step2ResolveDrift(
  db: D1Database,
  request_id: string,
  userId: string,
  userIdHash: string,
  rows: PurchaseRow[],
  calculatedDrift: number,
): Promise<{ driftViolations: number; lifoRestoredMicro: number }> {
  const updatedRows: Array<{ id: string; new_balance: number }> = [];
  let driftViolations = 0;
  let lifoRestoredMicro = 0;

  if (calculatedDrift > 0) {
    let remaining = calculatedDrift;
    for (const row of rows) {
      if (remaining === 0) break;
      if (row.balance_remaining_microcents <= 0) continue;
      const burn = Math.min(remaining, row.balance_remaining_microcents);
      updatedRows.push({ id: row.id, new_balance: row.balance_remaining_microcents - burn });
      remaining -= burn;
    }
  } else if (calculatedDrift < 0) {
    const lifoRows = [...rows].sort((a, b) => b.purchased_at - a.purchased_at);
    const totalHeadroom = lifoRows.reduce((sum, r) => sum + (r.amount_microcents - r.balance_remaining_microcents), 0);

    if (totalHeadroom === 0) {
      log.error('fifo-reconciler.drift_violation', {
        request_id,
        user_id_hash: userIdHash,
        drift: calculatedDrift,
        reason: 'no_headroom',
      });
      driftViolations++;
    } else {
      let amountToRestore = Math.abs(calculatedDrift);
      for (const row of lifoRows) {
        if (amountToRestore === 0) break;
        const headroom = row.amount_microcents - row.balance_remaining_microcents;
        if (headroom <= 0) continue;
        const restore = Math.min(amountToRestore, headroom);
        updatedRows.push({ id: row.id, new_balance: row.balance_remaining_microcents + restore });
        amountToRestore -= restore;
        lifoRestoredMicro += restore;
      }
      if (amountToRestore > 0) {
        log.error('fifo-reconciler.drift_violation', {
          request_id,
          user_id_hash: userIdHash,
          remainder: amountToRestore,
          reason: 'lifo_exhausted',
        });
        driftViolations++;
      }
    }
  }

  if (updatedRows.length > 0) {
    await db.batch(
      updatedRows.map((r) =>
        db
          .prepare(`UPDATE credit_purchases SET balance_remaining_microcents = ? WHERE id = ?`)
          .bind(r.new_balance, r.id),
      ),
    );
  }

  return { driftViolations, lifoRestoredMicro };
}

/**
 * Step 3: Breakage — ALWAYS runs regardless of drift state.
 * Zeros expired purchases and applies absolute balance decrement with audit ledger entry.
 * Returns the total breakage in microcents for this customer.
 */
async function step3Breakage(db: D1Database, request_id: string, userId: string, now: number): Promise<number> {
  const expired = await db
    .prepare(
      `SELECT id, user_id, balance_remaining_microcents FROM credit_purchases
       WHERE user_id = ? AND expires_at < ? AND balance_remaining_microcents > 0`,
    )
    .bind(userId, now)
    .all<{ id: string; user_id: string; balance_remaining_microcents: number }>();

  if (!expired.results || expired.results.length === 0) return 0;

  const breakageAmount = expired.results.reduce((sum, r) => sum + r.balance_remaining_microcents, 0);

  await db.batch([
    ...expired.results.map((r) =>
      db.prepare(`UPDATE credit_purchases SET balance_remaining_microcents = 0 WHERE id = ?`).bind(r.id),
    ),
    // Absolute decrement — NO MAX(0, ...) floor clamp. Transient negatives self-correct
    // within FETCH_FORWARD_MS when in-flight refunds land.
    db
      .prepare(`UPDATE credit_balances SET balance = balance - ?, updated_at = ? WHERE user_id = ?`)
      .bind(breakageAmount, now, userId),
    // ORDER MATTERS: balance decrement above must precede this INSERT so the
    // subquery captures the post-decrement balance for the audit ledger.
    db
      .prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
       VALUES (?, ?, ?, (SELECT balance FROM credit_balances WHERE user_id = ?), 'breakage', ?)`,
      )
      .bind(generateId(), userId, -breakageAmount, userId, now),
  ]);

  return breakageAmount;
}

/**
 * Step 4: Mark purchases expiring within 30 days so a notification can be dispatched.
 * Sets warning_sent_at on qualifying rows (idempotent via IS NULL guard).
 */
async function step4ExpiryWarnings(
  db: D1Database,
  request_id: string,
  userId: string,
  userIdHash: string,
  now: number,
): Promise<void> {
  const thirtyDaysFromNow = now + MS_PER_30_DAYS;
  const expiring = await db
    .prepare(
      `SELECT id, balance_remaining_microcents FROM credit_purchases
       WHERE user_id = ? AND expires_at < ? AND warning_sent_at IS NULL AND balance_remaining_microcents > 0`,
    )
    .bind(userId, thirtyDaysFromNow)
    .all<{ id: string; balance_remaining_microcents: number }>();

  if (!expiring.results || expiring.results.length === 0) return;

  // Deferred: webhook/email notification dispatch is not implemented; only the warning_sent_at flag is set here.
  await db.batch(
    expiring.results.map((r) =>
      db.prepare(`UPDATE credit_purchases SET warning_sent_at = ? WHERE id = ?`).bind(now, r.id),
    ),
  );
  log.info('fifo-reconciler.expiry_warning_marked', {
    request_id,
    user_id_hash: userIdHash,
    count: expiring.results.length,
  });
}

/** Runs Steps 1–4 for a single customer. Returns null if the customer has no purchase rows. */
async function reconcileCustomer(
  env: Env,
  request_id: string,
  userId: string,
  userIdHash: string,
): Promise<CustomerResult | null> {
  const { rows, calculatedDrift } = await step1MeasureDrift(env.DB, userId);
  if (rows.length === 0) return null;

  const { driftViolations, lifoRestoredMicro } = await step2ResolveDrift(
    env.DB,
    request_id,
    userId,
    userIdHash,
    rows,
    calculatedDrift,
  );
  const now = Date.now();
  const breakageMicro = await step3Breakage(env.DB, request_id, userId, now);
  await step4ExpiryWarnings(env.DB, request_id, userId, userIdHash, now);

  return { driftViolations, lifoRestoredMicro, breakageMicro };
}

// ── Main orchestrator ─────────────────────────────────────────────────────────

/**
 * Daily FIFO credit reconciler — implements the 5-step FIFO reconciliation process.
 *
 * Step 0: Idempotency gate via reconciler_runs (run_date UNIQUE).
 * Step 1: Measure drift per customer (single atomic window query).
 * Step 2: Bi-directional drift reconciliation (FIFO positive, LIFO negative).
 * Step 3: Breakage deduction — ALWAYS runs, absolute decrement, db.batch() atomic.
 * Step 4: Expiry warnings (30-day lookahead, warning_sent_at guard).
 * Step 5: Finalize reconciler_runs row with stats.
 */
export async function runFifoReconciler(env: Env): Promise<ReconcilerResult> {
  const request_id = generateId();
  log.info('fifo-reconciler.start', { request_id });

  const today = new Date().toISOString().slice(0, 10);
  const runId = generateId();

  if (!(await acquireReconcilerRun(env.DB, today, runId, request_id))) {
    return {
      skipped: true,
      reason: 'already_ran',
      customers_processed: 0,
      breakage_total_microcents: 0,
      drift_violations: 0,
      lifo_restored_microcents: 0,
    };
  }

  const customers = await env.DB.prepare(`SELECT DISTINCT user_id FROM credit_purchases`).all<{ user_id: string }>();

  let customersProcessed = 0;
  let breakageTotalMicro = 0;
  let driftViolations = 0;
  let lifoRestoredMicro = 0;

  for (const customer of customers.results ?? []) {
    // Pitfall 6: compute user_id_hash ONCE per customer iteration (not per log call)
    const user_id_hash = await saltedHash(customer.user_id, env.LOG_SALT, 'user_id');
    try {
      const result = await reconcileCustomer(env, request_id, customer.user_id, user_id_hash);
      if (result !== null) {
        driftViolations += result.driftViolations;
        lifoRestoredMicro += result.lifoRestoredMicro;
        breakageTotalMicro += result.breakageMicro;
      }
      customersProcessed++;
    } catch (err) {
      log.error('fifo-reconciler.customer_error', {
        request_id,
        user_id_hash,
        error:
          err instanceof SphyrError
            ? err
            : new SphyrError('FIFO_RECONCILER_CUSTOMER_ERROR', {
                caught: true,
                errName: err?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
  }

  // Step 5: Finalize — AND completed_at IS NULL guard prevents overwriting a concurrent winner
  await env.DB.prepare(
    `UPDATE reconciler_runs
     SET completed_at = ?, customers_processed = ?, breakage_total_microcents = ?, drift_violations = ?, lifo_restored_microcents = ?
     WHERE run_date = ? AND completed_at IS NULL`,
  )
    .bind(Date.now(), customersProcessed, breakageTotalMicro, driftViolations, lifoRestoredMicro, today)
    .run();

  const result: ReconcilerResult = {
    customers_processed: customersProcessed,
    breakage_total_microcents: breakageTotalMicro,
    drift_violations: driftViolations,
    lifo_restored_microcents: lifoRestoredMicro,
  };
  log.info('fifo-reconciler.complete', { request_id, run_id: runId, ...result });
  return result;
}
