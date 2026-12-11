// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { adjustCredits, insertCreditLedger } from '../../lib/db/credits';
import { refundSessionSpend } from '../../lib/db/keys';
import type { GatewayContext } from './context';
import log from '../../lib/log';

/**
 * Refunds both owner-level credits and per-key spend counter.
 * No-op when creditFailSafe is active (credits were never charged) OR when creditRefunded is already true (already refunded — F_A guard).
 *
 * Ordering invariant: gctx.creditRefunded is set to true BEFORE the await to block concurrent
 * re-entry on single-threaded Workers. On D1 transient failure, the catch branch resets it
 * to false so the pipeline-level recovery or a retry can attempt the refund again.
 *
 * Spend-counter guard: refundKeySpend is nested inside if(refund.success) so the per-key
 * spend counter only moves when the credit balance ledger entry succeeds — preventing counter divergence.
 */
export async function refundCredits(gctx: GatewayContext, reason: string): Promise<void> {
  if (gctx.creditFailSafe) return;
  if (gctx.creditRefunded) return;
  // Optimistic flag set BEFORE await — blocks concurrent re-entry on single-threaded Workers.
  // Reset to false ONLY in the catch branch if adjustCredits throws.
  gctx.creditRefunded = true;
  const session = gctx.session!;
  try {
    // Use 'request_debit_refund' operation — optimistic reversal path, relative increment, no credit_purchases touch.
    // The `reason` string is preserved for the ledger entry only.
    const refund = await adjustCredits(gctx.env.DB, session.user_id, gctx.creditCost, 'request_debit_refund');
    if (refund.success) {
      gctx.ctx.waitUntil(
        insertCreditLedger(gctx.env.DB, session.user_id, gctx.creditCost, refund.balance_after, reason),
      );
      // refundSessionSpend inside success guard so spend counter and credit balance move atomically.
      if (session.has_spend_limit || session.has_hourly_limit) {
        await refundSessionSpend(gctx.env.DB, session, gctx.creditCost, gctx.hourBucket);
      }
    } else {
      // log.error makes previously silent failure visible for operational triage.
      // Payload: {creditCost, reason} only — no raw user_id (PII; no pre-computed hash available here).
      log.error('refundCredits.adjust_failed', { creditCost: gctx.creditCost, reason });
    }
  } catch (e) {
    // Roll back optimistic flag so pipeline-level recovery or a retry can re-attempt.
    gctx.creditRefunded = false;
    throw e;
  }
}
