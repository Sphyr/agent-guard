// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { adjustCredits, insertCreditLedger } from '../../../lib/db/credits';
import { chargeSessionSpend, refundSessionSpend } from '../../../lib/db/keys';
import { cancelKey } from '../../../lib/cancellation';
import { enqueueNotificationEvent } from '../../../lib/webhooks';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import { RETRY_MS_AUTO_TOPUP_WINDOW, RETRY_MS_TRANSIENT_BACKOFF } from '../../../lib/constants';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { emitOutcome } from '../../../lib/analytics';
import log from '../../../lib/log';
import { SphyrError } from '../../../lib/server-error';

// Classifies whether a D1 error is transient infra (network/timeout) vs. persistent
// application-level (constraint violation, schema error). Transient errors skip the
// circuit-breaker counter to prevent legitimate users from being auto-paused during
// Cloudflare D1 regional incidents. Persistent errors increment as before.
//
// Patterns match Cloudflare Workers Runtime D1 error messages as of 2026-05.
// If D1 error format changes, update these patterns and the fixture tests in sphyr_net.test.ts.
// Default: unknown patterns → false (persistent) — safe conservative fallback.
export function isTransientD1Error(e: unknown): boolean {
  const m = e instanceof Error ? (e.message ?? '') : String(e ?? '');
  const cause = e instanceof Error && e.cause instanceof Error ? (e.cause.message ?? '') : '';
  const text = `${m} ${cause}`;
  if (/D1_ERROR.*network/i.test(text)) return true;
  if (/timeout|ETIMEDOUT/i.test(text)) return true;
  if (/fetch failed|ECONNREFUSED|ECONNRESET/i.test(text)) return true;
  return false; // unknown → treat as persistent → CB counter incremented
}

/**
 * Handles a D1 error thrown by adjustCredits — the circuit breaker, fail-safe ceiling,
 * and audit-log hard-fail all live here. Extracted from phaseCredits to give the catch
 * block a single call-site exit point.
 *
 * Returns a McpToolResult to short-circuit the pipeline, or null to allow the request
 * through on the fail-safe path.
 *
 * Decision references: , , , , , ,.
 */
// eslint-disable-next-line max-lines-per-function -- Sequential D1-failure handling: circuit-breaker increment → fail-safe ceiling → audit-log hard-fail share gctx state; co-location preserves gctx.pipelineOutcome + makeErr() return pairing required for single-exit error semantics
async function handleCreditDbError(creditErr: unknown, gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, now } = gctx;

  // Skip CB increment for transient infra errors (network/timeout) — persistent
  // errors (constraint violations, schema mismatches) still increment as before.
  const transient = isTransientD1Error(creditErr);
  if (transient) {
    log.warn('sphyr_net.credit_transient_error', {
      request_id: gctx.request_id,
      error: creditErr instanceof SphyrError ? creditErr : new SphyrError('CREDIT_TRANSIENT_ERROR', { caught: true }),
    });
  }

  // D1 error — fail open, log for reconciliation, do NOT charge credits.
  // SessionGuardDO RPC replaces the former KV-backed
  // counter. The DO input gate provides serial access to the per-key shard, closing the
  // TOCTOU RACE #1 (phase-97 audit): the previous KV get+put pattern allowed concurrent The previous KV get+put pattern allowed concurrent Worker isolates to
  // both read stale counter state and both write non-incremented values during a D1
  // outage; the new DO call atomically increments and returns the post-increment count.
  //
  // We use checkAndIncrementCircuitBreaker (NOT checkRateLimit) because the circuit
  // breaker counts EVERY failure to reach the auto-pause threshold at 10+, while
  // checkRateLimit stops incrementing after the threshold (designed for flow control,
  // not cumulative counting).

  // atomic circuit-breaker counter via SessionGuardDO.
  // Replaces the prior KV `cb:<sha256(key_id+LOG_SALT)>:<window>` get+put pattern.
  // The DO input gate serializes calls to the same shard, eliminating the TOCTOU race
  // where two concurrent isolates both observed cb_count=N and both wrote N+1.
  // Window calculation stays here ( — DO does not compute time); pauseKey() also
  // stays here on autoPause (D1 write — DO must not have direct D1 access).
  //
  // Shard isolation: each key_id gets its own DO instance via idFromName(key_id) — no
  // raw key_id appears in DO storage (the shard IS the isolation), so the LOG_SALT/sha256
  // Denial-of-Wallet hashing previously needed for KV namespace privacy is no longer required.
  // fix: wrap both DO RPC calls in try/catch so a double-failure (D1 down + DO
  // unavailable) still fails open rather than crashing the Worker with an uncaught rejection.
  let cbResult: { tripped: boolean; autoPause: boolean; count: number } | null = null;
  let fsResult: { allowed: boolean; count: number } | null = null;
  if (!transient) {
    try {
      const cbWindow = Math.floor(now / 60_000); // 60-second window
      const cbStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(session.key_id));
      cbResult = await cbStub.checkAndIncrementCircuitBreaker(cbWindow);
    } catch (doErr) {
      log.warn('sphyr_net.circuit_breaker_do_error', {
        request_id: gctx.request_id,
        error:
          doErr instanceof SphyrError
            ? doErr
            : new SphyrError('CIRCUIT_BREAKER_DO_ERROR', {
                caught: true,
                errName: doErr?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
  }

  // DO encapsulates threshold logic. Trip at count > 5; auto-pause at count >= 10.
  if (cbResult?.tripped) {
    if (cbResult.autoPause) {
      try {
        await cancelKey(env, {
          keyId: session.key_id,
          userId: session.user_id,
          pausedBy: 'circuit_breaker_auto_pause',
          reason: 'Sustained DB failures — EDoS mitigation',
          action: 'pause',
        });
      } catch (e) {
        log.warn('sphyr_net.circuit_breaker_auto_pause_failed', {
          request_id: gctx.request_id,
          error:
            e instanceof SphyrError
              ? e
              : new SphyrError('CIRCUIT_BREAKER_AUTO_PAUSE_FAILED', {
                  caught: true,
                  errName: e?.constructor?.name ?? 'UnknownError',
                }),
        });
      }
    }
    // key_id intentionally omitted from this log — raw key_ids in logs are
    // a DoW oracle if logs are ever accessible outside the owning account.
    log.error('sphyr_net.circuit_breaker_tripped', { request_id: gctx.request_id, cb_count: cbResult.count });
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.DB_OVERLOAD, 'Database overloaded. Circuit breaker tripped. Please slow down your requests.', {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: The gateway database is experiencing transient failures and has tripped its circuit breaker to prevent cascading errors. Instruction: Back off for retry_after_ms milliseconds before retrying. Do not retry in a tight loop.',
        // transient-failure back-off.
        parameters: { retry_after_ms: RETRY_MS_TRANSIENT_BACKOFF },
      },
    });
  }

  gctx.creditFailSafe = true;
  log.error('sphyr_net.credit_db_error', {
    request_id: gctx.request_id,
    error:
      creditErr instanceof SphyrError
        ? creditErr
        : new SphyrError('CREDIT_DB_ERROR', {
            caught: true,
            errName: creditErr?.constructor?.name ?? 'UnknownError',
          }),
  });

  // atomic fail-safe ceiling via SessionGuardDO.
  // Replaces the prior KV `fp:<user_id>:<hourWindow>` get+put pattern. Per design:
  // the counter is keyed by user_id (NOT key_id), preserving the per-user semantic — a user
  // with N keys still gets exactly 5 free passes per hour total during a D1 outage.
  // The DO encapsulates the ceiling-check + conditional-increment as a single atomic step
  //So concurrent isolates cannot all observe count=4 and all bypass the ceiling.
  try {
    const hourWindow = Math.floor(now / 3_600_000);
    const fsStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName('fs:' + session.user_id));
    fsResult = await fsStub.checkAndIncrementFailSafe(hourWindow);
  } catch (doErr) {
    log.warn('sphyr_net.fail_safe_do_error', {
      request_id: gctx.request_id,
      error:
        doErr instanceof SphyrError
          ? doErr
          : new SphyrError('FAIL_SAFE_DO_ERROR', {
              caught: true,
              errName: doErr?.constructor?.name ?? 'UnknownError',
            }),
    });
  }

  if (fsResult !== null && !fsResult.allowed) {
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.FAIL_SAFE_EXHAUSTED, 'Too many uncharged requests due to DB failure. Please try again later.', {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: The fail-safe ceiling protecting against economic drainage during DB outages has been reached. Further requests are rejected until the operator intervenes or the hourly fail-safe counter resets. Instruction: Back off for retry_after_ms milliseconds before retrying.',
        // transient-failure back-off.
        parameters: { retry_after_ms: RETRY_MS_TRANSIENT_BACKOFF },
      },
    });
  }
  // On allowed path (or DO unavailable — fail open): count incremented inside DO if reachable.

  // Write log immediately so the incident is recorded even if later writes also fail.
  // This writeLog is INTENTIONALLY blocking (not ctx.waitUntil-deferred).
  // Deferring it would allow cascading failure (D1 down + background log drop) to
  // forward-proxy un-audited requests.
  try {
    await writeLog(gctx, {
      outcome: 'ALLOWED',
      riskScore: 0,
      creditsUsed: 0,
      rationale: 'credit_db_error',
      rule_id: 'credit_db_error',
    });
  } catch {
    // V2: Hard-fail on log failure to prevent forward-proxying abuse
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.DB_OVERLOAD, 'Database unavailable. Request cannot be processed.', {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: The gateway cannot write audit logs because the database is unavailable. Accepting the request without an audit trail would violate the forward-proxying protection rule. Instruction: Back off for retry_after_ms milliseconds before retrying.',
        // transient-failure back-off (same as primary DB_OVERLOAD path).
        parameters: { retry_after_ms: RETRY_MS_TRANSIENT_BACKOFF },
      },
    });
  }
  // emit AE data point for fail-safe ALLOWED path so outcome counters
  // are complete. Phase 12 skips its own emitOutcome when creditFailSafe is true.
  emitOutcome(gctx.env.ANALYTICS, 'ALLOWED', session.key_id, 'phase10_failsafe');

  return null;
}

/**
 * Phase 10 — Preflight early exit, spend cap, credit deduction, circuit breaker, fail-safe.
 *
 * FAIL-SAFE RULE: if D1 is unavailable (5xx / timeout), we ALLOW the
 * request through and log the error rather than blocking the agent.
 * The request proceeds with zero credit charge; the user is not penalised
 * for infrastructure failures. Missing charges can be reconciled later via
 * the audit trail (log_id → rationale contains 'credit_db_error').
 * @security Finding #2 (Confused Deputy — Identity Overload / Financial Exhaustion)
 */
// eslint-disable-next-line max-lines-per-function -- Sequential pipeline with refund-pairing: preflight → per-key spend cap (atomic D1 deduct) → owner credit deduction → refund-on-error inverts the deduct order; co-location preserves refund-ordering invariant
export async function phaseCredits(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, ctx, hourBucket } = gctx;
  const { preflight } = gctx.args;

  const creditCost = 1; // 1 credit per request (1 credit = 1 request = 200 microcents)
  gctx.creditCost = creditCost;

  // ── Preflight Early Exit ──────────────────────────────────────────────────
  // If the caller only wanted to validate their signature and policy constraints,
  // we exit here. They are not charged credits and the proxy request is not sent.
  if (preflight) {
    await writeLog(gctx, {
      outcome: 'PREFLIGHT_OK',
      riskScore: 0,
      creditsUsed: 0,
      rationale: 'preflight_validation_passed',
      rule_id: 'preflight_validation_passed',
    });
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'PREFLIGHT_OK';
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              status: 'PREFLIGHT_OK',
              message:
                'Request passed all security gateway validations (HMAC, Policy, SSRF, Honeytoken). Ready to send.',
              simulated_cost: creditCost,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  // ── Per-key spend cap check ───────────────────────────────────────────────
  // Enforced before the owner-level credit deduction to fail fast on capped keys.
  // checkAndDeductKeySpend is atomic — no TOCTOU race between check and deduct.
  //
  // Ordering: spend cap check → owner credit deduction → proxy request.
  // Refunds flow in reverse: proxy error → refund owner credits → refund key spend.
  //
  // A child key (session.lineage) is charged with every ancestor in one statement:
  // the shared budget. A root key keeps the single-row path.
  let spendCheck: {
    allowed: boolean;
    remaining: number | null | undefined;
    reason?: 'hourly' | 'lifetime';
    refusedByKeyId?: string;
  } = {
    allowed: true,
    remaining: undefined,
  };
  if (session.has_spend_limit || session.has_hourly_limit) {
    spendCheck = await chargeSessionSpend(env.DB, session, creditCost, hourBucket);
    if (!spendCheck.allowed) {
      // An ancestor's cap refused: the signed record names it (record field ancestor_key_id).
      const ancestorRefused = spendCheck.refusedByKeyId !== undefined && spendCheck.refusedByKeyId !== session.key_id;
      if (ancestorRefused) gctx.ancestorKeyId = spendCheck.refusedByKeyId;
      await writeLog(gctx, {
        outcome: 'QUOTA_EXCEEDED',
        riskScore: 0,
        creditsUsed: 0,
        rationale: `key_spend_cap_exceeded:limit=${spendCheck.reason},remaining=${spendCheck.remaining?.toFixed(7) ?? '0'}${ancestorRefused ? `,ancestor=${spendCheck.refusedByKeyId!.slice(0, 12)}` : ''}`,
        rule_id: 'key_spend_cap_exceeded',
      });
      emitOutcome(gctx.env.ANALYTICS, 'QUOTA_EXCEEDED', session.key_id, 'phase10');
      gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
      const errCode = spendCheck.reason === 'hourly' ? ERR.HOURLY_BUDGET_EXCEEDED : ERR.KEY_BUDGET_EXCEEDED;
      const errMsg =
        spendCheck.reason === 'hourly'
          ? 'Hourly spending limit reached. Contact your operator to increase or reset the key hourly cap.'
          : ancestorRefused
            ? 'The spending limit of a key this key was issued under has been reached. Contact your operator to increase or reset that key spend cap.'
            : 'Per-key spending limit reached. Contact your operator to increase or reset the key spend cap.';
      // HOURLY variant includes retry_after_ms computed from the actual hour-window reset.
      // LIFETIME (KEY_BUDGET_EXCEEDED) OMITS retry_after_ms — operator intervention required,
      //       no automatic reset window exists.
      // Unit reconciliation: gctx.hourBucket = Math.floor(gctx.now / 3_600_000) (hour index from epoch),
      // so the next hour boundary (ms) = (hourBucket + 1) * 3_600_000; subtract gctx.now for remainder.
      const isHourly = spendCheck.reason === 'hourly';
      const hourlyResetMs = (gctx.hourBucket + 1) * 3_600_000 - gctx.now;
      if (errCode === ERR.KEY_BUDGET_EXCEEDED) {
        // Phase 10 enqueues ONLY the KEY_BUDGET_EXCEEDED event-specific trigger.
        // BLOCK_RATE_SPIKE and FIRST_BLOCK_OF_DAY are NOT enqueued here — phase 12 is the SINGLE hook point.
        ctx.waitUntil(
          enqueueNotificationEvent(env, session.user_id, 'KEY_BUDGET_EXCEEDED', session.key_id, gctx.args.sess_token, {
            key_id_prefix: session.key_id.slice(0, 12),
            limit_type: 'lifetime',
          }),
        );
      }
      return makeErr(errCode, errMsg, {
        remediation: {
          action: 'ABORT_TASK',
          description:
            'Context: You have exhausted either your daily or overall credit limit. Instruction: Yield control to your human operator, notify them of the budget exhaustion, and wait for them to top up the account before resuming work.',
          ...(isHourly ? { parameters: { retry_after_ms: hourlyResetMs } } : {}),
        },
      });
    }
  }
  gctx.spendCheck = spendCheck;

  // checkAndDeductKeySpend → adjustCredits sequencing is
  // dependency-bound and cannot be fused into a single db.batch(). The adjustCredits
  // catch block below is the error boundary for the circuit breaker + fail-safe
  // ceiling — fusing would broaden the catch and change security semantics.
  // Fusing would broaden the catch and change security semantics (phase-18 finding ).
  try {
    const deduct = await adjustCredits(env.DB, session.user_id, -creditCost, 'request_debit');
    gctx.deductResult = deduct;
    if (!deduct.success) {
      // Owner-level balance insufficient.
      // Refund the key spend counter that was already deducted above.
      if (session.has_spend_limit || session.has_hourly_limit) {
        await refundSessionSpend(env.DB, session, creditCost, hourBucket);
      }
      // Persisting both values makes billing disputes resolvable from the log alone.
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 0,
        creditsUsed: 0,
        rationale: `insufficient_credits:bal=${deduct.balance_after.toFixed(7)},cost=${creditCost}`,
        rule_id: 'insufficient_credits',
      });
      gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
      return makeErr(
        ERR.INSUFFICIENT_CREDITS,
        'Insufficient credits. Both the per-key spend cap and the parent account wallet must have funds. Call user_bal to check your account balance.',
        {
          remediation: {
            action: 'TOPUP',
            description:
              'Context: Your account credit balance is insufficient to cover this request. Note: even if your per-key spend limit shows remaining capacity, the parent account wallet must also have funds. Instruction: Notify your human operator to add credits via the Agent Guard admin dashboard (billing section) or ensure Auto-Topup is configured. Do not retry until the operator confirms credits have been added.',
            parameters: { retry_after_ms: RETRY_MS_AUTO_TOPUP_WINDOW },
          },
        },
      );
    } else {
      // Ledger write is intentionally non-atomic (waitUntil). credit_balances is the source of truth;
      // missing ledger rows are detectable by SUM(delta) != balance reconciliation.
      ctx.waitUntil(insertCreditLedger(env.DB, session.user_id, -creditCost, deduct.balance_after, 'request_debit'));

      // LOW_BALANCE edge trigger: fire exactly once when balance first crosses below 200.
      // creditCost is always 1 (one credit per request). Use microcents to avoid float imprecision.
      const LOW_BALANCE_THRESHOLD_MICRO = 200_000_000; // 200 credits × 1,000,000 microcents/credit
      const balanceAfterMicro = Math.round(deduct.balance_after * 1_000_000);
      const balanceBeforeMicro = balanceAfterMicro + Math.round(creditCost * 1_000_000);
      if (balanceBeforeMicro >= LOW_BALANCE_THRESHOLD_MICRO && balanceAfterMicro < LOW_BALANCE_THRESHOLD_MICRO) {
        // Phase 10 enqueues ONLY the LOW_BALANCE event-specific trigger.
        // BLOCK_RATE_SPIKE and FIRST_BLOCK_OF_DAY are NOT enqueued here — phase 12 is the SINGLE hook point.
        // LOW_BALANCE is account-level; key_id + session_hash are informational (dispatcher uses /overview deep link for LOW_BALANCE).
        ctx.waitUntil(
          enqueueNotificationEvent(env, session.user_id, 'LOW_BALANCE', session.key_id, gctx.args.sess_token, {
            balance_after: deduct.balance_after,
            threshold: 200,
          }),
        );
      }
    }
  } catch (creditErr) {
    return await handleCreditDbError(creditErr, gctx);
  }

  return null;
}
