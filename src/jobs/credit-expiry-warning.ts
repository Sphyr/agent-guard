// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';
import { dispatchCustomerAlert } from '../lib/customer-alert';
import { getWebhookForDelivery, recordDelivery, updateRuleLastFired } from '../lib/db/console-webhooks';
import { buildKeyring } from '../lib/crypto';

export interface CreditExpiryWarningResult {
  evaluated: number;
  dispatched: number;
}

export async function runCreditExpiryWarningCheck(env: Env): Promise<CreditExpiryWarningResult> {
  const nowMs = Date.now();

  // REVIEWS Gemini+Cursor MEDIUM 5: start from notification_rules (small cardinality)
  // — NOT a full scan of users or keys tables. For each matching rule, look up
  // the user's earliest non-zero credit purchase expiry as a second-level lookup.
  const rulesResult = await env.DB.prepare(
    `SELECT id, user_id, channel_id, threshold_value, dedup_window_seconds, last_fired_at
       FROM notification_rules
       WHERE trigger_type = 'CREDIT_EXPIRY_WARNING' AND active = 1`,
  ).all<{
    id: string;
    user_id: string;
    channel_id: string;
    threshold_value: number | null;
    dedup_window_seconds: number;
    last_fired_at: number | null;
  }>();

  const rules = rulesResult.results ?? [];
  let dispatched = 0;

  for (const rule of rules) {
    try {
      // Per-user expiry lookup: find the earliest non-zero credit purchase that expires.
      // credit_purchases table (migration 0001): columns balance_remaining_microcents + expires_at (Unix ms).
      const expiryRow = await env.DB.prepare(
        `SELECT MIN(expires_at) as expiry
           FROM credit_purchases
           WHERE user_id = ? AND balance_remaining_microcents > 0 AND expires_at IS NOT NULL`,
      )
        .bind(rule.user_id)
        .first<{ expiry: number | null }>();

      if (!expiryRow?.expiry) continue;

      // A rule with no threshold can never match — schema allows NULL threshold_value
      // and createNotificationRule permits it, so guard explicitly + log rather than
      // silently never firing.
      if (rule.threshold_value == null) {
        log.warn('credit_expiry_warning.rule_missing_threshold', { rule_id: rule.id });
        continue;
      }

      //  exact-match milestone evaluation: fires once when the expiry date crosses
      // the threshold, not on every cron run within the window.
      const daysUntil = Math.ceil((expiryRow.expiry - nowMs) / 86_400_000);
      if (daysUntil !== rule.threshold_value) continue;

      // Dedup gate: suppress re-fire within dedup_window_seconds.
      // Default 86400 (24h) set server-side by plan 04 POST /rules.
      // Best-effort: two concurrent cron isolates may both pass before either writes
      // last_fired_at — accepted risk (no distributed lock design decision).
      if (rule.last_fired_at !== null && nowMs - rule.last_fired_at < rule.dedup_window_seconds * 1000) {
        log.warn('notifications.dedup_suppressed', {
          rule_id: rule.id,
          trigger_type: 'CREDIT_EXPIRY_WARNING',
        });
        continue;
      }

      // Resolve the delivery channel and decrypt the secret.
      // getWebhookForDelivery returns null if the channel is not found or decryption fails.
      const channel = await getWebhookForDelivery(env.DB, rule.channel_id, rule.user_id, buildKeyring(env));
      if (!channel) continue;

      // dispatchCustomerAlert requires DispatchChannel { id, url, kind, secret }.
      // getWebhookForDelivery omits id — add it from rule.channel_id.
      const dispatchChannel = { id: rule.channel_id, ...channel };

      // dispatchCustomerAlert is from plan 03 (src/lib/customer-alert.ts).
      const { statusCode } = await dispatchCustomerAlert(
        dispatchChannel,
        {
          ...rule,
          trigger_type: 'CREDIT_EXPIRY_WARNING' as const,
          key_id: null,
          window_seconds: null,
          created_at: 0,
          active: 1 as const,
        },
        {
          trigger_type: 'CREDIT_EXPIRY_WARNING',
          key_id: null,
          session_hash: null,
          event_data: { days_until_expiry: daysUntil, expires_at: expiryRow.expiry },
          denial_proof_payload: null,
          denial_proof_sig: null,
        },
        env,
      );

      // Record delivery health regardless of outcome (preserves webhook health tracking).
      await recordDelivery(env.DB, rule.channel_id, 'CREDIT_EXPIRY_WARNING', statusCode);

      // Only update last_fired_at on confirmed 2xx — prevents dedup window from
      // advancing on failed attempts (which would silence retry for 86400s).
      if (statusCode !== null && statusCode >= 200 && statusCode < 300) {
        await updateRuleLastFired(env.DB, rule.id, nowMs);
        dispatched++;
      }
    } catch (e) {
      log.warn('credit_expiry_warning.rule_eval_failed', {
        rule_id: rule.id,
        error: e instanceof SphyrError ? e : new SphyrError('CREDIT_EXPIRY_WARNING_FAILED', { caught: true }),
      });
    }
  }

  return { evaluated: rules.length, dispatched };
}
