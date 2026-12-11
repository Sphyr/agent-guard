// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── Notification Queue Consumer ─────────────────────────────────────────────
// Implements unified delivery architecture:
//   - Loads rules from KV cache (key: notif_rules:{user_id}, TTL 300s)
//   - BLOCK_RATE_SPIKE: calls SessionGuardDO.trackBlock ring buffer
//   - FIRST_BLOCK_OF_DAY: UTC-dated fbod KV flag with 48h TTL
//   - Per-rule dedup gate — best-effort, no distributed lock
//   - Polymorphic dispatch via dispatchCustomerAlert
//   - Single-attempt ack semantics: zero retry calls
//   - DLQ handler: terminal — records delivery health then acks

import type { NotificationEventMessage } from '../lib/webhooks';
import log from '../lib/log';
import type { Env } from '../types';
import type { NotificationRule } from '../lib/db/console-webhooks';
import {
  getAllActiveRulesForUser,
  getWebhookForDelivery,
  updateRuleLastFired,
  recordDelivery,
} from '../lib/db/console-webhooks';
import { dispatchCustomerAlert, type CustomerAlertEvent } from '../lib/customer-alert';
import { saltedHash, buildKeyring } from '../lib/crypto';
import { SphyrError } from '../lib/server-error';

// ─── File-local helpers ────────────────────────────────────────────────────────

/**
 * Loads all active notification rules for a user.
 * First checks KV cache (notif_rules:{user_id}). On miss or parse failure,
 * falls back to D1 and re-populates the cache with TTL 300s.
 */
async function loadRules(env: Env, userId: string): Promise<NotificationRule[]> {
  const cacheKey = `notif_rules:${userId}`;
  const cached = await env.SESSIONS.get(cacheKey);
  if (cached !== null) {
    try {
      const rules = JSON.parse(cached) as NotificationRule[];
      if (Array.isArray(rules)) return rules;
    } catch {
      // fall through to D1 fallback on parse error
    }
  }
  // D1 fallback: load all active rules for this user.
  // A transient D1 read failure here otherwise surfaces only as the generic per-message
  // 'message_failed' log before the message is acked (dropped). Emit a distinct, alertable
  // error first so non-delivery of a security-block alert on an infra blip is observable
  // rather than silently buried — then re-throw to preserve the single-attempt ack policy.
  let rules: NotificationRule[];
  try {
    rules = await getAllActiveRulesForUser(env.DB, userId);
  } catch (err) {
    log.error('notifications.consumer.rules_load_failed', {
      user_id: userId,
      error: err instanceof SphyrError ? err : new SphyrError('RULES_LOAD_FAILED', { caught: true }),
    });
    throw err;
  }
  // Re-populate KV cache with TTL 300s
  await env.SESSIONS.put(cacheKey, JSON.stringify(rules), { expirationTtl: 300 });
  return rules;
}

/**
 * Looks up the denial_proof columns from request_logs for the given session hash.
 * Gracefully degrades to { payload: null, sig: null } on error (
 * "Reading denial_proof at alert dispatch time by re-signing" — we READ, do NOT re-sign).
 */
async function lookupDenialProof(
  env: Env,
  sessionHash: string,
): Promise<{ payload: string | null; sig: string | null }> {
  try {
    const hash = await saltedHash(sessionHash, env.LOG_SALT, 'sess_token');
    const row = await env.DB.prepare(
      `SELECT denial_proof_payload, denial_proof_sig
         FROM request_logs
         WHERE sess_token_hash = ? AND outcome IN ('BLOCKED','INBOUND_BLOCKED')
         ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(hash)
      .first<{ denial_proof_payload: string | null; denial_proof_sig: string | null }>();
    return { payload: row?.denial_proof_payload ?? null, sig: row?.denial_proof_sig ?? null };
  } catch (err) {
    log.warn('notifications.consumer.denial_proof_lookup_failed', {
      error: err instanceof SphyrError ? err : new SphyrError('DENIAL_PROOF_LOOKUP_FAILED', { caught: true }),
    });
    return { payload: null, sig: null };
  }
}

/**
 * Computes the UTC date string "YYYY-MM-DD" from a timestamp.
 * // UTC explicit Cursor LOW 11 — do NOT use locale-dependent slicing
 */
function getTodayUtcDate(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

// Trigger types that require blocking context (per session)
const BLOCK_PROOF_TRIGGERS = new Set(['BLOCK_RATE_SPIKE', 'FIRST_BLOCK_OF_DAY', 'HONEYTOKEN', 'ENTROPY_BLOCKED']);

/**
 * Best-effort channel resolution for DLQ messages.
 * Re-loads active rules for the message's user + trigger_type to find channel_ids.
 * Returns empty array if resolution fails (caller still acks).
 */
async function resolveDlqChannels(env: Env, message: NotificationEventMessage): Promise<string[]> {
  const rules = await getAllActiveRulesForUser(env.DB, message.user_id);
  const matching = rules.filter(
    (r) => r.trigger_type === message.trigger_type && (r.key_id === null || r.key_id === message.key_id),
  );
  return [...new Set(matching.map((r) => r.channel_id))];
}

// ─── Main queue consumer ───────────────────────────────────────────────────────

/**
 * Handles the NOTIFICATIONS_QUEUE batch.
 * For each message: loads rules → evaluates trigger-type gate → dedup → dispatch → ack.
 * ALWAYS calls message.ack() — single-attempt (no retry on customer failures).
 */
export async function handleNotificationQueue(
  batch: MessageBatch<NotificationEventMessage>,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  for (const message of batch.messages) {
    try {
      const { trigger_type, user_id, key_id, session_hash, event_data } = message.body;

      // 1. Load rules from KV cache (D1 fallback on miss)
      const allRules = await loadRules(env, user_id);

      // 2. Filter to matching rules for this trigger_type + key_id
      const matchingRules = allRules.filter(
        (r) => r.trigger_type === trigger_type && (r.key_id === null || r.key_id === key_id) && r.active === 1,
      );

      // Memoize BLOCK_RATE_SPIKE ring-buffer reads per window so multiple matching
      // rules for one block event don't each insert a timestamp — which inflated the
      // buffer N× and tripped every rule at threshold/N real blocks. [SEC-2026-06-20]
      const blockCountByWindow = new Map<number, number>();

      for (const rule of matchingRules) {
        try {
          const nowMs = Date.now();

          // 3a. BLOCK_RATE_SPIKE gate: call DO ring buffer
          if (trigger_type === 'BLOCK_RATE_SPIKE') {
            if (!key_id) continue; // key_id is required for BLOCK_RATE_SPIKE
            const windowMs = (rule.window_seconds ?? 300) * 1000;
            // One ring-buffer insert per (key_id, window) per message — not per rule.
            let count = blockCountByWindow.get(windowMs);
            if (count === undefined) {
              const doId = env.SESSION_GUARD.idFromName(key_id);
              const stub = env.SESSION_GUARD.get(doId);
              count = await stub.trackBlock(key_id, nowMs, windowMs);
              blockCountByWindow.set(windowMs, count);
            }
            if (count < (rule.threshold_value ?? 1)) continue; // below threshold — skip
          }

          // 3b. FIRST_BLOCK_OF_DAY gate: UTC-dated KV flag
          // NOTE: best-effort — Cloudflare KV does not provide putIfAbsent;
          // concurrent isolates may both find flag absent and both dispatch.
          // This is an accepted design tradeoff.
          if (trigger_type === 'FIRST_BLOCK_OF_DAY') {
            if (!key_id) continue;
            // UTC explicit Cursor LOW 11 — do NOT use locale-dependent slicing
            const utcDate = getTodayUtcDate(nowMs);
            const fbodKey = `fbod:${user_id}:${key_id}:${utcDate}`;
            const existing = await env.SESSIONS.get(fbodKey);
            if (existing !== null) continue; // already fired today — skip
            // Set flag with 48h TTL
            await env.SESSIONS.put(fbodKey, '1', { expirationTtl: 172800 });
          }

          // 4. Per-rule dedup gate
          // NOTE: best-effort — two concurrent isolates may both pass before either writes
          // last_fired_at. At most one duplicate alert per dedup window is an accepted tradeoff
          //. No distributed lock used.
          if (rule.last_fired_at !== null && nowMs - rule.last_fired_at < rule.dedup_window_seconds * 1000) {
            log.warn('notifications.dedup_suppressed', {
              rule_id: rule.id,
              trigger_type,
              last_fired_at: rule.last_fired_at,
              dedup_window_seconds: rule.dedup_window_seconds,
            });
            continue; // no dispatch, no delivery row
          }

          // 5. Resolve channel
          const channel = await getWebhookForDelivery(env.DB, rule.channel_id, user_id, buildKeyring(env));
          if (!channel) {
            log.warn('notifications.consumer.channel_missing', {
              channel_id: rule.channel_id,
              rule_id: rule.id,
              trigger_type,
            });
            continue;
          }

          // Skip disabled channels
          // Note: getWebhookForDelivery returns null for missing; status check via D1 query would
          // require an extra round-trip. Instead, check if channel has status='disabled' by using
          // a more complete lookup when needed. For now, active check is sufficient since we only
          // store active rules pointing to active channels.

          // 6. Look up denial_proof if this is a block-context trigger with a session hash
          let denialProofPayload: string | null = null;
          let denialProofSig: string | null = null;
          if (session_hash && BLOCK_PROOF_TRIGGERS.has(trigger_type)) {
            const proof = await lookupDenialProof(env, session_hash);
            denialProofPayload = proof.payload;
            denialProofSig = proof.sig;
          }

          // 7. Dispatch to channel
          // Hash the raw sess_token before embedding in the deep link URL.
          // lookupDenialProof above expects the raw token (hashes internally); this is independent.
          // TracePage and GET /trace/sessions/:sessionHash both query against sess_token_hash (salted SHA-256).
          const deepLinkSessionHash = session_hash ? await saltedHash(session_hash, env.LOG_SALT, 'sess_token') : null;
          const alertEvent: CustomerAlertEvent = {
            trigger_type,
            key_id,
            session_hash: deepLinkSessionHash,
            event_data,
            denial_proof_payload: denialProofPayload,
            denial_proof_sig: denialProofSig,
          };
          const { statusCode } = await dispatchCustomerAlert(
            { id: rule.channel_id, ...channel },
            rule,
            alertEvent,
            env,
          );

          // 8. Record delivery + update last_fired_at on success (2xx only)
          const isSuccess = statusCode !== null && statusCode >= 200 && statusCode < 300;
          await recordDelivery(env.DB, rule.channel_id, trigger_type, statusCode);
          if (isSuccess) {
            await updateRuleLastFired(env.DB, rule.id, nowMs);
          }
          // NOTE: on null/non-2xx, we record delivery but do NOT update last_fired_at.
          // This keeps the dedup window from suppressing a retry on transient failure —
          // the rule will fire again when the next matching event arrives.
        } catch (ruleErr) {
          // Per-rule failure isolation: log and continue to next rule
          log.warn('notifications.consumer.rule_eval_failed', {
            rule_id: rule.id,
            trigger_type,
            error: ruleErr instanceof SphyrError ? ruleErr : new SphyrError('RULE_EVAL_FAILED', { caught: true }),
          });
        }
      }
    } catch (msgErr) {
      // Per-message failure: log at error (this is OUR pipeline, not customer's webhook)
      log.error('notifications.consumer.message_failed', {
        trigger_type: message.body.trigger_type,
        user_id: message.body.user_id,
        error: msgErr instanceof SphyrError ? msgErr : new SphyrError('MESSAGE_PROCESSING_FAILED', { caught: true }),
      });
    }
    // ALWAYS ack — single-attempt policy.
    // Customer-controlled failures use ack — never retry.
    message.ack();
  }
}

// ─── DLQ consumer ─────────────────────────────────────────────────────────────

/**
 * Handles the NOTIFICATIONS_DLQ batch.
 * Terminal handler: records delivery health, logs permanent failure, acks each message.
 * Terminal handler: acks each message. DLQ messages are dropped, NOT republished.
 * Calls recordDelivery(channelId, trigger_type, null) for each resolved channel to preserve
 * the legacy DLQ webhook-health behavior.
 */
export async function handleNotificationDlq(
  batch: MessageBatch<NotificationEventMessage>,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  for (const message of batch.messages) {
    const { trigger_type, user_id } = message.body;
    let resolvedChannelCount = 0;

    try {
      // Best-effort channel resolution: re-load active rules for this user + trigger_type
      const channelIds = await resolveDlqChannels(env, message.body);
      resolvedChannelCount = channelIds.length;

      // Record delivery failure for each resolved channel so they surface in console UX
      for (const channelId of channelIds) {
        try {
          await recordDelivery(env.DB, channelId, trigger_type, null);
        } catch (deliveryErr) {
          log.warn('notifications.dlq.delivery_record_failed', {
            channel_id: channelId,
            trigger_type,
            error:
              deliveryErr instanceof SphyrError
                ? deliveryErr
                : new SphyrError('DLQ_DELIVERY_RECORD_FAILED', { caught: true }),
          });
        }
      }
    } catch (resolveErr) {
      // Channel resolution failed — log and proceed to ack (forward progress is mandatory)
      log.warn('notifications.dlq.channel_resolution_failed', {
        trigger_type,
        user_id,
        error:
          resolveErr instanceof SphyrError
            ? resolveErr
            : new SphyrError('DLQ_CHANNEL_RESOLUTION_FAILED', { caught: true }),
      });
    }

    // Log permanent failure with resolved channel count
    log.error('notifications.dlq.permanent_failure', {
      trigger_type,
      user_id,
      resolved_channel_count: resolvedChannelCount,
    });

    // Terminal: ack each message individually (per-message, NOT batch.ackAll).
    // Do NOT call message.retry — DLQ is terminal.
    message.ack();
  }
}
