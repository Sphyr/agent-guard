// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { isPrivateIp, resolveViaDoH } from './dns';
import type { WebhookEvent } from './db/console-webhooks';
import { generateId } from './crypto';
import { getActiveWebhookTargets } from './db/console-webhooks';
import log from './log';
import { SphyrError } from './server-error';
import { CLOUD_METADATA_HOSTNAMES, ALLOWED_NONDEFAULT_PORTS } from './constants';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface WebhookDeliveryPayload {
  event_id: string;
  event: string;
  timestamp: number;
  data: Record<string, unknown>;
}

export interface WebhookQueueMessage {
  webhook_id: string;
  user_id: string;
  event_id: string; // 'whe_' + crypto.randomUUID()
  event: WebhookEvent;
  payload: WebhookDeliveryPayload;
  enqueued_at: number;
}

// ─── Notification Queue Types ─────────────────────────────────────────

/**
 * Message shape for the unified NOTIFICATIONS_QUEUE.
 * The consumer resolves channels from rules loaded by keyId — no webhook_id needed.
 * One message per event; the consumer handles fan-out by evaluating notification_rules.
 */
export interface NotificationEventMessage {
  trigger_type: WebhookEvent;
  user_id: string;
  key_id: string | null;
  session_hash: string | null;
  event_data: Record<string, unknown>;
  enqueued_at: number;
}

// ─── URL Safety ───────────────────────────────────────────────────────────────

/**
 * Result of a webhook URL safety check. When `safe` and the host required DNS
 * resolution, `resolveOverride` carries the DoH-validated IP, and delivery fetches
 * pass it as `cf: { resolveOverride }`, the same as the gateway's phase 11.
 * Cloudflare honours that only for hosts in the Worker's own zone; for other
 * hosts fetch resolves again, so it is not a DNS pin. A flip to a private IP after
 * this check is stopped by Cloudflare's fetch, which does not connect to private
 * IPs. `resolveOverride` is null for public IP-literal URLs.
 */
export type WebhookUrlSafety = { safe: false } | { safe: true; resolveOverride: string | null };

/**
 * Checks that a URL is safe to deliver webhooks to and returns the resolved IP.
 * Blocks private IPs, localhost, .local/.internal hostnames, and cloud metadata endpoints.
 * Fail-closed: DNS errors return { safe: false }.
 */
export async function checkWebhookUrlSafety(
  urlStr: string,
  env: { SESSIONS: KVNamespace; LOG_SALT: string },
): Promise<WebhookUrlSafety> {
  let urlObj: URL;
  try {
    urlObj = new URL(urlStr);
  } catch {
    return { safe: false };
  }

  const host = urlObj.hostname.toLowerCase();

  // SEC-2026-0630-03: destination port allowlist (fail-closed, mirrors the gateway).
  // Default HTTPS port normalizes to '' under WHATWG; reject any explicit non-allowed port.
  if (urlObj.port !== '' && !ALLOWED_NONDEFAULT_PORTS.has(urlObj.port)) {
    return { safe: false };
  }

  // Block literal private IPv4 / IPv6 addresses.
  const isIpLiteral = /^\d+\.\d+\.\d+\.\d+$/.test(host) || urlObj.hostname.startsWith('[');
  if (isIpLiteral) {
    const bare = host.replace(/^\[|\]$/g, '');
    // A public IP literal needs no resolution.
    return isPrivateIp(bare) ? { safe: false } : { safe: true, resolveOverride: null };
  }

  // Block well-known internal hostnames without DNS lookup.
  // CLOUD_METADATA_HOSTNAMES is the canonical list — update src/lib/constants.ts to add a new provider.
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    CLOUD_METADATA_HOSTNAMES.includes(host) ||
    host === '169.254.169.254' ||
    host === 'fd00:ec2::254'
  ) {
    return { safe: false };
  }

  // DoH resolution: reject if A/AAAA resolves to private IP.
  // Fail-closed: DNS errors (NXDOMAIN, timeout) return { safe: false }.
  try {
    const resolved = await resolveViaDoH(host, env.SESSIONS, undefined, env.LOG_SALT);
    if (isPrivateIp(resolved.ip)) return { safe: false };
    return { safe: true, resolveOverride: resolved.ip };
  } catch {
    return { safe: false };
  }
}

/**
 * Boolean form of checkWebhookUrlSafety — for registration-time validation
 * where no fetch follows. Delivery paths must use checkWebhookUrlSafety and
 * pass the returned resolveOverride to the fetch.
 */
export async function isWebhookUrlSafe(
  urlStr: string,
  env: { SESSIONS: KVNamespace; LOG_SALT: string },
): Promise<boolean> {
  return (await checkWebhookUrlSafety(urlStr, env)).safe;
}

// ─── Producer ─────────────────────────────────────────────────────────────────

/**
 * Looks up all active webhooks for userId subscribed to event, then enqueues
 * one message per endpoint via sendBatch (single API call).
 *
 * Fail-safe: if WEBHOOK_QUEUE is not bound or sendBatch throws, logs a warning
 * and returns. Never throws — callers must not depend on delivery success.
 */
export async function enqueueWebhookEvent(
  env: { WEBHOOK_QUEUE?: Queue<WebhookQueueMessage>; DB: D1Database },
  userId: string,
  event: WebhookEvent,
  data: Record<string, unknown>,
): Promise<void> {
  if (!env.WEBHOOK_QUEUE) {
    log.warn('webhooks.queue_not_bound', { event, user_id: userId });
    return;
  }

  try {
    const targets = await getActiveWebhookTargets(env.DB, userId, event);
    if (targets.length === 0) return;

    const eventId = 'whe_' + generateId();
    const now = Date.now();
    const payload: WebhookDeliveryPayload = {
      event_id: eventId,
      event,
      timestamp: now,
      data,
    };

    await env.WEBHOOK_QUEUE.sendBatch(
      targets.map((t) => ({
        body: {
          webhook_id: t.id,
          user_id: userId,
          event_id: eventId,
          event,
          payload,
          enqueued_at: now,
        } satisfies WebhookQueueMessage,
      })),
    );
  } catch (e) {
    log.warn('webhooks.enqueue_failed', {
      event,
      user_id: userId,
      error: e instanceof SphyrError ? e : new SphyrError('WEBHOOKS_ENQUEUE_FAILED', { caught: true }),
    });
  }
}

// ─── Notification Event Producer ──────────────────────────────────────

/**
 * Enqueues a single notification event to NOTIFICATIONS_QUEUE.
 * The consumer resolves channels from notification_rules by keyId — fan-out
 * is consumer-side, not producer-side. Uses .send() (single message), not .sendBatch().
 *
 * Fail-safe: never throws — callers invoke via ctx.waitUntil so a slow or failing
 * send never extends the gateway response time.
 */
export async function enqueueNotificationEvent(
  env: { NOTIFICATIONS_QUEUE?: Queue<NotificationEventMessage>; DB: D1Database },
  userId: string,
  triggerType: WebhookEvent,
  keyId: string | null,
  sessionHash: string | null,
  eventData: Record<string, unknown>,
): Promise<void> {
  if (!env.NOTIFICATIONS_QUEUE) {
    log.warn('notifications.queue_not_bound', { trigger_type: triggerType, user_id: userId });
    return;
  }

  try {
    await env.NOTIFICATIONS_QUEUE.send({
      trigger_type: triggerType,
      user_id: userId,
      key_id: keyId,
      session_hash: sessionHash,
      event_data: eventData,
      enqueued_at: Date.now(),
    });
  } catch (e) {
    log.warn('notifications.enqueue_failed', {
      trigger_type: triggerType,
      user_id: userId,
      error: e instanceof SphyrError ? e : new SphyrError('NOTIFICATIONS_ENQUEUE_FAILED', { caught: true }),
    });
  }
}
