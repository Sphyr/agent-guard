// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── Customer Alert Dispatcher ────────────────────────────────────────────────
// Polymorphic dispatcher for customer-facing notification channels.
// Handles kind='webhook' (HMAC-signed JSON) and kind='slack' (Incoming Webhook).
//
// Design constraints:
//   - 5-second hard timeout via AbortController + clearTimeout in finally
//     (manual abort — avoids dangling timer in Workers runtime)
//   - redirect: 'manual' on all fetches — 3xx → {statusCode: null}
//   - SSRF re-check before every dispatch (defense-in-depth for delayed delivery)
//   - log.warn only for customer-controlled failures — MUST NOT page Sphyr ops
//   - Imports buildCustomerSlackBody (the new additive export from alert.ts)

import { signHmac } from './crypto';
import { checkWebhookUrlSafety } from './webhooks';
import { buildCustomerSlackBody } from './alert';
import type { NotificationRule, WebhookEvent } from './db/console-webhooks';
import log from './log';
import { SphyrError } from './server-error';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface CustomerAlertEvent {
  trigger_type: WebhookEvent;
  key_id: string | null;
  session_hash: string | null;
  event_data: Record<string, unknown>;
  denial_proof_payload?: string | null;
  denial_proof_sig?: string | null;
}

type DispatchChannel = {
  id: string;
  url: string;
  kind: 'webhook' | 'slack';
  secret: string;
};

type DispatchEnv = {
  CONSOLE_URL: string;
  HMAC_ENCRYPTION_KEY: string; // legacy — present during migration window
  HMAC_KEY_V1: string; // keyring (required)
  HMAC_KEY_V2?: string; // keyring (optional)
  HMAC_KEY_V3?: string; // keyring (optional)
  HMAC_CURRENT_VERSION: string; // keyring
  SESSIONS: KVNamespace;
  LOG_SALT: string;
};

const ACCOUNT_LEVEL_TRIGGERS: WebhookEvent[] = ['LOW_BALANCE', 'KEY_BUDGET_EXCEEDED', 'CREDIT_EXPIRY_WARNING'];

// ─── Deep-link URL builder ─────────────────────────────────────────────────────
// URL contract:
//   session+key: /trace?period=24h&outcome=BLOCKED&key=<keyId>&session=<sessionHash>
//   key only:    /trace?period=24h&key=<keyId>
//   account-level (LOW_BALANCE, KEY_BUDGET_EXCEEDED, CREDIT_EXPIRY_WARNING): /overview

export function buildDeepLinkUrl(
  consoleUrl: string,
  event: Pick<CustomerAlertEvent, 'trigger_type' | 'key_id' | 'session_hash'>,
): string {
  if (ACCOUNT_LEVEL_TRIGGERS.includes(event.trigger_type)) {
    return `${consoleUrl}/overview`;
  }
  if (event.key_id && event.session_hash) {
    return `${consoleUrl}/trace?period=24h&outcome=BLOCKED&key=${encodeURIComponent(event.key_id)}&session=${encodeURIComponent(event.session_hash)}`;
  }
  if (event.key_id) {
    return `${consoleUrl}/trace?period=24h&key=${encodeURIComponent(event.key_id)}`;
  }
  // Fallback: no key_id — account level
  return `${consoleUrl}/overview`;
}

// ─── Trigger type humanizer ────────────────────────────────────────────────────
//  "Trigger humanized labels"

const TRIGGER_LABELS: Record<WebhookEvent, string> = {
  BLOCK_RATE_SPIKE: 'Block rate spike',
  FIRST_BLOCK_OF_DAY: 'First block of the day',
  CREDIT_EXPIRY_WARNING: 'Credit expiry warning',
  LOW_BALANCE: 'Low balance',
  KEY_BUDGET_EXCEEDED: 'Key budget exceeded',
  HONEYTOKEN: 'Honeytoken detected',
  KEY_PAUSED: 'Key paused',
  ENTROPY_BLOCKED: 'Entropy block',
};

export function humanizeTriggerType(t: WebhookEvent): string {
  return TRIGGER_LABELS[t] ?? t;
}

// ─── Polymorphic dispatcher ────────────────────────────────────────────────────

/**
 * Dispatches a customer alert to the given channel.
 *
 * Returns { statusCode: number | null }:
 *   - statusCode from the HTTP response on 2xx/4xx/5xx
 *   - null on: SSRF rejection, 3xx redirect, network error, timeout
 *
 *  single-attempt policy: callers MUST NOT retry on null statusCode
 * from customer-controlled failures. The consumer calls message.ack() regardless.
 *
 * Errors at customer-controlled destinations are logged at warn level (not error level).
 */
export async function dispatchCustomerAlert(
  channel: DispatchChannel,
  rule: NotificationRule,
  event: CustomerAlertEvent,
  env: DispatchEnv,
): Promise<{ statusCode: number | null }> {
  const controller = new AbortController();
  // Manual timer with clearTimeout() in finally — ensures the timer is always cancelled
  // as soon as the fetch settles (avoid dangling timer producing "Error: internal error"
  // in the Workers runtime when the fetch rejects before timeout fires).
  const timer = setTimeout(() => controller.abort(), 5_000);

  try {
    // SSRF re-check: defense-in-depth for delayed delivery paths.
    // The returned resolveOverride pins the fetch below to the DoH-validated IP
    // (REVIEW.md W-1 — DNS-rebinding TOCTOU between this check and the connect).
    const safety = await checkWebhookUrlSafety(channel.url, env);
    if (!safety.safe) {
      log.warn('customer_alert.ssrf_rejected', { channel_id: channel.id, rule_id: rule.id });
      return { statusCode: null };
    }

    const deepLinkUrl = buildDeepLinkUrl(env.CONSOLE_URL, event);

    let body: string;
    let fetchHeaders: Record<string, string>;

    if (channel.kind === 'webhook') {
      const envelope: Record<string, unknown> = {
        event: event.trigger_type,
        timestamp: Date.now(),
        fired_at: Date.now(),
        rule_id: rule.id,
        ...(event.key_id != null ? { key_id: event.key_id } : {}),
        summary: humanizeTriggerType(event.trigger_type),
        deep_link_url: deepLinkUrl,
        ...(event.denial_proof_payload != null && event.denial_proof_sig != null
          ? {
              denial_proof: { payload: event.denial_proof_payload, sig: event.denial_proof_sig },
              verification_url: 'https://api.sphyr.io/v1/verify-denial',
            }
          : {}),
        data: event.event_data,
      };
      body = JSON.stringify(envelope);
      const signature = await signHmac(body, channel.secret);
      fetchHeaders = {
        'Content-Type': 'application/json',
        'X-Sphyr-Event': event.trigger_type,
        'X-Sphyr-Signature': signature,
      };
    } else {
      // kind === 'slack'
      // Determine footer: denial_proof beats deep link
      let footer: string | undefined;
      if (event.denial_proof_payload != null && event.denial_proof_sig != null) {
        footer = `Verify this block: https://api.sphyr.io/v1/verify-denial`;
      } else if (deepLinkUrl) {
        footer = `View in Trace: ${deepLinkUrl}`;
      }

      // Flatten event_data into Record<string, string>
      const flatFields: Record<string, string> = {};
      for (const [k, v] of Object.entries(event.event_data)) {
        flatFields[k] = typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v);
      }
      // Append truncated key_id field if present
      if (event.key_id != null) {
        flatFields['Key'] = event.key_id.slice(0, 12) + '…';
      }

      body = buildCustomerSlackBody({
        title: humanizeTriggerType(event.trigger_type),
        fields: flatFields,
        footer,
      });
      fetchHeaders = { 'Content-Type': 'application/json' };
    }

    const resp = await fetch(channel.url, {
      method: 'POST',
      headers: fetchHeaders,
      body,
      signal: controller.signal,
      redirect: 'manual',
      // resolveOverride pins the TCP connection to the DoH-validated IP while the
      // URL hostname is preserved for TLS SNI and the Host header (same mechanism
      // as the MCP gateway's 11-proxy.ts pin).
      ...(safety.resolveOverride ? { cf: { resolveOverride: safety.resolveOverride } } : {}),
    });

    // 3xx rejection (redirect: 'manual' means 3xx is returned, not followed)
    if (resp.status >= 300 && resp.status < 400) {
      log.warn('customer_alert.redirect_rejected', { channel_id: channel.id, rule_id: rule.id, status: resp.status });
      return { statusCode: null };
    }

    return { statusCode: resp.status };
  } catch (err) {
    // Customer-controlled failures MUST use warn level — never error level
    log.warn('customer_alert.dispatch_failed', {
      channel_id: channel.id,
      rule_id: rule.id,
      trigger_type: event.trigger_type,
      error: err instanceof SphyrError ? err : new SphyrError('CUSTOMER_ALERT_DISPATCH_FAILED', { caught: true }),
    });
    return { statusCode: null };
  } finally {
    clearTimeout(timer);
  }
}
