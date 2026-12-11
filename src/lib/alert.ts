// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import log from './log';
import { SphyrError } from './server-error';
import { ERR } from '../mcp/utils/errors';

// ─── Security Alert Dispatcher ────────────────────────────────────────────────
// Dispatches webhook alerts for critical security events (HONEYTOKEN, SSRF).
// Always called via ctx.waitUntil() so it never blocks the proxy response.
//
// Delivery guarantee: at-most-once. No retry on network failure.
// Failures are logged to log.error only — the firewall must never fail
// because a Slack or PagerDuty endpoint is unavailable.

export type SecurityAlertEvent =
  | 'HONEYTOKEN'
  | 'SSRF_HOSTNAME'
  | 'SSRF_DNS'
  | 'COHERENCE_FAILURE'
  | 'LEDGER_DRIFT'
  | 'KEY_ROTATION'

export interface SecurityAlertPayload {
  event: SecurityAlertEvent;
  key_id_prefix: string; // first 12 chars — enough to identify, not enough to replay
  user_id: string;
  detail: string; // rationale string, e.g. "ssrf_dns_pinned:10.0.0.1"
  detected_at: string; // ISO 8601
  app_name: string; // env.APP_NAME — scopes alerts in multi-tenant webhook channels
}

const EVENT_EMOJI: Record<SecurityAlertEvent, string> = {
  HONEYTOKEN: '🍯',
  SSRF_HOSTNAME: '🚨',
  SSRF_DNS: '🚨',
  COHERENCE_FAILURE: '⚠️',
  LEDGER_DRIFT: '⚠️',
  KEY_ROTATION: '🔑',
};

function buildSlackBody(payload: SecurityAlertPayload): string {
  const emoji = EVENT_EMOJI[payload.event] ?? '🔔';
  const text = `${emoji} *${payload.event}* | ${payload.app_name}\n*Key:* \`${payload.key_id_prefix}…\`  *User:* \`${payload.user_id}\`\n*Detail:* ${payload.detail}\n*Time:* ${payload.detected_at}`;
  return JSON.stringify({ text });
}

/**
 * Builds a customer-facing Slack Incoming Webhook body.
 *
 * Additive export — DOES NOT modify buildSlackBody (admin path) or dispatchSecurityAlert.
 *  Gemini+Cursor MEDIUM 4: the two functions live side-by-side with distinct
 * shapes to eliminate the regression seam of changing a shared utility's signature.
 *
 * Format:
 *   *<title>*
 *   *<key>:* <value>   (one line per field, insertion order)
 *   <footer>           (optional, plain text)
 */
export function buildCustomerSlackBody(opts: {
  title: string;
  fields: Record<string, string>;
  footer?: string;
}): string {
  const lines = [
    `*${opts.title}*`,
    ...Object.entries(opts.fields).map(([k, v]) => `*${k}:* ${v}`),
    ...(opts.footer ? [opts.footer] : []),
  ];
  return JSON.stringify({ text: lines.join('\n') });
}

/**
 * POSTs a security alert to the configured webhook URL.
 *
 * Sends Slack Incoming Webhook format ({"text": "..."}) so the payload
 * renders as a message rather than being rejected with no_text.
 *
 * Design constraints:
 *   - 5-second hard timeout so a slow endpoint cannot hold the Worker open
 *   - Wrapped in try/catch so a failed dispatch never throws to the caller
 *   - Caller is responsible for calling via ctx.waitUntil() — this function
 *     is synchronous with respect to the proxy response lifecycle
 */
export async function dispatchSecurityAlert(webhookUrl: string, payload: SecurityAlertPayload): Promise<void> {
  const controller = new AbortController();
  // AbortSignal.timeout() leaves a dangling timer in the Workers runtime when the fetch
  // rejects before the timeout fires — the timer fires into a torn-down context and
  // produces "Error: internal error". Use a manual timer with clearTimeout() in finally
  // so the timer is always cancelled as soon as the fetch settles.
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: buildSlackBody(payload),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new SphyrError(ERR.FETCH_ERROR, { status: res.status, statusText: res.statusText });
    }
  } catch (err) {
    log.error('alert.webhook_dispatch_failed', {
      event: payload.event,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError(ERR.FETCH_ERROR, { caught: true, errName: err?.constructor?.name ?? 'UnknownError' }),
    });
  } finally {
    clearTimeout(timer);
  }
}

// ─── Ops Alert Dispatcher (Error Intelligence, EI-08) ─────────────────────────
// Additive sibling to dispatchSecurityAlert — DOES NOT modify it. Dispatches
// first-sighting + volume-threshold error alerts to OPS_WEBHOOK_URL (the ERROR/OPS
// channel), strictly distinct from the security ALERT_WEBHOOK_URL. Same fail-open
// discipline: 5s hard timeout, never rethrows, always called via ctx.waitUntil()
// (transitively, from captureIssue) so it never delays the proxy 500.
//
// STRUCTURED-ONLY payload: scalar fields only — NO message/stack/detail/free-text.
// The error_code is the allowlist-normalized Wave-2 value and route is the matched
// pattern, so an attacker-controlled string can never reach the webhook (T-145-11
// Information Disclosure / Agentjacking avoidance).

export type OpsAlertEvent = 'NEW_ERROR_ISSUE' | 'ERROR_THRESHOLD';

export interface OpsAlertPayload {
  event: OpsAlertEvent;
  error_code: string; // ERR enum value or 'UNHANDLED_ERROR' (allowlist-normalized)
  route: string; // normalized matched route pattern — no credentials / query
  worker: 'api' | 'admin';
  count: number;
  first_seen: string; // ISO 8601 — sourced from the upsert row, NOT Date.now()
  app_name: string; // env.APP_NAME — scopes alerts in multi-tenant webhook channels
}

const OPS_EVENT_EMOJI: Record<OpsAlertEvent, string> = {
  NEW_ERROR_ISSUE: '🆕',
  ERROR_THRESHOLD: '📈',
};

function buildOpsSlackBody(payload: OpsAlertPayload): string {
  const emoji = OPS_EVENT_EMOJI[payload.event] ?? '🔔';
  const text =
    `${emoji} *${payload.event}* | ${payload.app_name}\n` +
    `*Code:* \`${payload.error_code}\`  *Route:* \`${payload.route}\`  *Worker:* \`${payload.worker}\`\n` +
    `*Count:* ${payload.count}  *First seen:* ${payload.first_seen}`;
  return JSON.stringify({ text });
}

/**
 * POSTs an ops/error alert to OPS_WEBHOOK_URL (Slack Incoming Webhook format).
 *
 * Mirrors dispatchSecurityAlert exactly:
 *   - 5-second hard timeout via AbortController + manual timer + clearTimeout(finally)
 *   - Wrapped in try/catch so a failed dispatch NEVER throws to the caller
 *   - Caller (captureIssue) invokes it inside its own top-level try/catch and via
 *     ctx.waitUntil() — so a webhook failure can never surface into the capture path
 */
export async function dispatchOpsAlert(webhookUrl: string, payload: OpsAlertPayload): Promise<void> {
  const controller = new AbortController();
  // Manual timer + clearTimeout() in finally — same Workers-runtime rationale as
  // dispatchSecurityAlert: AbortSignal.timeout() leaves a dangling timer that fires
  // into a torn-down context when the fetch settles first.
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: buildOpsSlackBody(payload),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new SphyrError(ERR.FETCH_ERROR, { status: res.status, statusText: res.statusText });
    }
  } catch (err) {
    log.error('alert.ops_dispatch_failed', {
      event: payload.event,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError(ERR.FETCH_ERROR, { caught: true, errName: err?.constructor?.name ?? 'UnknownError' }),
    });
  } finally {
    clearTimeout(timer);
  }
}
