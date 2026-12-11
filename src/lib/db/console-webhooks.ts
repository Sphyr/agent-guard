// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { generateId, encryptHmacSecret, decryptHmacSecret, type HmacKeyring } from '../crypto';
import log from '../log';
import type { ConsoleWebhookStatus } from './statuses';

export const SUBSCRIBABLE_EVENTS = [
  'HONEYTOKEN',
  'ENTROPY_BLOCKED',
  'KEY_PAUSED',
  'LOW_BALANCE',
  'KEY_BUDGET_EXCEEDED',
  // additions — exist solely to satisfy notification_rules.trigger_type CHECK constraint.
  // These are NOT subscribable via the legacy console_webhooks.events multiselect;
  // getActiveWebhookTargets is intentionally NOT extended to include them (REVIEWS Cursor HIGH 3).
  // Plans 04/05/06 enforce legacy-path isolation at the UI / consumer / gateway layers.
  'BLOCK_RATE_SPIKE',
  'FIRST_BLOCK_OF_DAY',
  'CREDIT_EXPIRY_WARNING',
] as const;

export type WebhookEvent = (typeof SUBSCRIBABLE_EVENTS)[number];

export interface ConsoleWebhook {
  id: string;
  user_id: string;
  url: string;
  events: WebhookEvent[];
  status: 'active' | 'failing' | 'disabled';
  last_delivery_at: number | null;
  last_delivery_status: number | null;
  created_at: number;
  // additions (migration 0030)
  kind: 'webhook' | 'slack';
  label: string | null;
}

export interface WebhookDelivery {
  id: string;
  webhook_id: string;
  event: string;
  status_code: number | null;
  delivered_at: number;
}

export interface ConsoleWebhookWithDeliveries extends ConsoleWebhook {
  recent_deliveries: WebhookDelivery[];
}

export async function listWebhooks(db: D1Database, userId: string): Promise<ConsoleWebhookWithDeliveries[]> {
  const rows = await db
    .prepare(
      `SELECT id, user_id, url, events, status, last_delivery_at, last_delivery_status, created_at, kind, label
       FROM console_webhooks WHERE user_id = ? ORDER BY created_at ASC`,
    )
    .bind(userId)
    .all<Omit<ConsoleWebhook, 'events'> & { events: string }>();

  const webhooks = (rows.results ?? []).map((r) => ({
    ...r,
    events: JSON.parse(r.events) as WebhookEvent[],
    recent_deliveries: [] as WebhookDelivery[],
  }));

  // Fetch recent deliveries for all webhooks in one query
  if (webhooks.length > 0) {
    // SAFE: placeholders is only '?' characters — values bound via .bind(...webhooks.map(w => w.id)).
    const placeholders = webhooks.map(() => '?').join(',');
    const deliveryRows = await db
      .prepare(
        `SELECT id, webhook_id, event, status_code, delivered_at
         FROM console_webhook_deliveries
         WHERE webhook_id IN (${placeholders})
         ORDER BY delivered_at DESC
         LIMIT 200`,
      )
      .bind(...webhooks.map((w) => w.id))
      .all<WebhookDelivery>();

    const byWebhook = new Map<string, WebhookDelivery[]>();
    for (const d of deliveryRows.results ?? []) {
      if (!byWebhook.has(d.webhook_id)) byWebhook.set(d.webhook_id, []);
      const list = byWebhook.get(d.webhook_id)!;
      if (list.length < 20) list.push(d);
    }
    for (const w of webhooks) {
      w.recent_deliveries = byWebhook.get(w.id) ?? [];
    }
  }

  return webhooks;
}

export interface CreateWebhookResult {
  webhook: ConsoleWebhook;
  secret: string; // 64-char hex HMAC secret — returned ONCE; never retrievable after this call
}

export async function createWebhook(
  db: D1Database,
  userId: string,
  url: string,
  events: WebhookEvent[],
  keyring: HmacKeyring,
  kind: 'webhook' | 'slack' = 'webhook',
  label: string | null = null,
): Promise<CreateWebhookResult> {
  const id = generateId();
  const secretBytes = new Uint8Array(32);
  crypto.getRandomValues(secretBytes);
  const rawSecret = Array.from(secretBytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const encryptedSecret = await encryptHmacSecret(rawSecret, keyring);
  const now = Date.now();

  await db
    .prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at, kind, label)
       VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
    )
    .bind(id, userId, url, JSON.stringify(events), encryptedSecret, now, now, kind, label)
    .run();

  return {
    webhook: {
      id,
      user_id: userId,
      url,
      events,
      status: 'active',
      last_delivery_at: null,
      last_delivery_status: null,
      created_at: now,
      kind,
      label,
    },
    secret: rawSecret, // raw — one-time delivery; never retrievable after this call
  };
}

export async function setConsoleWebhookStatus(
  db: D1Database,
  webhookId: string,
  status: ConsoleWebhookStatus,
  _updatedBy: string,
): Promise<{ success: boolean }> {
  const result = await db
    .prepare(`UPDATE console_webhooks SET status = ?, updated_at = ? WHERE id = ?`)
    .bind(status, Date.now(), webhookId)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}

export async function rotateWebhookSecret(
  db: D1Database,
  webhookId: string,
  userId: string,
  keyring: HmacKeyring,
): Promise<string | null> {
  // Verify ownership
  const existing = await db
    .prepare('SELECT id FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(webhookId, userId)
    .first();
  if (!existing) return null;

  const secretBytes = new Uint8Array(32);
  crypto.getRandomValues(secretBytes);
  const rawNewSecret = Array.from(secretBytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const encryptedNewSecret = await encryptHmacSecret(rawNewSecret, keyring);

  await db
    .prepare('UPDATE console_webhooks SET secret = ?, updated_at = ? WHERE id = ? AND user_id = ?')
    .bind(encryptedNewSecret, Date.now(), webhookId, userId)
    .run();

  return rawNewSecret; // raw — one-time delivery
}

export async function deleteWebhook(
  db: D1Database,
  id: string,
  userId: string,
): Promise<{ id: string; kind: string; label: string | null } | null> {
  const result = await db
    .prepare('DELETE FROM console_webhooks WHERE id = ? AND user_id = ? RETURNING id, kind, label')
    .bind(id, userId)
    .first<{ id: string; kind: string; label: string | null }>();
  return result ?? null;
}

export async function getWebhookForDelivery(
  db: D1Database,
  id: string,
  userId: string,
  keyring: HmacKeyring,
): Promise<{ secret: string; url: string; kind: 'webhook' | 'slack'; label: string | null } | null> {
  const row = await db
    .prepare('SELECT secret, url, kind, label FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(id, userId)
    .first<{ secret: string; url: string; kind: 'webhook' | 'slack'; label: string | null }>();
  if (!row) return null;
  let rawSecret: string;
  try {
    rawSecret = await decryptHmacSecret(row.secret, keyring);
  } catch {
    log.error('webhook.decrypt_failed', { webhook_id: id });
    return null;
  }
  return { secret: rawSecret, url: row.url, kind: row.kind, label: row.label };
}

export async function listDeliveries(
  db: D1Database,
  webhookId: string,
  userId: string,
  limit = 20,
): Promise<WebhookDelivery[]> {
  // Verify ownership first
  const webhook = await db
    .prepare('SELECT id FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(webhookId, userId)
    .first();
  if (!webhook) return [];

  const rows = await db
    .prepare(
      `SELECT id, webhook_id, event, status_code, delivered_at
       FROM console_webhook_deliveries
       WHERE webhook_id = ?
       ORDER BY delivered_at DESC
       LIMIT ?`,
    )
    .bind(webhookId, limit)
    .all<WebhookDelivery>();

  return rows.results ?? [];
}

/**
 * Returns the IDs of all active webhooks for a user subscribed to a given event.
 * Uses json_each to query the JSON array column without loading all rows.
 * SAFE: event is always a member of the SUBSCRIBABLE_EVENTS const tuple.
 */
export async function getActiveWebhookTargets(
  db: D1Database,
  userId: string,
  event: WebhookEvent,
): Promise<Array<{ id: string }>> {
  const rows = await db
    .prepare(
      `SELECT DISTINCT cw.id
       FROM console_webhooks cw, json_each(cw.events) je
       WHERE cw.user_id = ?
         AND cw.status  = 'active'
         AND je.value   = ?`,
    )
    .bind(userId, event)
    .all<{ id: string }>();
  return rows.results ?? [];
}

/**
 * Fetches webhook records for a set of IDs in a single D1 query.
 * Returns a Map keyed by webhook ID. Decryption failures are silently skipped.
 */
export async function getWebhooksByIds(
  db: D1Database,
  ids: string[],
  keyring: HmacKeyring,
): Promise<
  Map<string, { url: string; secret: string; user_id: string; kind: 'webhook' | 'slack'; label: string | null }>
> {
  if (ids.length === 0) return new Map();
  // SAFE: placeholders contains only '?' characters — IDs bound via .bind()
  const placeholders = ids.map(() => '?').join(', ');
  const rows = await db
    .prepare(`SELECT id, user_id, url, secret, kind, label FROM console_webhooks WHERE id IN (${placeholders})`)
    .bind(...ids)
    .all<{
      id: string;
      user_id: string;
      url: string;
      secret: string;
      kind: 'webhook' | 'slack';
      label: string | null;
    }>();

  const result = new Map<
    string,
    { url: string; secret: string; user_id: string; kind: 'webhook' | 'slack'; label: string | null }
  >();
  for (const row of rows.results ?? []) {
    try {
      const rawSecret = await decryptHmacSecret(row.secret, keyring);
      result.set(row.id, { url: row.url, secret: rawSecret, user_id: row.user_id, kind: row.kind, label: row.label });
    } catch {
      log.error('webhooks.consumer.decrypt_failed', { webhook_id: row.id });
    }
  }
  return result;
}

// =============================================================================
// NOTIFICATION RULES
// =============================================================================

/**
 * A notification rule binds a trigger_type to a notification channel (console_webhooks row).
 * When the trigger fires, the consumer dispatches to the associated channel.
 * trigger_type must be one of the 8 SUBSCRIBABLE_EVENTS values — enforced at DB layer
 * by the CHECK constraint in migration 0031.
 *
 * The 3 additions (BLOCK_RATE_SPIKE, FIRST_BLOCK_OF_DAY, CREDIT_EXPIRY_WARNING)
 * exist solely for the notification_rules trigger_type CHECK constraint — they are NOT
 * exposed via the legacy console_webhooks.events multiselect path. See REVIEWS Cursor HIGH 3.
 */
export interface NotificationRule {
  id: string;
  user_id: string;
  channel_id: string;
  trigger_type: WebhookEvent;
  key_id: string | null;
  threshold_value: number | null;
  window_seconds: number | null;
  dedup_window_seconds: number;
  last_fired_at: number | null;
  created_at: number;
  active: 0 | 1;
}

/** Returns all notification rules for a user, ordered by created_at ASC. */
export async function listNotificationRules(db: D1Database, userId: string): Promise<NotificationRule[]> {
  const rows = await db
    .prepare(`SELECT * FROM notification_rules WHERE user_id = ? ORDER BY created_at ASC`)
    .bind(userId)
    .all<NotificationRule>();
  return rows.results ?? [];
}

/** Returns all active rules for a given trigger type (used by the consumer). */
export async function getRulesForTrigger(
  db: D1Database,
  userId: string,
  triggerType: WebhookEvent,
): Promise<NotificationRule[]> {
  const rows = await db
    .prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND trigger_type = ? AND active = 1`)
    .bind(userId, triggerType)
    .all<NotificationRule>();
  return rows.results ?? [];
}

/**
 * Returns all active rules for a user.
 * Used as the KV cache hydration source by the consumer
 * and the rule-CRUD KV write-through.
 */
export async function getAllActiveRulesForUser(db: D1Database, userId: string): Promise<NotificationRule[]> {
  const rows = await db
    .prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1 ORDER BY created_at ASC`)
    .bind(userId)
    .all<NotificationRule>();
  return rows.results ?? [];
}

/** Updates last_fired_at on a rule after successful dispatch. */
export async function updateRuleLastFired(db: D1Database, ruleId: string, nowMs: number): Promise<void> {
  await db.prepare(`UPDATE notification_rules SET last_fired_at = ? WHERE id = ?`).bind(nowMs, ruleId).run();
}

/**
 * Creates a new notification rule.
 *
 * Ownership gate: verifies channel_id belongs to userId before INSERT.
 * Returns null (route layer translates to 404 — NOT 403, to avoid enumeration timing oracle
 *  Security Domain) when the channel is not found or does not belong to the caller.
 *
 * CREDIT_EXPIRY_WARNING default: dedup_window_seconds defaults to 86400 (24h) when caller
 * does not specify, reflecting milestone-based intent (once-per-day cadence).
 */
export async function createNotificationRule(
  db: D1Database,
  userId: string,
  body: {
    channel_id: string;
    trigger_type: WebhookEvent;
    key_id?: string | null;
    threshold_value?: number | null;
    window_seconds?: number | null;
    dedup_window_seconds?: number;
  },
): Promise<NotificationRule | null> {
  // Ownership gate: mirrors rotateWebhookSecret pattern (console-webhooks.ts:148-153).
  // Returns null for 404 — NOT 403 — to avoid enumeration timing oracle.
  const channel = await db
    .prepare('SELECT id FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(body.channel_id, userId)
    .first();
  if (!channel) return null;

  const id = 'nr_' + generateId();
  const now = Date.now();

  // CREDIT_EXPIRY_WARNING uses once-per-day dedup by default.
  const dedupWindowSeconds =
    body.dedup_window_seconds !== undefined
      ? body.dedup_window_seconds
      : body.trigger_type === 'CREDIT_EXPIRY_WARNING'
        ? 86400
        : 300;

  await db
    .prepare(
      `INSERT INTO notification_rules
         (id, user_id, channel_id, trigger_type, key_id, threshold_value, window_seconds,
          dedup_window_seconds, last_fired_at, created_at, active)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 1)`,
    )
    .bind(
      id,
      userId,
      body.channel_id,
      body.trigger_type,
      body.key_id ?? null,
      body.threshold_value ?? null,
      body.window_seconds ?? null,
      dedupWindowSeconds,
      now,
    )
    .run();

  const created = await db.prepare(`SELECT * FROM notification_rules WHERE id = ?`).bind(id).first<NotificationRule>();
  return created ?? null;
}

/**
 * Patches mutable fields on an existing notification rule.
 *
 * Ownership gate: checks `WHERE id = ? AND user_id = ?` — returns null for 404.
 * If channel_id is being changed, re-verifies ownership of the new channel.
 * Only fields present in body are updated.
 */
export async function patchNotificationRule(
  db: D1Database,
  userId: string,
  ruleId: string,
  body: Partial<{
    active: 0 | 1;
    threshold_value: number | null;
    window_seconds: number | null;
    dedup_window_seconds: number;
    channel_id: string;
  }>,
): Promise<NotificationRule | null> {
  // Ownership check
  const existing = await db
    .prepare('SELECT id FROM notification_rules WHERE id = ? AND user_id = ?')
    .bind(ruleId, userId)
    .first();
  if (!existing) return null;

  // If channel_id is changing, verify ownership of the new channel
  if (body.channel_id !== undefined) {
    const channel = await db
      .prepare('SELECT id FROM console_webhooks WHERE id = ? AND user_id = ?')
      .bind(body.channel_id, userId)
      .first();
    if (!channel) return null;
  }

  const setClauses: string[] = [];
  const bindings: (string | number | null)[] = [];

  if (body.active !== undefined) {
    setClauses.push('active = ?');
    bindings.push(body.active);
  }
  if ('threshold_value' in body) {
    setClauses.push('threshold_value = ?');
    bindings.push(body.threshold_value ?? null);
  }
  if ('window_seconds' in body) {
    setClauses.push('window_seconds = ?');
    bindings.push(body.window_seconds ?? null);
  }
  if (body.dedup_window_seconds !== undefined) {
    setClauses.push('dedup_window_seconds = ?');
    bindings.push(body.dedup_window_seconds);
  }
  if (body.channel_id !== undefined) {
    setClauses.push('channel_id = ?');
    bindings.push(body.channel_id);
  }

  if (setClauses.length === 0) {
    // Nothing to update — return current rule
    return db.prepare(`SELECT * FROM notification_rules WHERE id = ?`).bind(ruleId).first<NotificationRule>() ?? null;
  }

  bindings.push(ruleId, userId);
  await db
    .prepare(`UPDATE notification_rules SET ${setClauses.join(', ')} WHERE id = ? AND user_id = ?`)
    .bind(...bindings)
    .run();

  return db.prepare(`SELECT * FROM notification_rules WHERE id = ?`).bind(ruleId).first<NotificationRule>() ?? null;
}

/** Deletes a notification rule. Returns the captured row {id, trigger_type, channel_id} or null if not found. */
export async function deleteNotificationRule(
  db: D1Database,
  userId: string,
  ruleId: string,
): Promise<{ id: string; trigger_type: string; channel_id: string } | null> {
  const result = await db
    .prepare('DELETE FROM notification_rules WHERE id = ? AND user_id = ? RETURNING id, trigger_type, channel_id')
    .bind(ruleId, userId)
    .first<{ id: string; trigger_type: string; channel_id: string }>();
  return result ?? null;
}

// =============================================================================
// DELIVERY RECORDING (existing, unchanged)
// =============================================================================

export async function recordDelivery(
  db: D1Database,
  webhookId: string,
  event: string,
  statusCode: number | null,
): Promise<void> {
  const now = Date.now();
  const id = generateId();

  await db.batch([
    db
      .prepare(
        `INSERT INTO console_webhook_deliveries (id, webhook_id, event, status_code, delivered_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, webhookId, event, statusCode, now, now),
    db
      .prepare(
        `UPDATE console_webhooks SET last_delivery_at = ?, last_delivery_status = ?,
         status = CASE
           WHEN ? IS NOT NULL AND CAST(? AS INTEGER) >= 200 AND CAST(? AS INTEGER) < 300 THEN 'active'
           WHEN ? IS NOT NULL THEN 'failing'
           ELSE status
         END,
         updated_at = ?
         WHERE id = ?`,
      )
      .bind(now, statusCode, statusCode, statusCode, statusCode, statusCode, now, webhookId),
    // Prune deliveries older than the most recent 20
    db
      .prepare(
        `DELETE FROM console_webhook_deliveries
         WHERE webhook_id = ? AND id NOT IN (
           SELECT id FROM console_webhook_deliveries
           WHERE webhook_id = ? ORDER BY delivered_at DESC LIMIT 20
         )`,
      )
      .bind(webhookId, webhookId),
  ]);
}
