// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── GDPR scrub ───────────────────────────────────────────────────────────────

import { saltedHash } from '../crypto';

export interface ScrubResult {
  user_id: string;
  logs_scrubbed: number; // request_logs rows where rationale was nulled
  logs_preserved: number; // rows kept (salted hashes only, for chargeback defence)
  users_anonymised: number; // 0 or 1 — user row nulled/marked scrubbed
  // Per-table delete counts — feeds the proof-of-erasure receipt. Without
  // these the receipt would undercount the erasure to rationale-only.
  deleted: {
    paused_keys: number;
    console_webhook_deliveries: number;
    notification_rules: number;
    console_webhooks: number;
    console_keys: number;
    console_audit_log: number;
  };
}

/**
 * Executes a GDPR "right to erasure" for a user.
 *
 * WHAT IS DELETED:
 *   - users.stripe_id  → NULL  (unlinks Stripe identity)
 *   - users.github_id     → NULL  (unlinks GitHub identity)
 *   - users.github_login  → NULL
 *   - users.github_name   → NULL
 *   - users.github_email  → NULL
 *   - users.status     → 'scrubbed'
 *   - request_logs.rationale → NULL for all rows belonging to this user
 *   - paused_keys rows for this user
 *   - console_webhooks rows (url + plaintext HMAC secret + label) [SEC-2026-06-20]
 *   - console_webhook_deliveries rows (via webhook_id subquery) [SEC-2026-06-20]
 *   - notification_rules rows (alert config) [SEC-2026-06-20]
 *   - console_keys rows (key name + hmac_secret) [SEC-2026-06-20]
 *   - console_audit_log rows (ip, target_label, payload) [SEC-2026-06-20]
 *
 * WHAT IS PRESERVED (financial / security audit — Art. 17(3)(b) legal obligation):
 *   - request_logs rows (url_hash, domain_hash, outcome, credits_used) — no PII
 *   - credit_ledger / credit_purchases / stripe_events — financial audit & disputes
 *   - admin_grants — financial audit
 *   - compromised_keys — security incident record (keyed by key_id, not identity)
 *
 * NOTE: Active KV sessions will expire naturally within 30 minutes.
 * For immediate revocation, call emergency_stop first.
 */
export async function scrubUser(db: D1Database, userId: string, logSalt: string): Promise<ScrubResult> {
  const user_id_hash = await saltedHash(userId, logSalt, 'user_id');

  // Count log rows before scrub (for audit response)
  const countRow = await db
    .prepare('SELECT COUNT(*) as cnt FROM request_logs WHERE user_id_hash = ?')
    .bind(user_id_hash)
    .first<{ cnt: number }>();
  const totalLogs = countRow?.cnt ?? 0;

  // Count rows that still have rationale (about to be nulled)
  const rationaleRow = await db
    .prepare('SELECT COUNT(*) as cnt FROM request_logs WHERE user_id_hash = ? AND rationale IS NOT NULL')
    .bind(user_id_hash)
    .first<{ cnt: number }>();
  const rationaleCount = rationaleRow?.cnt ?? 0;

  // Batch order is load-bearing: the per-table delete counts below read
  // results[i].meta.changes by index. Keep statements and indices in sync.
  const results = await db.batch([
    // [0] Anonymise the user record — stripe_id/github fields nulled, status → scrubbed
    db
      .prepare(
        `UPDATE users SET stripe_id = NULL, github_id = NULL, github_login = NULL, github_name = NULL, github_email = NULL, status = 'scrubbed', updated_at = ? WHERE id = ?`,
      )
      .bind(Date.now(), userId),

    // [1] Null out rationale on all log rows (the only field that could contain PII)
    db.prepare(`UPDATE request_logs SET rationale = NULL WHERE user_id_hash = ?`).bind(user_id_hash),

    // [2] Remove pause records (no longer meaningful for a scrubbed user)
    // NOTE: paused_keys retains raw user_id (not hashed)
    db.prepare('DELETE FROM paused_keys WHERE user_id = ?').bind(userId),

    // ── Console-surface PII [SEC-2026-06-20] ────────────────────────────────
    // These user-keyed tables were added after scrubUser was written and retained
    // PII/secrets (webhook url + plaintext HMAC secret, request IPs, key names).
    // Delete children before parents — do not rely on D1 FK-cascade enforcement.
    // [3]
    db
      .prepare(
        'DELETE FROM console_webhook_deliveries WHERE webhook_id IN (SELECT id FROM console_webhooks WHERE user_id = ?)',
      )
      .bind(userId),
    // [4]
    db.prepare('DELETE FROM notification_rules WHERE user_id = ?').bind(userId),
    // [5]
    db.prepare('DELETE FROM console_webhooks WHERE user_id = ?').bind(userId),
    // [6]
    db.prepare('DELETE FROM console_keys WHERE user_id = ?').bind(userId),
    // [7]
    db.prepare('DELETE FROM console_audit_log WHERE user_id = ?').bind(userId),
  ]);

  const changes = (i: number): number => results[i]?.meta?.changes ?? 0;

  return {
    user_id: userId,
    logs_scrubbed: rationaleCount,
    logs_preserved: totalLogs,
    users_anonymised: changes(0),
    deleted: {
      paused_keys: changes(2),
      console_webhook_deliveries: changes(3),
      notification_rules: changes(4),
      console_webhooks: changes(5),
      console_keys: changes(6),
      console_audit_log: changes(7),
    },
  };
}
