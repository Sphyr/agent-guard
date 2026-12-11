// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import { scrubUser } from '../lib/db/scrub';
import { emitErasureAudit } from '../lib/db/erasure-audit';
import { checkAdminAuth } from '../lib/admin-auth';
import { errorResponse } from '../lib/errors';
import { getClientIp } from '../lib/client-ip';
import type { Env } from '../types';
import log from '../lib/log';
import { saltedHash } from '../lib/crypto';
import { SphyrError } from '../lib/server-error';

// DELETE /v1/users/:user_id
//
// GDPR / CCPA "right to erasure" endpoint.
// Admin-only: requires Authorization: Bearer <ADMIN_KEY_ID>.
//
// Response contract:
//   200 → scrub complete. Body contains audit summary.
//   404 → user_id not found.
//   401 → unauthorized.
//   429 → rate limited.
//   500 → DB error (partial scrub possible — retry is idempotent).
//
// Idempotency: re-scrubbing an already-scrubbed user is safe (all UPDATE/DELETE
// operations are no-ops on already-nulled fields).

const scrub = new Hono<{ Bindings: Env; Variables: { request_id: string } }>();

scrub.delete('/:user_id', async (c) => {
  const request_id = c.get('request_id');
  // ── Auth (unified rate limiting with all admin paths) ───────────────────
  const authHeader = c.req.header('Authorization') ?? '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  const ip = getClientIp(c) ?? 'no-ip';
  const auth = await checkAdminAuth(token || '', ip, c.env, 'dashboard');
  if (!auth.ok) {
    const status = auth.code === 'RATE_LIMITED' ? 429 : 401;
    return c.json(errorResponse(auth.code, auth.message), status);
  }

  const userId = c.req.param('user_id');
  if (!userId) {
    return c.json(errorResponse('INVALID_INPUT', 'user_id is required.'), 400);
  }

  // ── Verify user exists ────────────────────────────────────────────────────
  const user = await c.env.DB.prepare('SELECT id, status FROM users WHERE id = ?')
    .bind(userId)
    .first<{ id: string; status: string }>();

  if (!user) {
    return c.json(errorResponse('NOT_FOUND', `User "${userId}" not found.`), 404);
  }

  // ── Execute scrub ─────────────────────────────────────────────────────────
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');
  let result;
  try {
    result = await scrubUser(c.env.DB, userId, c.env.LOG_SALT);

    // ── Durable proof-of-erasure receipt (B3-1 / W-G10) ─────────────────────
    // Append-only, never-purged. Records the full per-table erasure, not just
    // the rationale-null count. ip is salted; actor is a role label.
    const d = result.deleted;
    const rowsAffected =
      result.users_anonymised +
      result.logs_scrubbed +
      d.paused_keys +
      d.console_webhook_deliveries +
      d.notification_rules +
      d.console_webhooks +
      d.console_keys +
      d.console_audit_log;
    const ip_hash = ip === 'no-ip' ? null : await saltedHash(ip, c.env.LOG_SALT, 'ip');
    await emitErasureAudit(c.env.DB, {
      trigger_type: 'gdpr_erasure',
      user_id_hash,
      rows_affected: rowsAffected,
      payload: {
        users_anonymised: result.users_anonymised,
        request_logs_rationale_nulled: result.logs_scrubbed,
        ...d,
      },
      actor: 'admin_mcp',
      ip_hash,
    });
  } catch (err) {
    log.error('scrub.failed', {
      request_id,
      user_id_hash,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('SCRUB_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
            }),
    });
    return c.json(
      errorResponse(
        'DB_ERROR',
        'Scrub failed due to a database error. The operation may be partially complete. ' +
          'Retrying is safe — all operations are idempotent.',
      ),
      500,
    );
  }

  return c.json({
    scrubbed: true,
    user_id_hash,
    previous_status: user.status,
    logs_rationale_nulled: result.logs_scrubbed,
    logs_preserved_for_audit: result.logs_preserved,
    preserved_tables: ['credit_ledger', 'credit_purchases', 'stripe_events', 'admin_grants', 'compromised_keys'],
    note:
      'Identity fields (name, email, GitHub identifiers, Stripe customer ID) are nulled. ' +
      'Console PII is deleted: webhooks (incl. signing secrets), API keys, notification rules, ' +
      'and console audit-log entries (IPs, labels, payloads). ' +
      'Retained under Art. 17(3)(b) legal obligation: the user_id UUID plus financial/security ' +
      'audit rows in credit_ledger, credit_purchases, stripe_events, admin_grants, and compromised_keys; ' +
      'and salted url_hash/domain_hash in request_logs for 180-day chargeback defence. ' +
      'Active KV sessions expire within 30 minutes. ' +
      'Use emergency_stop to revoke immediately.',
    scrubbed_at: new Date().toISOString(),
  });
});

export default scrub;
