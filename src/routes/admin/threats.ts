// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { buildAuditInsert } from '../../lib/db/keys';
import { setSuggestedBanStatus } from '../../lib/db/suggested-bans';
import { errorResponse } from '../../lib/errors';
import { sha256 } from '../../lib/crypto';
import { z } from 'zod';
import { SuggestedBanStatusSchema } from '../../lib/db/statuses';

const threatsRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── Phase 10: Threats routes ───────────────────────────────────────────────

threatsRouter.get('/bans', async (c) => {
  const statusFilter = c.req.query('status') ?? 'pending';
  const ThreatStatusFilterSchema = z.literal('all').or(SuggestedBanStatusSchema);
  const statusResult = ThreatStatusFilterSchema.safeParse(statusFilter);
  if (!statusResult.success) {
    return c.json(errorResponse('INVALID_INPUT', statusResult.error.issues[0]?.message ?? 'Invalid input'), 400);
  }

  const whereClause = statusFilter === 'all' ? '' : 'WHERE status = ?';
  const binds = statusFilter === 'all' ? [] : [statusFilter];

  const bans = await c.env.DB.prepare(
    `SELECT domain, block_count, last_blocked, status, created_at, reviewed_at, reviewed_by,
            distinct_keys, risk_avg, first_seen
     FROM suggested_bans ${whereClause} ORDER BY created_at DESC`,
  )
    .bind(...binds)
    .all<{
      domain: string;
      block_count: number;
      last_blocked: number;
      status: string;
      created_at: number;
      reviewed_at: number | null;
      reviewed_by: string | null;
    }>();

  // Read ban_threshold from system_config for client-side color coding
  const thresholdRow = await c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'ban_threshold'").first<{
    value: string;
  }>();
  const ban_threshold = parseInt(thresholdRow?.value ?? '10', 10);

  return c.json({ bans: bans.results ?? [], ban_threshold });
});

threatsRouter.get('/honeytoken', async (c) => {
  const rows = await c.env.DB.prepare(
    `SELECT id, key_id, category, rationale, created_at
     FROM request_logs
     WHERE outcome = 'HONEYTOKEN'
     ORDER BY created_at DESC
     LIMIT 50`,
  ).all<{
    id: string;
    key_id: string;
    category: string | null;
    rationale: string | null;
    created_at: number;
  }>();

  // For each key_id, check if already in compromised_keys
  const events = rows.results ?? [];
  const uniqueKeyIds = [...new Set(events.map((e) => e.key_id))];
  const compromisedSet = new Set<string>();
  if (uniqueKeyIds.length > 0) {
    // Batch check — query all at once
    // SAFE: placeholders contains only '?' characters — no user input interpolated.
    // Values are bound via .bind(...uniqueKeyIds). Do NOT change to string interpolation.
    const placeholders = uniqueKeyIds.map(() => '?').join(',');
    const compromisedRows = await c.env.DB.prepare(
      `SELECT key_id FROM compromised_keys WHERE key_id IN (${placeholders}) AND status IN ('flagged', 'revoked')`,
    )
      .bind(...uniqueKeyIds)
      .all<{ key_id: string }>();
    for (const row of compromisedRows.results ?? []) {
      compromisedSet.add(row.key_id);
    }
  }

  return c.json({
    events: events.map((e) => ({
      ...e,
      already_compromised: compromisedSet.has(e.key_id),
    })),
  });
});

threatsRouter.post('/bans/:domain/ban', async (c) => {
  const domain = c.req.param('domain');
  if (!domain || domain.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'domain is required and must be ≤256 characters'), 400);

  const adminId = await sha256(c.get('sessionToken') ?? '');

  // Verify the ban exists and is pending
  const existing = await c.env.DB.prepare('SELECT status FROM suggested_bans WHERE domain = ?')
    .bind(domain)
    .first<{ status: string }>();
  if (!existing) return c.json(errorResponse('NOT_FOUND', 'Domain not found in suggested bans'), 404);
  if (existing.status === 'banned') return c.json(errorResponse('INVALID_REQUEST', 'Domain is already banned'), 409);

  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'ban_domain',
    target_id: domain,
    actor: adminId,
    ip: getClientIp(c),
    payload: JSON.stringify({ domain }),
  });
  await setSuggestedBanStatus(c.env.DB, domain, 'banned', adminId);
  await auditStmt.run();

  return c.json({ ok: true });
});

threatsRouter.post('/bans/:domain/dismiss', async (c) => {
  const domain = c.req.param('domain');
  if (!domain || domain.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'domain is required and must be ≤256 characters'), 400);

  const adminId = await sha256(c.get('sessionToken') ?? '');

  const existing = await c.env.DB.prepare('SELECT status FROM suggested_bans WHERE domain = ?')
    .bind(domain)
    .first<{ status: string }>();
  if (!existing) return c.json(errorResponse('NOT_FOUND', 'Domain not found in suggested bans'), 404);
  if (existing.status === 'dismissed')
    return c.json(errorResponse('INVALID_REQUEST', 'Domain is already dismissed'), 409);

  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'dismiss_ban',
    target_id: domain,
    actor: adminId,
    ip: getClientIp(c),
    payload: JSON.stringify({ domain }),
  });
  await setSuggestedBanStatus(c.env.DB, domain, 'dismissed', adminId);
  await auditStmt.run();

  return c.json({ ok: true });
});

threatsRouter.post('/honeytoken/:key_id/mark-compromised', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);

  const adminId = await sha256(c.get('sessionToken') ?? '');
  const now = Date.now();

  // Look up user_id from console_keys for FK integrity (request_logs.user_id_hash is not reversible)
  const logRow = await c.env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
    .bind(keyId)
    .first<{ user_id: string }>();
  const userId = logRow?.user_id ?? null;

  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'mark_compromised',
    target_id: keyId,
    actor: adminId,
    ip: getClientIp(c),
    payload: JSON.stringify({ key_id: keyId }),
  });
  // INSERT OR IGNORE for idempotency (Pitfall 3)
  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT OR IGNORE INTO compromised_keys (key_id, user_id, trigger_url_hash, detected_at, status, reviewed_at, reviewed_by)
       VALUES (?, ?, 'admin_manual', ?, 'flagged', ?, ?)`,
    ).bind(keyId, userId, now, now, adminId),
    auditStmt,
  ]);

  return c.json({ ok: true });
});

export default threatsRouter;
