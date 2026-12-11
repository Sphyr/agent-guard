// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { errorResponse } from '../../lib/errors';
import { z } from 'zod';
import { AdminActionTypeSchema } from '../../lib/db/statuses';
import { checkWindowRateLimit } from '../../lib/rate-limit';
import { getClientIp } from '../../lib/client-ip';

function rangeToCutoff(range: string): number {
  const ms: Record<string, number> = { '1h': 3_600_000, '24h': 86_400_000, '7d': 604_800_000, '30d': 2_592_000_000 };
  return Date.now() - (ms[range] ?? 86_400_000);
}

function csvEscape(val: string): string {
  if (/[",\r\n]/.test(val)) return `"${val.replace(/"/g, '""')}"`;
  return val;
}

const forensicsRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string; request_id: string } }>();

const ActionTypeFilterSchema = z.literal('').or(AdminActionTypeSchema);

// ─── Phase 10: Forensics routes ────────────────────────────────────────────

forensicsRouter.get('/events', async (c) => {
  const outcome = c.req.query('outcome') ?? '';
  const keyId = c.req.query('key_id') ?? '';
  const range = c.req.query('range') ?? '24h';
  const pageRaw = parseInt(c.req.query('page') ?? '1', 10);
  const limitRaw = parseInt(c.req.query('limit') ?? '50', 10);
  const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? pageRaw : 1;
  const limit = Number.isFinite(limitRaw) && limitRaw >= 1 && limitRaw <= 200 ? limitRaw : 50;
  const offset = (page - 1) * limit;

  // Validate outcome enum if provided
  const validOutcomes = [
    '',
    'ALLOWED',
    'BLOCKED',
    'ERR_BLOCK',
    'HONEYTOKEN',
    'QUOTA_EXCEEDED',
    'FORMAT_ERROR',
    'DRY_RUN_BLOCKED',
  ];
  if (!validOutcomes.includes(outcome)) {
    return c.json(
      errorResponse(
        'INVALID_INPUT',
        'outcome must be ALLOWED, BLOCKED, ERR_BLOCK, HONEYTOKEN, QUOTA_EXCEEDED, FORMAT_ERROR, or DRY_RUN_BLOCKED',
      ),
      400,
    );
  }
  // Validate key_id length
  if (keyId.length > 256) {
    return c.json(errorResponse('INVALID_INPUT', 'key_id must be ≤256 characters'), 400);
  }

  const cutoff = rangeToCutoff(range);

  const rows = await c.env.DB.prepare(
    `SELECT id, key_id, method, category, outcome, risk_score, credits_used,
            rationale, trace_id, sess_token_hash, created_at, raw_purge_at
     FROM request_logs
     WHERE (? = '' OR outcome = ?)
       AND (? = '' OR key_id = ?)
       AND created_at >= ?
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(outcome, outcome, keyId, keyId, cutoff, limit, offset)
    .all<{
      id: string;
      key_id: string;
      method: string;
      category: string | null;
      outcome: string;
      risk_score: number;
      credits_used: number;
      rationale: string | null;
      trace_id: string | null;
      sess_token_hash: string | null;
      created_at: number;
      raw_purge_at: number;
    }>();

  return c.json({ events: rows.results ?? [], page, limit });
});

forensicsRouter.get('/sessions', async (c) => {
  const keyId = c.req.query('key_id') ?? '';
  const range = c.req.query('range') ?? '24h';
  if (keyId.length > 256) return c.json(errorResponse('INVALID_INPUT', 'key_id must be ≤256 characters'), 400);

  const cutoff = rangeToCutoff(range);

  const rows = await c.env.DB.prepare(
    `SELECT
       key_id,
       sess_token_hash,
       COUNT(*) AS request_count,
       MIN(created_at) AS session_start,
       MAX(created_at) AS session_end,
       MAX(created_at) - MIN(created_at) AS duration_ms,
       SUM(CASE WHEN outcome = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed_count,
       SUM(CASE WHEN outcome IN ('BLOCKED', 'ERR_BLOCK') THEN 1 ELSE 0 END) AS blocked_count,
       SUM(CASE WHEN outcome = 'HONEYTOKEN' THEN 1 ELSE 0 END) AS honeytoken_count,
       SUM(CASE WHEN outcome = 'DRY_RUN_BLOCKED' THEN 1 ELSE 0 END) AS dry_run_count,
       SUM(CASE WHEN outcome = 'QUOTA_EXCEEDED' THEN 1 ELSE 0 END) AS quota_count
     FROM request_logs
     WHERE sess_token_hash IS NOT NULL
       AND (? = '' OR key_id = ?)
       AND created_at >= ?
     GROUP BY key_id, sess_token_hash
     ORDER BY session_start DESC
     LIMIT 50`,
  )
    .bind(keyId, keyId, cutoff)
    .all<{
      key_id: string;
      sess_token_hash: string;
      request_count: number;
      session_start: number;
      session_end: number;
      duration_ms: number;
      allowed_count: number;
      blocked_count: number;
      honeytoken_count: number;
      dry_run_count: number;
      quota_count: number;
    }>();

  return c.json({ sessions: rows.results ?? [] });
});

forensicsRouter.get('/audit-log/export', async (c) => {
  // OWASP ASVS V11.1.4 — rate limit before any DB work (fail-closed: admin actions are security-critical)
  const ip = getClientIp(c) ?? 'csv_no_ip';
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `admin:csv-export:${ip}`,
    60, // windowSec — 60 second window
    5, // max — 5 exports per minute per IP
    c.get('request_id') as string | undefined,
    true, // failClosed — deny export if rate limiter is unavailable
  );
  if (!rl.allowed) return c.json({ error: 'rate_limited' }, 429);

  const actionType = c.req.query('action_type') ?? '';
  const fromRaw = parseInt(c.req.query('from') ?? '0', 10);
  const toRaw = parseInt(c.req.query('to') ?? '0', 10);
  const from = Number.isFinite(fromRaw) ? fromRaw : 0;
  const to = Number.isFinite(toRaw) ? toRaw : 0;

  const actionTypeResult = ActionTypeFilterSchema.safeParse(actionType);
  if (!actionTypeResult.success) {
    return c.json(errorResponse('INVALID_INPUT', actionTypeResult.error.issues[0]?.message ?? 'Invalid input'), 400);
  }
  if (from !== 0 && to !== 0 && from > to) {
    return c.json(errorResponse('INVALID_INPUT', "'from' timestamp must not be greater than 'to'"), 400);
  }

  const rows = await c.env.DB.prepare(
    `SELECT id, action_type, target_id, actor, payload, created_at
     FROM admin_audit_log
     WHERE (? = '' OR action_type = ?)
       AND (? = 0 OR created_at >= ?)
       AND (? = 0 OR created_at <= ?)
     ORDER BY created_at DESC
     LIMIT 10000`,
  )
    .bind(actionType, actionType, from, from, to, to)
    .all<{
      id: string;
      action_type: string;
      target_id: string;
      actor: string;
      payload: string | null;
      created_at: number;
    }>();

  const lines: string[] = ['id,action_type,target_id,actor,payload,created_at'];
  for (const row of rows.results ?? []) {
    lines.push(
      [
        csvEscape(row.id),
        csvEscape(row.action_type),
        csvEscape(row.target_id),
        csvEscape(row.actor),
        csvEscape(row.payload ?? ''),
        new Date(row.created_at).toISOString(),
      ].join(','),
    );
  }

  return new Response(lines.join('\n'), {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="audit-log.csv"',
    },
  });
});

forensicsRouter.get('/audit-log', async (c) => {
  const actionType = c.req.query('action_type') ?? '';
  const fromRaw = parseInt(c.req.query('from') ?? '0', 10);
  const toRaw = parseInt(c.req.query('to') ?? '0', 10);
  const pageRaw = parseInt(c.req.query('page') ?? '1', 10);
  const limitRaw = parseInt(c.req.query('limit') ?? '50', 10);
  const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? pageRaw : 1;
  const limit = Number.isFinite(limitRaw) && limitRaw >= 1 && limitRaw <= 200 ? limitRaw : 50;
  const offset = (page - 1) * limit;
  const from = Number.isFinite(fromRaw) ? fromRaw : 0;
  const to = Number.isFinite(toRaw) ? toRaw : 0;

  // Validate action_type enum if provided
  const actionTypeResult = ActionTypeFilterSchema.safeParse(actionType);
  if (!actionTypeResult.success) {
    return c.json(errorResponse('INVALID_INPUT', actionTypeResult.error.issues[0]?.message ?? 'Invalid input'), 400);
  }
  if (from !== 0 && to !== 0 && from > to) {
    return c.json(errorResponse('INVALID_INPUT', "'from' timestamp must not be greater than 'to'"), 400);
  }

  const rows = await c.env.DB.prepare(
    `SELECT id, action_type, target_id, actor, payload, created_at
     FROM admin_audit_log
     WHERE (? = '' OR action_type = ?)
       AND (? = 0 OR created_at >= ?)
       AND (? = 0 OR created_at <= ?)
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(actionType, actionType, from, from, to, to, limit, offset)
    .all<{
      id: string;
      action_type: string;
      target_id: string;
      actor: string;
      payload: string | null;
      created_at: number;
    }>();

  return c.json({ entries: rows.results ?? [], page, limit });
});

export default forensicsRouter;
