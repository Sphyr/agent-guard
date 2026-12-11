// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { buildAuditInsert } from '../../lib/db/keys';
import { errorResponse } from '../../lib/errors';
import { idempotencyMiddleware, getRawBody, storeResponseIfKeyed } from '../../lib/idempotency-middleware';
import log from '../../lib/log';
import { MS_PER_YEAR } from '../../lib/constants';
import { toMicro, fromMicro } from '../../lib/db/credits';
import { generateId, saltedHash, sha256 } from '../../lib/crypto';
import { SphyrError } from '../../lib/server-error';

// ─── User ID validation helper (Phase 9) ─────────────────────────────────────

function validateUserId(id: string): string | null {
  if (!id || typeof id !== 'string' || id.length > 256) return null;
  return id;
}

const customersRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string; request_id: string } }>();

// ─── GET /customers ──────────────────────────────────────────
customersRouter.get('/', async (c) => {
  // Parse and validate query params
  const searchRaw = c.req.query('search') ?? '';
  const pageRaw = parseInt(c.req.query('page') ?? '1', 10);
  const limitRaw = parseInt(c.req.query('limit') ?? '25', 10);

  const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? pageRaw : 1;
  const limit = Number.isFinite(limitRaw) && limitRaw >= 1 && limitRaw <= 100 ? limitRaw : 25;
  const search = typeof searchRaw === 'string' ? searchRaw : '';

  const offset = (page - 1) * limit;

  // SQLite LIKE is case-insensitive for ASCII — satisfies  prefix search requirement
  const rows = await c.env.DB.prepare(
    `SELECT u.id, u.status, u.created_at,
            COALESCE(cb.balance, 0) as balance_microcents
     FROM users u
     LEFT JOIN credit_balances cb ON cb.user_id = u.id
     WHERE (? = '' OR u.id LIKE ? || '%')
     ORDER BY u.created_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(search, search, limit, offset)
    .all<{
      id: string;
      status: string;
      created_at: number;
      balance_microcents: number;
    }>();

  const customers = (rows.results ?? []).map((r) => ({
    id: r.id,
    status: r.status,
    credit_balance: fromMicro(r.balance_microcents),
    created_at: r.created_at,
  }));

  return c.json({ customers, page, limit });
});

// ─── GET /customers/:user_id ───────────────
customersRouter.get('/:user_id', async (c) => {
  const userId = validateUserId(c.req.param('user_id'));
  if (!userId) return c.json(errorResponse('INVALID_INPUT', 'user_id is required and must be ≤256 characters'), 400);

  const cutoff5m = Date.now() - 5 * 60 * 1000;
  const cutoff1h = Date.now() - 60 * 60 * 1000;

  //  CONTRACT step: user_id_hash is now the sole identifier for request_logs.
  // All rows have user_id_hash populated after the write-side cleanup landed in the prior plan.
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');

  // Run 4 parallel D1 queries
  const [userRow, linkedKeysRes, reqRow, sessionRes, creditBurnRow] = await Promise.all([
    // 1. User + balance
    c.env.DB.prepare(
      `SELECT u.id, u.status, u.created_at,
              COALESCE(cb.balance, 0) as balance_microcents
       FROM users u
       LEFT JOIN credit_balances cb ON cb.user_id = u.id
       WHERE u.id = ?`,
    )
      .bind(userId)
      .first<{
        id: string;
        status: string;
        created_at: number;
        balance_microcents: number;
      }>(),
    // 2. Linked keys — key_flags has NO user_id column; use request_logs (RESEARCH Pitfall 1)
    c.env.DB.prepare('SELECT DISTINCT key_id FROM request_logs WHERE user_id_hash = ? LIMIT 20')
      .bind(user_id_hash)
      .all<{ key_id: string }>(),
    // 3. req/min last 5 min
    c.env.DB.prepare('SELECT COUNT(*) as cnt FROM request_logs WHERE user_id_hash = ? AND created_at > ?')
      .bind(user_id_hash, cutoff5m)
      .first<{ cnt: number }>(),
    // 4. Active sessions: distinct sess_token_hash with activity in last 5 min
    //    Always filter sess_token_hash IS NOT NULL (RESEARCH Pitfall 6)
    c.env.DB.prepare(
      `SELECT sess_token_hash,
              MIN(created_at) as session_start,
              MAX(created_at) as last_seen
       FROM request_logs
       WHERE user_id_hash = ? AND created_at > ? AND sess_token_hash IS NOT NULL
       GROUP BY sess_token_hash`,
    )
      .bind(user_id_hash, cutoff5m)
      .all<{
        sess_token_hash: string;
        session_start: number;
        last_seen: number;
      }>(),
    // 5. Credits/hour burn rate
    c.env.DB.prepare(
      'SELECT COALESCE(SUM(credits_used), 0) as credits FROM request_logs WHERE user_id_hash = ? AND created_at > ?',
    )
      .bind(user_id_hash, cutoff1h)
      .first<{ credits: number }>(),
  ]);

  if (!userRow) {
    return c.json(errorResponse('NOT_FOUND', 'Customer not found'), 404);
  }

  const sessionRows = sessionRes.results ?? [];
  const reqPerMin = Math.round(((reqRow?.cnt ?? 0) / 5) * 10) / 10;
  const activeSessions = sessionRows.length;
  const longestSessionMs =
    sessionRows.length > 0 ? Math.max(0, ...sessionRows.map((r) => r.last_seen - r.session_start)) : 0;
  const creditsPerHour = Math.round(fromMicro(creditBurnRow?.credits ?? 0) * 10) / 10;

  return c.json({
    customer: {
      id: userRow.id,
      status: userRow.status,
      created_at: userRow.created_at,
      credit_balance: fromMicro(userRow.balance_microcents),
    },
    linked_keys: (linkedKeysRes.results ?? []).map((r) => r.key_id),
    velocity: {
      req_per_min: reqPerMin,
      active_sessions: activeSessions,
      longest_session_ms: longestSessionMs,
      credits_per_hour: creditsPerHour,
    },
  });
});

// ─── GET /customers/:user_id/activity ────────────────────────
customersRouter.get('/:user_id/activity', async (c) => {
  const userId = validateUserId(c.req.param('user_id'));
  if (!userId) return c.json(errorResponse('INVALID_INPUT', 'user_id is required and must be ≤256 characters'), 400);

  // hash the userId for request_logs filter query.
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');

  // UNION ALL of credit_ledger + request_logs sorted by created_at DESC, limit 20
  const rows = await c.env.DB.prepare(
    `SELECT 'credit' as source, delta, reason, NULL as outcome, NULL as rationale, created_at
     FROM credit_ledger WHERE user_id = ?
     UNION ALL
     SELECT 'request' as source, NULL as delta, NULL as reason, outcome, rationale, created_at
     FROM request_logs WHERE user_id_hash = ?
     ORDER BY created_at DESC
     LIMIT 20`,
  )
    .bind(userId, user_id_hash)
    .all<{
      source: 'credit' | 'request';
      delta: number | null;
      reason: string | null;
      outcome: string | null;
      rationale: string | null;
      created_at: number;
    }>();

  const activity = (rows.results ?? []).map((r) => {
    if (r.source === 'credit') {
      const delta = r.delta ?? 0;
      const credits = fromMicro(Math.abs(delta));
      if (delta > 0) {
        // Distinguish admin grants from other credit reasons
        const desc = r.reason?.startsWith('admin_grant:')
          ? `Admin grant: +${credits} credits`
          : `Credit: +${credits} credits`;
        return { type: 'Credit' as const, description: desc, created_at: r.created_at };
      } else {
        return {
          type: 'Debit' as const,
          description: `Request deduction: ${-credits} credits`,
          created_at: r.created_at,
        };
      }
    } else {
      const desc = r.outcome ? (r.rationale ? `${r.outcome}: ${r.rationale}` : r.outcome) : 'Request';
      return { type: 'Request' as const, description: desc, created_at: r.created_at };
    }
  });

  return c.json({ activity });
});

// ─── GET /customers/:user_id/grants ───────────────────────────────────
customersRouter.get('/:user_id/grants', async (c) => {
  const userId = validateUserId(c.req.param('user_id'));
  if (!userId) return c.json(errorResponse('INVALID_INPUT', 'user_id is required and must be ≤256 characters'), 400);

  // admin_grants.amount_credits is stored in credits (not microcents) — convention
  const rows = await c.env.DB.prepare(
    'SELECT idempotency_key, amount_credits, reason, granted_at FROM admin_grants WHERE user_id = ? ORDER BY granted_at DESC LIMIT 5',
  )
    .bind(userId)
    .all<{
      idempotency_key: string;
      amount_credits: number;
      reason: string;
      granted_at: number;
    }>();

  const grants = (rows.results ?? []).map((r) => ({
    amount_credits: r.amount_credits,
    reason: r.reason,
    granted_at: r.granted_at,
  }));

  return c.json({ grants });
});

// ─── POST /customers/:user_id/grant ────────
customersRouter.post(
  '/:user_id/grant',
  idempotencyMiddleware((c) => `POST:/api/admin/customers/${c.req.param('user_id')}/grant`),
  // eslint-disable-next-line max-lines-per-function -- Complex grant endpoint: idempotency, body parsing, multi-step validation, D1 batch writes, and audit trail
  async (c) => {
    const userId = validateUserId(c.req.param('user_id'));
    if (!userId) return c.json(errorResponse('INVALID_INPUT', 'user_id is required and must be ≤256 characters'), 400);

    // Parse request body
    // CRITICAL: use getRawBody(c) INSTEAD OF c.req.json() when middleware ran — single-body-read guarantee.
    // When the Idempotency-Key header was absent, getRawBody returns undefined and we fall back to c.req.json().
    let body: { idempotency_key?: unknown; amount_credits?: unknown; reason?: unknown };
    try {
      const raw = getRawBody(c);
      body = raw !== undefined ? JSON.parse(raw) : await c.req.json();
    } catch {
      return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
    }

    // V5 ASVS input validation
    const idempotency_key = body.idempotency_key;
    if (typeof idempotency_key !== 'string' || idempotency_key.trim().length === 0 || idempotency_key.length > 64) {
      return c.json(
        errorResponse('INVALID_INPUT', 'idempotency_key must be a non-empty string of max 64 characters'),
        400,
      );
    }

    const amount_credits = body.amount_credits;
    if (typeof amount_credits !== 'number' || !Number.isInteger(amount_credits) || amount_credits <= 0) {
      return c.json(errorResponse('INVALID_INPUT', 'amount_credits must be a positive integer'), 400);
    }

    const reason = body.reason;
    if (typeof reason !== 'string' || reason.trim().length === 0 || reason.length > 256) {
      return c.json(errorResponse('INVALID_INPUT', 'reason is required and must not exceed 256 characters'), 400);
    }
    const reasonStr = reason.trim();

    // 1. Read max_grant_credits from system_config
    const capRow = await c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'max_grant_credits'").first<{
      value: string;
    }>();
    const parsedCap = capRow ? parseInt(capRow.value, 10) : NaN;
    const maxGrantCredits = Number.isFinite(parsedCap) && parsedCap > 0 ? parsedCap : 10_000;
    if (amount_credits > maxGrantCredits) {
      return c.json(
        errorResponse('INVALID_REQUEST', `amount_credits exceeds the per-grant limit of ${maxGrantCredits} credits`),
        422,
      );
    }

    // 2. Verify user exists
    const userExists = await c.env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(userId).first<{ id: string }>();
    if (!userExists) {
      return c.json(errorResponse('NOT_FOUND', 'Customer not found'), 404);
    }

    // 3. Compute microDelta: credits -> microcents
    const microDelta = toMicro(amount_credits); // credits → microcents (200 per credit)

    // 4. Hash session token for audit storage (NEVER store raw credential — M-10)
    //    SHA-256 digest is stable and non-reversible; uses canonical sha256() helper.
    const adminId = await sha256(c.get('sessionToken') ?? '');

    const now = Date.now();

    // 5. Attempt D1 batch for atomicity (credit_purchases + admin_grants + credit_balances + credit_ledger)
    const auditStmt = await buildAuditInsert(c.env.DB, {
      action_type: 'grant_credits',
      target_id: userId,
      actor: adminId,
      ip: getClientIp(c),
      payload: JSON.stringify({ amount_credits, reason: reasonStr }),
    });
    try {
      await c.env.DB.batch([
        // Insert credit_purchases row — all credits must be tracked for FIFO expiry
        c.env.DB.prepare(
          `INSERT INTO credit_purchases
           (id, user_id, source, amount_microcents, balance_remaining_microcents,
            purchased_at, expires_at, created_at)
         VALUES (?, ?, 'admin_grant', ?, ?, ?, ?, ?)`,
        ).bind(generateId(), userId, microDelta, microDelta, now, now + MS_PER_YEAR, now),
        c.env.DB.prepare(
          `INSERT INTO admin_grants (idempotency_key, user_id, amount_credits, reason, granted_at, admin_id)
         VALUES (?, ?, ?, ?, ?, ?)`,
        ).bind(idempotency_key, userId, amount_credits, reasonStr, now, adminId),
        c.env.DB.prepare(`UPDATE credit_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ?`).bind(
          microDelta,
          now,
          userId,
        ),
        c.env.DB.prepare(
          `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, ?, (SELECT balance FROM credit_balances WHERE user_id = ?), ?, ?)`,
        ).bind(generateId(), userId, microDelta, userId, `admin_grant:${reasonStr.slice(0, 64)}`, now),
        auditStmt,
      ]);
    } catch (err) {
      // SQLITE_CONSTRAINT = duplicate idempotency_key PRIMARY KEY (CUST-09, RESEARCH Pitfall 3)
      if (err instanceof Error && err.message.includes('SQLITE_CONSTRAINT')) {
        const existing = await c.env.DB.prepare(
          'SELECT idempotency_key, user_id, amount_credits, reason, granted_at FROM admin_grants WHERE idempotency_key = ?',
        )
          .bind(idempotency_key)
          .first<{
            idempotency_key: string;
            user_id: string;
            amount_credits: number;
            reason: string;
            granted_at: number;
          }>();
        const dupBody = JSON.stringify({ ok: true, grant: existing, duplicate: true });
        storeResponseIfKeyed(c, dupBody, 200);
        return new Response(dupBody, { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      log.error('admin/customers.grant_failed', {
        request_id: c.get('request_id'),
        user_id: userId,
        error:
          err instanceof SphyrError
            ? err
            : new SphyrError('ADMIN_CUSTOMERS_FAILED', {
                caught: true,
                errName: err?.constructor?.name ?? 'UnknownError',
              }),
      });
      // Static message — does not forward err.message, no user-controlled data leaked
      // NOTE: 500 INTERNAL_ERROR path intentionally NOT cached — retries must be allowed.
      return c.json(errorResponse('INTERNAL_ERROR', 'Grant failed. Please retry.'), 500);
    }

    // 6. Read back new balance for response
    const balanceRow = await c.env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
      .bind(userId)
      .first<{ balance: number }>();

    const responseBody = JSON.stringify({
      ok: true,
      grant: {
        idempotency_key,
        user_id: userId,
        amount_credits,
        reason: reasonStr,
        granted_at: now,
      },
      new_balance: fromMicro(balanceRow?.balance ?? 0),
    });
    storeResponseIfKeyed(c, responseBody, 200);
    return new Response(responseBody, { status: 200, headers: { 'Content-Type': 'application/json' } });
  },
);

export default customersRouter;
