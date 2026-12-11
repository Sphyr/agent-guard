// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { resumeKey, updateKeyFlags, buildAuditInsert, setCompromisedKeyStatus, getKeyFlags } from '../../lib/db/keys';
import { verifyKeyNotCompromised } from '../../lib/admin';
import { bustAllSessionsForKey } from '../../mcp/tools/admin/shared';
import { errorResponse } from '../../lib/errors';
import { idempotencyMiddleware, storeResponseIfKeyed } from '../../lib/idempotency-middleware';
import log from '../../lib/log';
import { MS_PER_WEEK } from '../../lib/constants';
import { fromMicro } from '../../lib/db/credits';
import { SphyrError } from '../../lib/server-error';
import { sha256 } from '../../lib/crypto';
import { InboundSafetyMode, InboundSafetyModeSchema } from '../../lib/db/statuses';

const keysRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string; request_id: string } }>();

// ─── GET /keys/paused ───────────────────────────────────────────────
keysRouter.get('/paused', async (c) => {
  const rows = await c.env.DB.prepare(
    "SELECT key_id, reason, paused_at FROM paused_keys WHERE status = 'active' ORDER BY paused_at DESC",
  ).all<{ key_id: string; reason: string; paused_at: number }>();
  return c.json({ paused_keys: rows.results ?? [] });
});

// ─── GET /keys/compromised ─────────────────────────────────────────
keysRouter.get('/compromised', async (c) => {
  const rows = await c.env.DB.prepare(
    "SELECT key_id, status, detected_at FROM compromised_keys WHERE status IN ('flagged', 'revoked') ORDER BY detected_at DESC",
  ).all<{ key_id: string; status: string; detected_at: number }>();
  return c.json({ compromised_keys: rows.results ?? [] });
});

// ─── GET /keys/flags ──────────────────────────────────────
keysRouter.get('/flags', async (c) => {
  const rows = await c.env.DB.prepare(
    'SELECT key_id, dry_run, spend_limit_credits, inbound_safety_mode FROM key_flags ORDER BY key_id ASC',
  ).all<{
    key_id: string;
    dry_run: number; // SQLite stores boolean as 0/1
    spend_limit_credits: number | null;
    inbound_safety_mode: string | null;
  }>();
  const flags = (rows.results ?? []).map((r) => ({
    key_id: r.key_id,
    dry_run: r.dry_run === 1,
    spend_cap_credits: r.spend_limit_credits === null ? null : fromMicro(r.spend_limit_credits),
    inbound_safety_mode: (r.inbound_safety_mode ?? 'BLOCK') as 'REPORT' | 'BLOCK' | 'QUARANTINE',
  }));
  return c.json({ flags });
});

// ─── GET /keys/:key_id/detail ──────────────────────────────────────
keysRouter.get('/:key_id/detail', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);

  // 1. Pause rationale
  const pausedRow = await c.env.DB.prepare(
    "SELECT reason, paused_at FROM paused_keys WHERE key_id = ? AND status = 'active' LIMIT 1",
  )
    .bind(keyId)
    .first<{ reason: string; paused_at: number }>();

  // 2. Last 20 request events
  const eventsRes = await c.env.DB.prepare(
    'SELECT key_id, outcome, created_at, rationale FROM request_logs WHERE key_id = ? ORDER BY created_at DESC LIMIT 20',
  )
    .bind(keyId)
    .all<{ key_id: string; outcome: string; created_at: number; rationale: string | null }>();

  // 3. Behavioral baseline: 7-day rolling average req/min
  const nowMs = Date.now();
  const sevenDaysAgo = nowMs - MS_PER_WEEK;
  const fiveMinAgo = nowMs - 5 * 60 * 1000;

  const baselineRow = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM request_logs WHERE key_id = ? AND created_at >= ?',
  )
    .bind(keyId, sevenDaysAgo)
    .first<{ cnt: number }>();

  const currentRow = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM request_logs WHERE key_id = ? AND created_at >= ?',
  )
    .bind(keyId, fiveMinAgo)
    .first<{ cnt: number }>();

  const baselineReqPerMin = (baselineRow?.cnt ?? 0) / (7 * 24 * 60); // 7 days in minutes
  const currentReqPerMin = (currentRow?.cnt ?? 0) / 5;
  const ratio = baselineReqPerMin > 0 ? currentReqPerMin / baselineReqPerMin : 0;

  return c.json({
    key_id: keyId,
    rationale: pausedRow?.reason ?? null,
    paused_at: pausedRow?.paused_at ?? null,
    events: eventsRes.results ?? [],
    baseline: {
      typical_req_per_min: Number(baselineReqPerMin.toFixed(2)),
      current_req_per_min: Number(currentReqPerMin.toFixed(2)),
      ratio: Number(ratio.toFixed(2)),
    },
  });
});

// ─── POST /keys/:key_id/resume ─────────────────────────────────────
keysRouter.post('/:key_id/resume', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);

  // Parity with the admin_resume_key MCP tool: refuse to resume a COMPROMISED key
  // (honeytoken). A human must clear the flag first — checked before audit. [SEC-2026-06-20]
  try {
    await verifyKeyNotCompromised(c.env.DB, keyId);
  } catch {
    return c.json(
      errorResponse(
        'COMPROMISED_KEY_BLOCKED',
        'This key is flagged as COMPROMISED (honeytoken detection). Clear the compromised flag before resuming.',
      ),
      409,
    );
  }

  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  // D1+KV mix: resumeKey uses Promise.all([D1, kv.delete]) — cannot use db.batch().
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'resume_key',
    target_id: keyId,
    actor,
    ip,
    payload: JSON.stringify({ key_id: keyId }),
  });
  try {
    await resumeKey(c.env.DB, c.env.SESSIONS, keyId);
    await auditStmt.run();
    return c.json({ ok: true });
  } catch (err) {
    log.error('admin/keys.resume_failed', {
      request_id: c.get('request_id'),
      key_id: keyId,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('ADMIN_KEYS_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
              site: 'admin/keys:129',
            }),
    });
    // Static message — does not forward err.message, no user-controlled data leaked
    return c.json(errorResponse('INTERNAL_ERROR', 'An internal error occurred'), 500);
  }
});

// ─── POST /keys/:key_id/revoke ─────────────────────────────────────
keysRouter.post(
  '/:key_id/revoke',
  idempotencyMiddleware((c) => `POST:/api/admin/keys/${c.req.param('key_id')}/revoke`),
  async (c) => {
    const keyId = c.req.param('key_id');
    if (!keyId || keyId.length > 256)
      return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);
    const actor = await sha256(c.get('sessionToken') ?? '');
    const ip = getClientIp(c);
    const auditStmt = await buildAuditInsert(c.env.DB, {
      action_type: 'revoke_key',
      target_id: keyId,
      actor,
      ip,
      payload: JSON.stringify({ key_id: keyId }),
    });
    const revokeResult = await setCompromisedKeyStatus(c.env.DB, keyId, 'revoked', actor);
    if (!revokeResult.success) {
      return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
    }
    await auditStmt.run();

    // Capture response for idempotency cache (no-op when header absent)
    const responseBody = JSON.stringify({ ok: true });
    storeResponseIfKeyed(c, responseBody, 200);
    return new Response(responseBody, { status: 200, headers: { 'Content-Type': 'application/json' } });
  },
);

// ─── POST /keys/:key_id/clear-compromised ──────────────────────────
keysRouter.post('/:key_id/clear-compromised', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'clear_compromised',
    target_id: keyId,
    actor,
    ip,
    payload: JSON.stringify({ key_id: keyId }),
  });
  const clearResult = await setCompromisedKeyStatus(c.env.DB, keyId, 'cleared', actor);
  if (!clearResult.success) {
    return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
  }
  await auditStmt.run();
  return c.json({ ok: true });
});

// ─── PATCH /keys/:key_id/flags ────────────────────────────
keysRouter.patch('/:key_id/flags', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);

  let body: {
    spend_cap_credits?: number | null;
    dry_run?: boolean;
    inbound_safety_mode?: InboundSafetyMode;
  };
  try {
    body = await c.req.json<{
      spend_cap_credits?: number | null;
      dry_run?: boolean;
      inbound_safety_mode?: InboundSafetyMode;
    }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }

  // Validate at handler boundary (defense in depth — db.ts also validates)
  if (body.spend_cap_credits !== undefined && body.spend_cap_credits !== null) {
    if (
      typeof body.spend_cap_credits !== 'number' ||
      body.spend_cap_credits < 0 ||
      !Number.isFinite(body.spend_cap_credits)
    ) {
      return c.json(errorResponse('INVALID_INPUT', 'spend_cap_credits must be a non-negative number'), 400);
    }
  }
  if (body.inbound_safety_mode !== undefined) {
    const modeResult = InboundSafetyModeSchema.safeParse(body.inbound_safety_mode);
    if (!modeResult.success) {
      return c.json(errorResponse('INVALID_INPUT', modeResult.error.issues[0]?.message ?? 'Invalid input'), 400);
    }
  }

  try {
    const updatedBy = await sha256(c.get('sessionToken') ?? '');
    const ip = getClientIp(c);
    const auditStmt = await buildAuditInsert(c.env.DB, {
      action_type: 'update_flags',
      target_id: keyId,
      actor: updatedBy,
      ip,
      payload: JSON.stringify(body),
    });
    const updateStmt = await updateKeyFlags(c.env.DB, keyId, body, updatedBy);
    if (!updateStmt) return c.json({ ok: true });
    await c.env.DB.batch([updateStmt, auditStmt]);
    return c.json({ ok: true });
  } catch (err) {
    log.error('admin/keys.update_flags_failed', {
      request_id: c.get('request_id'),
      key_id: keyId,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('ADMIN_KEYS_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
              site: 'admin/keys:232',
            }),
    });
    const isValidationErr =
      err instanceof Error &&
      (err.message.includes('spend_cap_credits') || err.message.includes('inbound_safety_mode'));
    if (isValidationErr) {
      return c.json(errorResponse('INVALID_INPUT', 'spend_cap_credits or inbound_safety_mode value is invalid'), 400);
    }
    return c.json(errorResponse('INTERNAL_ERROR', 'An internal error occurred'), 500);
  }
});

// ─── PATCH /keys/:key_id/products ──────────────────────────────────────────
keysRouter.patch('/:key_id/products', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);

  let body: { product?: unknown; enabled?: unknown };
  try {
    body = await c.req.json<{ product?: unknown; enabled?: unknown }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }

  const { product, enabled } = body;
  const KNOWN_PRODUCTS = new Set(['gateway', 'trace', 'box', 'state']);
  if (
    typeof product !== 'string' ||
    product.length === 0 ||
    product.length > 64 ||
    product.includes(',') ||
    !KNOWN_PRODUCTS.has(product)
  ) {
    return c.json(errorResponse('INVALID_INPUT', `product must be one of: ${[...KNOWN_PRODUCTS].join(', ')}`), 400);
  }
  if (typeof enabled !== 'boolean') {
    return c.json(errorResponse('INVALID_INPUT', 'enabled must be a boolean'), 400);
  }

  try {
    const flags = await getKeyFlags(c.env.DB, keyId);
    const current = flags.products_enabled;

    // 5-step canonical CSV normalization (cross-AI REVIEWS.md MEDIUM)
    const parts = current
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const seen = new Set<string>();
    const deduped: string[] = [];
    for (const p of parts) {
      if (!seen.has(p)) {
        seen.add(p);
        deduped.push(p);
      }
    }
    if (enabled) {
      if (!deduped.includes(product)) deduped.push(product);
    } else {
      const idx = deduped.indexOf(product);
      if (idx !== -1) deduped.splice(idx, 1);
    }
    const updatedProductsString = deduped.join(',');

    const updatedBy = await sha256(c.get('sessionToken') ?? '');
    const ip = getClientIp(c);
    const auditStmt = await buildAuditInsert(c.env.DB, {
      action_type: 'product_toggle',
      target_id: keyId,
      actor: updatedBy,
      ip,
      payload: JSON.stringify({ product, enabled, products_enabled: updatedProductsString }),
    });
    const updateStmt = await updateKeyFlags(c.env.DB, keyId, { products_enabled: updatedProductsString }, updatedBy);
    if (!updateStmt) return c.json({ ok: true });
    await c.env.DB.batch([updateStmt, auditStmt]);
    // Non-fatal: KV outage must NOT roll back the committed D1 write
    await bustAllSessionsForKey(
      c.env,
      keyId,
      (session) => {
        session.products_enabled = updatedProductsString;
      },
      'admin/keys.products_toggle_sess_bust_failed',
    ).catch(() => {});
    return c.json({ ok: true });
  } catch (err) {
    log.error('admin/keys.products_toggle_failed', {
      request_id: c.get('request_id'),
      key_id: keyId,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('ADMIN_KEYS_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
              site: 'admin/keys:products_toggle',
            }),
    });
    return c.json(errorResponse('INTERNAL_ERROR', 'An internal error occurred'), 500);
  }
});

export default keysRouter;
