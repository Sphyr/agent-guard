// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { getClientIp } from '../../lib/client-ip';
import { buildAuditInsert } from '../../lib/db/keys';
import { errorResponse } from '../../lib/errors';
import { runLedgerReconciliation } from '../../jobs/hardening';
import { sha256 } from '../../lib/crypto';

const settingsRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── Settings: Config ─────────────────────────────────────────────────────────

settingsRouter.get('/config', async (c) => {
  const rows = await c.env.DB.prepare(
    "SELECT key, value FROM system_config WHERE key IN ('ban_threshold', 'honeytoken_domain')",
  ).all<{ key: string; value: string }>();
  const config: Record<string, string> = {};
  for (const r of rows.results ?? []) config[r.key] = r.value;
  return c.json({
    ban_threshold: config.ban_threshold ?? '',
    honeytoken_domain: config.honeytoken_domain ?? '',
  });
});

const ALLOWED_CONFIG_KEYS = ['ban_threshold', 'honeytoken_domain'] as const;

settingsRouter.patch('/config/:key', async (c) => {
  const key = c.req.param('key');
  if (!(ALLOWED_CONFIG_KEYS as readonly string[]).includes(key)) {
    return c.json(errorResponse('INVALID_INPUT', 'config key must be ban_threshold or honeytoken_domain'), 400);
  }
  let body: { value?: unknown };
  try {
    body = await c.req.json<{ value?: unknown }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  if (typeof body.value !== 'string') return c.json(errorResponse('INVALID_INPUT', 'value must be a string'), 400);
  if (key === 'ban_threshold') {
    const n = parseInt(body.value, 10);
    if (!Number.isFinite(n) || n <= 0)
      return c.json(errorResponse('INVALID_INPUT', `${key} must be a positive integer`), 400);
  }
  // honeytoken_domain must be a valid non-empty hostname with at least one dot.
  // An invalid domain here would crash the next /mcp cold-start when it reads the config.
  if (key === 'honeytoken_domain') {
    if (!body.value) return c.json(errorResponse('INVALID_INPUT', 'honeytoken_domain must be non-empty'), 400);
    if (!body.value.includes('.'))
      return c.json(errorResponse('INVALID_INPUT', 'honeytoken_domain must contain at least one dot'), 400);
    if (!/^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(body.value))
      return c.json(errorResponse('INVALID_INPUT', 'honeytoken_domain must be a valid hostname'), 400);
  }
  // honeytoken_domain is compared against url.hostname, which the WHATWG URL parser
  // always lowercases. Canonicalize to lowercase on write so an uppercase-configured
  // canary can never become an un-matchable (silently inert) value. [SEC-2026-06-20]
  const storedValue = key === 'honeytoken_domain' ? body.value.toLowerCase() : body.value;
  const now = Date.now();
  const actor = await sha256(c.get('sessionToken') ?? '');
  const ip = getClientIp(c);
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'update_system_config',
    target_id: key,
    actor,
    ip,
    payload: JSON.stringify({ key, value: storedValue }),
  });
  await c.env.DB.batch([
    c.env.DB.prepare(
      'INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)',
    ).bind(key, storedValue, 'admin_api', now),
    auditStmt,
  ]);
  // Immediately write new value to KV (not delete) so no stale-read window exists.
  // expirationTtl: 300 matches the 5-minute cache window (consistent with allowlists.ts:53).
  // waitUntil ensures the put happens after the response is sent without blocking.
  // Guard against test environments that provide no ExecutionContext.
  // SESSIONS.delete replaced with SESSIONS.put in BOTH try+catch branches
  // to prevent stale-read gap even if waitUntil throws.
  try {
    c.executionCtx.waitUntil(c.env.SESSIONS.put(`config:${key}`, storedValue, { expirationTtl: 300 }));
  } catch {
    void c.env.SESSIONS.put(`config:${key}`, storedValue, { expirationTtl: 300 });
  }
  return c.json({ ok: true });
});

// ─── Settings: Jobs ───────────────────────────────────────────────────────────

settingsRouter.post('/jobs/reconcile-ledger', async (c) => {
  const report = await runLedgerReconciliation(c.env);
  return c.json(report);
});


export default settingsRouter;
