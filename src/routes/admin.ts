// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { setGlobalPause } from '../lib/db/config';
import { setKeyDryRun, setCompromisedKeyStatus, setPausedKeyStatus } from '../lib/db/keys';
import { setSuggestedBanStatus } from '../lib/db/suggested-bans';
import { setSuggestedAllowStatus } from '../lib/db/suggested-allows';
import { orchestrateKeyResume, verifyKeyNotCompromised } from '../lib/admin';
import { checkAdminAuth, checkAdminSession } from '../lib/admin-auth';
import { errorResponse } from '../lib/errors';
import { getClientIp } from '../lib/client-ip';
import { parseCIDR } from '../lib/ip-allowlist';
import type { Env } from '../types';
import { parseSession } from '../types';
import { ADMIN_CSP } from '../lib/csp';
import log from '../lib/log';
import { generateId } from '../lib/crypto';
import { SphyrError } from '../lib/server-error';
import { safeDecodeURIComponent } from '../lib/url-safety';

// admin_actor: the session UUID (cookie path) or the literal string 'bearer'
// (API key path). Set by the auth middleware and consumed by all mutating routes
// to write a reviewed_by audit trail without re-reading the credential.
const admin = new Hono<{ Bindings: Env; Variables: { admin_actor: string; request_id: string } }>();

// ─── Auth Bypass Paths ────────────────────────────────────────────────────────
// Exact-match paths that bypass auth. Both the admin-mounted path and the
// short form are included because Hono v4's c.req.path returns the FULL request
// path regardless of route mount. The admin router is mounted at /admin in
// src/admin-entry.ts, so c.req.path will be e.g. /admin/login, not just /login.
// See tests/admin-spa-fallback.test.ts for the fallback regression test.
const BYPASS_PATHS = new Set(['/login', '/admin/login', '/logout', '/admin/logout']);

// ─── Helpers ──────────────────────────────────────────────────────────────────

function fmtDate(ms: number): string {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19);
}

// ─── Security Headers ─────────────────────────────────────────────────────────

admin.use('*', async (c, next) => {
  await next();
  c.res.headers.set('X-Frame-Options', 'DENY');
  c.res.headers.set('X-Content-Type-Options', 'nosniff');
  c.res.headers.set('Referrer-Policy', 'same-origin');
  c.res.headers.set(
    'Content-Security-Policy',
    // unpkg.com removed from script-src and style-src.
    // Tailwind CSS and lucide-react are bundled via
    // the ASSETS binding — no external CDN allowlist needed.
    // Inline style injection removed from style-src;
    // Vite build output verified clean — no inline <style> tags in dist/index.html.
    // Defined in src/lib/csp.ts — shared with the SPA catch-all in src/index.ts.
    ADMIN_CSP,
  );
});

// ─── Auth Middleware ──────────────────────────────────────────────────────────

admin.use('*', async (c, next) => {
  const path = c.req.path.replace(/\/+$/, ''); // normalize trailing slashes
  if (BYPASS_PATHS.has(path)) return next();

  const cookie = getCookie(c, 'agent_guard_admin');
  const authHeaderRaw = c.req.header('Authorization') ?? '';
  const bearer = authHeaderRaw.startsWith('Bearer ') ? authHeaderRaw.slice(7) : undefined;

  // Cookie path: the cookie holds a random session UUID — look it up in KV.
  // Bearer path: holds the raw admin key for programmatic / API access.
  // This separation ensures the raw credential is never stored in the cookie.
  let authenticated = false;
  let adminActor = '';

  if (cookie) {
    const sessVal = await c.env.SESSIONS.get(`admin_sess:${cookie}`);
    if (sessVal && checkAdminSession(sessVal, getClientIp(c))) {
      authenticated = true;
      adminActor = cookie; // session UUID — ties the action to this specific session
    }
  } else if (bearer) {
    // Bearer path: uses the same unified admin auth (shared KV counters)
    // so brute-force attempts across bearer/form/MCP paths aggregate.
    const bearerIp = getClientIp(c) ?? 'no-ip';
    const auth = await checkAdminAuth(bearer, bearerIp, c.env, 'dashboard');
    if (auth.ok) {
      authenticated = true;
      adminActor = 'bearer';
    } else if (auth.code === 'RATE_LIMITED') {
      return c.json(errorResponse('RATE_LIMITED', auth.message), 429);
    }
  }

  if (!authenticated) {
    if (bearer || c.req.header('content-type')?.includes('application/json')) {
      return c.json(errorResponse('UNAUTHORIZED', 'Unauthorized'), 401);
    }
    return c.redirect('/admin/login');
  }

  // Make the actor identity available to all downstream route handlers so they
  // can write a reviewed_by audit trail without re-reading the credential.
  c.set('admin_actor', adminActor);
  return next();
});

// ─── M-22: Origin-header CSRF defense-in-depth ───────────────────────────────
// SameSite=Strict is the primary CSRF defense. When ADMIN_URL is configured and
// an Origin header is present on a non-GET request, reject any origin that
// doesn't match. Skipped for requests without an Origin header (non-browser
// callers, server-to-server). Bearer-authenticated requests also bypass this
// because they are not susceptible to CSRF (no cookie involved).
admin.use('*', async (c, next) => {
  const origin = c.req.header('Origin');
  const adminUrl = c.env.ADMIN_URL;
  const bearer = c.req.header('Authorization');
  if (adminUrl && origin && c.req.method !== 'GET' && !bearer && origin !== adminUrl) {
    return c.json(errorResponse('FORBIDDEN', 'Request origin not allowed'), 403);
  }
  return next();
});

// ─── POST /login ──────────────────────────────────────────────────────────────

admin.post('/login', async (c) => {
  const loginIp = getClientIp(c);
  const body = await c.req.parseBody();
  const key = String(body['key'] ?? '');

  const auth = await checkAdminAuth(key, loginIp ?? 'no-ip', c.env, 'dashboard');
  if (!auth.ok) {
    const msg =
      auth.code === 'RATE_LIMITED'
        ? 'Too many failed attempts. Try again in 15 minutes.'
        : 'Invalid admin key. Try again.';
    return c.json(errorResponse('UNAUTHORIZED', msg), auth.code === 'RATE_LIMITED' ? 429 : 401);
  }

  // Generate a random session ID — the raw admin key is never stored in the cookie.
  // A UUID (122 bits) is the session handle; the actual credential stays server-side.
  // IP binding: store the login IP so subsequent requests can be validated against it.
  const sessionId = generateId();
  await c.env.SESSIONS.put(`admin_sess:${sessionId}`, JSON.stringify({ ip: loginIp }), {
    expirationTtl: 8 * 60 * 60, // 8 hours, matches cookie maxAge
  });

  setCookie(c, 'agent_guard_admin', sessionId, {
    httpOnly: true,
    secure: true,
    sameSite: 'Strict',
    path: '/admin',
    maxAge: 8 * 60 * 60,
  });

  return c.redirect('/admin/');
});

// ─── POST /logout ─────────────────────────────────────────────────────────────

admin.post('/logout', async (c) => {
  const sessionId = getCookie(c, 'agent_guard_admin');
  if (sessionId) {
    // Invalidate the KV session immediately — do not wait for TTL expiry.
    await c.env.SESSIONS.delete(`admin_sess:${sessionId}`);
  }
  deleteCookie(c, 'agent_guard_admin', { path: '/admin' });
  return c.redirect('/admin/login');
});

// ─── POST /pause/toggle ───────────────────────────────────────────────────────

admin.post('/pause/toggle', async (c) => {
  const row = await c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'global_pause'").first<{
    value: string;
  }>();
  const next = row?.value !== 'true';
  await setGlobalPause(c.env.DB, c.env.SESSIONS, next, c.get('admin_actor'));
  return c.json({
    ok: true,
    global_pause: next,
    message: next ? '⛔ All traffic paused globally.' : '✅ Shield re-activated. Traffic flowing.',
  });
});

// ─── POST /bans/:domain/ban ───────────────────────────────────────────────────

admin.post('/bans/:domain/ban', async (c) => {
  const domain = c.req.param('domain');
  await setSuggestedBanStatus(c.env.DB, domain, 'banned', c.get('admin_actor'));
  await c.env.SESSIONS.put('ban:' + domain, '1');
  return c.json({ ok: true, message: `Domain banned.` });
});

// ─── POST /bans/:domain/dismiss ───────────────────────────────────────────────

admin.post('/bans/:domain/dismiss', async (c) => {
  const domain = c.req.param('domain');
  await setSuggestedBanStatus(c.env.DB, domain, 'dismissed', c.get('admin_actor'));
  await c.env.SESSIONS.delete('ban:' + domain);
  return c.json({ ok: true, message: `Domain dismissed.` });
});

// ─── POST /keys/:keyId/revoke ─────────────────────────────────────────────────

admin.post('/keys/:keyId/revoke', async (c) => {
  const keyId = c.req.param('keyId');

  // Guard: key must exist in our records before revoking it.
  // Without this check, an admin (or compromised admin session) could mark
  // any arbitrary key_id as revoked with no valid incident.
  const exists = await c.env.DB.prepare("SELECT 1 FROM compromised_keys WHERE key_id = ? AND status = 'flagged'")
    .bind(keyId)
    .first();
  if (!exists) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found in compromised keys registry.'), 404);
  }

  await setCompromisedKeyStatus(c.env.DB, keyId, 'revoked', c.get('admin_actor'));
  return c.json({ ok: true, message: `Key ${keyId.slice(0, 12)}… revoked.` });
});

// ─── POST /keys/:keyId/clear ──────────────────────────────────────────────────

admin.post('/keys/:keyId/clear', async (c) => {
  const keyId = c.req.param('keyId');

  // Guard: key must exist in our records before clearing it.
  // Without this check, a compromised admin session could silently clear a
  // legitimately suspended key that was never flagged as a false positive.
  const exists = await c.env.DB.prepare(
    "SELECT 1 FROM compromised_keys WHERE key_id = ? AND status IN ('flagged', 'revoked')",
  )
    .bind(keyId)
    .first();
  if (!exists) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found in compromised keys registry.'), 404);
  }

  await setCompromisedKeyStatus(c.env.DB, keyId, 'cleared', c.get('admin_actor'));
  await setPausedKeyStatus(c.env.DB, keyId, 'cleared', c.get('admin_actor'));
  return c.json({ ok: true, message: `Key ${keyId.slice(0, 12)}… cleared and re-enabled.` });
});

// ─── POST /keys/:keyId/resume ─────────────────────────────────────────────────
// UI companion to the admin_resume_key MCP tool.
// Delegates to orchestrateKeyResume in src/lib/admin.ts.

admin.post('/keys/:keyId/resume', async (c) => {
  const rawKeyId = safeDecodeURIComponent(c.req.param('keyId'));
  if (rawKeyId === null) return c.json(errorResponse('INVALID_INPUT', 'Malformed path parameter'), 400);
  const keyId = rawKeyId;
  const request_id = c.get('request_id');

  const existing = await c.env.DB.prepare("SELECT 1 FROM paused_keys WHERE key_id = ? AND status = 'active'")
    .bind(keyId)
    .first();
  if (!existing) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found in active paused_keys.'), 404);
  }

  // Parity with the admin_resume_key MCP tool: a key flagged COMPROMISED (honeytoken)
  // must not be silently re-enabled. A human must clear the flag first. [SEC-2026-06-20]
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

  await orchestrateKeyResume(c.env, keyId, request_id);

  return c.json({
    ok: true,
    message: `Key ${keyId.slice(0, 12)}… resumed. Agent can make requests immediately.`,
  });
});

// ─── POST /keys/:keyId/dry-run ───────────────────────────────────────────────
// Toggles audit (dry run) mode for a key.
// The flag is cached in the KV session at audit_sess time. To propagate the change
// without forcing re-auth, the Sess-Bust helper patches the live session in-place
// via the key_sess:{keyId} secondary index written at handshake time.

admin.post('/keys/:keyId/dry-run', async (c) => {
  const request_id = c.get('request_id');
  const rawKeyId = safeDecodeURIComponent(c.req.param('keyId'));
  if (rawKeyId === null) return c.json(errorResponse('INVALID_INPUT', 'Malformed path parameter'), 400);
  const keyId = rawKeyId;
  let enabled: boolean;
  try {
    const body = await c.req.json<{ enabled: boolean }>();
    if (typeof body.enabled !== 'boolean')
      throw new SphyrError('INVALID_OPERATION', {
        field: 'enabled',
        expected: 'boolean',
        received: typeof body.enabled,
      });
    enabled = body.enabled;
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Body must be JSON with { "enabled": true|false }.'), 400);
  }

  const actor = c.get('admin_actor');
  await setKeyDryRun(c.env.DB, keyId, enabled, actor);

  // Sess-Bust (SESSION-03 site 6): fan-out patch ALL agent sessions for this key
  // so the change takes effect without forcing any agent to re-authenticate.
  // Non-fatal: KV outage must NOT roll back the committed D1 write.
  let sessBustCount = 0;
  try {
    const prefix = `key_sess:${keyId}:`;
    let cursor: string | undefined;
    const indexKeys: string[] = [];
    do {
      const result = await c.env.SESSIONS.list({ prefix, ...(cursor ? { cursor } : {}) });
      indexKeys.push(...result.keys.map((k: { name: string }) => k.name));
      if (result.list_complete) break;
      cursor = result.cursor;
    } while (true);

    for (const indexKey of indexKeys) {
      const sessToken = await c.env.SESSIONS.get(indexKey);
      if (!sessToken) continue;
      const rawSession = await c.env.SESSIONS.get(`sess:${sessToken}`);
      if (!rawSession) continue;
      try {
        const session = parseSession(rawSession);
        if (!session) continue;
        if (enabled) {
          session.dry_run = true;
        } else {
          delete session.dry_run;
        }
        const remainingSec = Math.max(
          1,
          parseInt(c.env.SESSION_TTL_SEC, 10) - Math.floor((Date.now() - session.created_at) / 1000),
        );
        await c.env.SESSIONS.put(`sess:${sessToken}`, JSON.stringify(session), { expirationTtl: remainingSec });
        sessBustCount++;
      } catch {
        // Non-fatal per-session failure — log and continue to remaining agents
        log.warn('admin.sess_bust_failed', {
          request_id,
          key_id: keyId.slice(0, 12),
          error: new SphyrError('ADMIN_SESS_BUST_FAILED', { caught: true, errName: 'KVError' }),
        });
      }
    }
  } catch {
    // Non-fatal: KV list unavailable — dry_run flag will take effect at next session renewal
    log.warn('admin.sess_bust_list_failed', {
      request_id,
      key_id: keyId.slice(0, 12),
      error: new SphyrError('ADMIN_SESS_BUST_LIST_FAILED', { caught: true }),
    });
  }

  return c.json({
    ok: true,
    message: `Dry run mode ${enabled ? 'enabled' : 'disabled'} for key ${keyId.slice(0, 12)}….`,
    dry_run: enabled,
    sess_bust: sessBustCount,
  });
});

// ─── POST /ip-allowlist ───────────────────────────────────────────────────────
// Saves admin IP allowlist to system_config. Each entry is validated with parseCIDR.
// Invalid entries are silently skipped; an empty body clears the allowlist (open access).

admin.post('/ip-allowlist', async (c) => {
  const form = await c.req.parseBody();
  const raw = String(form['ips'] ?? '');

  // Validate each entry — keep only parseable CIDRs/IPs, skip garbage
  const entries = raw
    .split(',')
    .map((e) => e.trim())
    .filter((e) => e && parseCIDR(e) !== null);

  const value = entries.join(',');
  await c.env.DB.prepare(
    "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', ?, ?, ?)",
  )
    .bind(value, c.get('admin_actor'), Date.now())
    .run();
  // Update KV cache immediately so the change propagates without waiting for TTL expiry.
  // Fail gracefully — D1 is the source of truth; a KV outage must not surface as a
  // save failure to the admin when the D1 write already succeeded.
  try {
    await c.env.SESSIONS.put('config:admin_allowed_ips', value, { expirationTtl: 60 });
  } catch {
    // KV unavailable — allowlist saved to D1; cache will repopulate on next read
  }

  return c.redirect('/admin');
});

// ─── GET /keys/:keyId/logs ────────────────────────────────────────────────────
// Returns the last 20 log events for a key as JSON. Used by the "View Logs"
// modal in the dashboard. Auth middleware runs first — unauthenticated
// requests are rejected before this handler is reached.

admin.get('/keys/:keyId/logs', async (c) => {
  const rawKeyId = safeDecodeURIComponent(c.req.param('keyId'));
  if (rawKeyId === null) return c.json(errorResponse('INVALID_INPUT', 'Malformed path parameter'), 400);
  const keyId = rawKeyId;
  const { results } = await c.env.DB.prepare(
    `SELECT outcome, risk_score, rationale, created_at, trace_id, sess_token_hash
       FROM request_logs
       WHERE key_id = ?
       ORDER BY created_at DESC
       LIMIT 20`,
  )
    .bind(keyId)
    .all<{
      outcome: string;
      risk_score: number;
      rationale: string | null;
      created_at: number;
      trace_id: string | null;
      sess_token_hash: string | null;
    }>();

  return c.json({
    key_prefix: `${keyId.slice(0, 16)}…`,
    logs: (results ?? []).map((r) => ({
      created_at: fmtDate(r.created_at),
      outcome: r.outcome,
      risk_score: r.risk_score,
      rationale: r.rationale ?? '—',
      trace_id: r.trace_id,
      sess_token_hash: r.sess_token_hash,
    })),
  });
});

// ─── POST /entropy-allowlist ─────────────────────────────────────────────────
// Updates the runtime entropy allow-list in system_config + immediate KV cache.

admin.post('/entropy-allowlist', async (c) => {
  let prefixes: string[];
  try {
    const body = await c.req.json<{ prefixes: string[] }>();
    if (!Array.isArray(body.prefixes))
      throw new SphyrError('INVALID_OPERATION', { field: 'prefixes', expected: 'array' });
    prefixes = body.prefixes;
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Body must be JSON with { "prefixes": string[] }.'), 400);
  }

  if (prefixes.length > 200) {
    return c.json(errorResponse('INVALID_INPUT', 'Maximum 200 entries allowed.'), 400);
  }
  for (const p of prefixes) {
    if (typeof p !== 'string' || p.length === 0 || p.length > 64) {
      return c.json(
        errorResponse('INVALID_INPUT', 'Each prefix must be a non-empty string of at most 64 characters.'),
        400,
      );
    }
  }

  const value = JSON.stringify(prefixes);
  const now = Date.now();
  const actor = c.get('admin_actor');

  await Promise.all([
    c.env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('entropy_allowlist', ?, ?, ?)",
    )
      .bind(value, actor, now)
      .run(),
    c.env.SESSIONS.put('config:entropy_allowlist', value, { expirationTtl: 300 }),
  ]);

  return c.json({ ok: true, prefixes, count: prefixes.length });
});

// ─── POST /allows/resolve (context-keyed, migration 0038) ───────────────────
// Resolves a hash-blind entropy suggestion (status only). Suggestions are
// advisory: resolving never creates a rule or touches the prefix allowlist —
// the operator authors the actual per-key allow rule via the entropy-rules API.

admin.post('/allows/resolve', async (c) => {
  let body: { domain_hash?: unknown; field?: unknown; param_name?: unknown; resolution?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  if (typeof body.domain_hash !== 'string' || !/^[0-9a-f]{64}$/.test(body.domain_hash))
    return c.json(errorResponse('INVALID_INPUT', 'domain_hash must be a 64-char lowercase hex hash'), 400);
  if (typeof body.param_name !== 'string' || body.param_name.length === 0 || body.param_name.length > 128)
    return c.json(errorResponse('INVALID_INPUT', 'param_name is required and must be ≤128 characters'), 400);
  const field = body.field === undefined ? 'query' : body.field;
  if (typeof field !== 'string' || field.length > 32)
    return c.json(errorResponse('INVALID_INPUT', 'field must be a string of ≤32 characters'), 400);
  if (body.resolution !== 'approved' && body.resolution !== 'dismissed')
    return c.json(errorResponse('INVALID_INPUT', "resolution must be 'approved' or 'dismissed'"), 400);

  const actor = c.get('admin_actor');
  const result = await setSuggestedAllowStatus(
    c.env.DB,
    { domain_hash: body.domain_hash, field, param_name: body.param_name },
    body.resolution,
    actor,
  );
  if (!result.success)
    return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
  return c.json({ ok: true });
});

export default admin;
