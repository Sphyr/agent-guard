// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { checkAdminAuth } from '../../lib/admin-auth';
import { getClientIp } from '../../lib/client-ip';
import { checkWindowRateLimit } from '../../lib/rate-limit';
import { errorResponse } from '../../lib/errors';
import { generateId } from '../../lib/crypto';

const SESSION_TTL = 60 * 60 * 8; // 8 hours in seconds

const authRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string; request_id: string } }>();

// ─── POST /login ──────────────────────────────────────────────────────────────
authRouter.post('/login', async (c) => {
  let body: { key?: string };
  try {
    body = await c.req.json<{ key?: string }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }

  const key = body.key ?? '';
  const ip = getClientIp(c);

  // M-01: null IP → null-IP session → silent auth failure on every subsequent request.
  // Return 503 so the operator gets a clear diagnostic instead of a phantom "logged in" state.
  if (!ip) {
    return c.json(errorResponse('SERVICE_UNAVAILABLE', 'Admin auth unavailable: client IP not resolvable'), 503);
  }

  const auth = await checkAdminAuth(key, ip, c.env, 'dashboard', c.get('request_id'));
  if (!auth.ok) {
    if (auth.code === 'RATE_LIMITED') {
      return c.json(errorResponse('RATE_LIMITED', auth.message), 429);
    }
    return c.json(errorResponse('UNAUTHORIZED', 'Invalid admin key'), 401);
  }

  // Issue a new session token — UUID v4, stored in KV with IP binding.
  // ip is guaranteed non-null here — the null guard above returned 503 if absent.
  const token = generateId();
  const sessionValue = JSON.stringify({ ip });
  await c.env.SESSIONS.put(`admin_sess:${token}`, sessionValue, {
    expirationTtl: SESSION_TTL,
  });

  // Set HttpOnly cookie — JS cannot read it, mitigating XSS token theft (H-09).
  // SameSite=Strict: no cross-site submission. Max-Age matches SESSION_TTL (8h).
  c.header(
    'Set-Cookie',
    `agent_guard_admin=${token}; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL}; Path=/api/admin`,
  );
  return c.json({ ok: true });
});

// ─── POST /logout ─────────────────────────────────────────────────────────────
// Note: the cookie middleware is bypassed for /logout so the per-IP rate limit
// fires before any session lookup (OWASP ASVS V11.1.4). We read the session
// token directly from the Cookie header here instead of relying on the
// middleware-set sessionToken variable.
authRouter.post('/logout', async (c) => {
  // CSRF defense-in-depth: ADMIN_URL middleware exempts /logout, so check Origin here.
  // SameSite=Strict is the primary protection; this is defense-in-depth.
  // Allow requests with no Origin (server-to-server / programmatic calls).
  const origin = c.req.header('Origin');
  const adminUrl = c.env.ADMIN_URL;
  if (adminUrl && origin && origin !== adminUrl) {
    return c.json(errorResponse('FORBIDDEN', 'Request origin not allowed'), 403);
  }
  const ip = getClientIp(c) ?? 'logout_no_ip';
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `admin:logout:${ip}`,
    60,
    20,
    c.get('request_id') as string | undefined,
    true, // failClosed already present — no change needed
  );
  if (!rl.allowed) return c.json({ error: 'rate_limited' }, 429);
  // Extract token directly from cookie header (middleware is bypassed for this route).
  const cookieHeader = c.req.header('Cookie') ?? '';
  const match = cookieHeader.match(/(?:^|;\s*)agent_guard_admin=([^;]+)/);
  const token = match?.[1] ?? '';
  if (token) {
    await c.env.SESSIONS.delete(`admin_sess:${token}`);
  }
  // Clear the cookie regardless of whether a session token was found.
  c.header('Set-Cookie', 'agent_guard_admin=; HttpOnly; Secure; SameSite=Strict; Max-Age=0; Path=/api/admin');
  return c.json({ ok: true });
});

// ─── GET /session ─────────────────────────────────────────────────────────────
// Lightweight auth-check used by the SPA on load to decide login vs dashboard.
// The cookie middleware already validated the session token before this runs.
// ip field removed — no legitimate client use; eliminates XSS IP leak vector.
authRouter.get('/session', async (_c) => {
  return _c.json({ ok: true });
});

// ─── GET /shield-status ───────────────────────────────────────────────────────
authRouter.get('/shield-status', async (c) => {
  // Run three D1 queries in parallel for minimal latency
  const [pauseRow, bansRow, keysRow] = await Promise.all([
    c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'global_pause'").first<{ value: string }>(),
    c.env.DB.prepare("SELECT COUNT(*) as cnt FROM suggested_bans WHERE status = 'pending'").first<{ cnt: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) as cnt FROM compromised_keys WHERE status = 'flagged'").first<{ cnt: number }>(),
  ]);

  const paused = pauseRow?.value === 'true';
  const pendingTriageCount = (bansRow?.cnt ?? 0) + (keysRow?.cnt ?? 0);

  return c.json({ paused, pendingTriageCount });
});

export default authRouter;
