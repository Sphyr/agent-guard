// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Admin SPA API router — thin index.
 *
 * Hono RPC router consumed by the SPA via `hono/client`.
 * Exports `AdminApiType` for type-only import by the SPA — no runtime dep.
 *
 * This file applies the bearer-session middleware (with /login bypass) and
 * mounts domain sub-routers. Each sub-router lives under src/routes/admin/ and
 * is responsible for one HTTP path group.
 *
 * Security model:
 *   - /login calls checkAdminAuth (per-IP + global rate limit, SHELL-02: RL_MAX=5)
 *   - All other routes require a valid HttpOnly cookie (agent_guard_admin) checked via checkAdminSession
 *   - Sessions stored in KV as admin_sess:{token} JSON with IP binding
 *   - Session TTL: 8 hours (enforced at the session-read layer)
 *   - H-09: migrated from Bearer token to HttpOnly cookie to mitigate XSS token theft
 */

import { Hono } from 'hono';
import type { Env } from '../types';
import { checkAdminSession } from '../lib/admin-auth';
import { getClientIp } from '../lib/client-ip';
import { errorResponse } from '../lib/errors';

import authRouter from './admin/auth';
import killSwitchRouter from './admin/kill-switch';
import overviewRouter from './admin/overview';
import triageRouter from './admin/triage';
import keysRouter from './admin/keys';
import customersRouter from './admin/customers';
import latencyRouter from './admin/latency';
import threatsRouter from './admin/threats';
import forensicsRouter from './admin/forensics';
import allowlistsRouter from './admin/allowlists';
import settingsRouter from './admin/settings';

const adminApi = new Hono<{ Bindings: Env; Variables: { sessionToken: string; request_id: string } }>();

// ─── Cookie middleware (all routes except /login and /logout) ────────────────
// H-09: replaced Bearer token with HttpOnly cookie (agent_guard_admin) to mitigate
// XSS token theft. Path-equality check (NOT endsWith) — endsWith allows /foo/login
// to bypass. Two literals because adminApiRouter is mounted at /api/admin in production
// (admin-entry.ts) but reached directly at / in tests (admin-api.test.ts and
// bearer-middleware-path.test.ts). c.req.path returns the FULL request path
// in Hono v4 regardless of subrouter mount, so we explicitly match both.
// See tests/routes/bearer-middleware-path.test.ts for the bearer middleware regression test.
// /logout is also bypassed so its own per-IP rate limit (OWASP ASVS V11.1.4)
// fires before any session lookup — matching the console logout pattern.
adminApi.use('*', async (c, next) => {
  const path = c.req.path;
  if (path === '/login' || path === '/api/admin/login' || path === '/logout' || path === '/api/admin/logout')
    return next();

  const cookieHeader = c.req.header('Cookie') ?? '';
  const match = cookieHeader.match(/(?:^|;\s*)agent_guard_admin=([^;]+)/);
  const token = match?.[1] ?? '';
  if (!token) {
    return c.json(errorResponse('UNAUTHORIZED', 'Admin session required'), 401);
  }

  const stored = await c.env.SESSIONS.get(`admin_sess:${token}`);
  if (!stored) {
    return c.json(errorResponse('UNAUTHORIZED', 'Admin session not found or expired'), 401);
  }

  const ip = getClientIp(c);
  // Distinguish null-IP sessions (no IP binding) from IP mismatch so operators
  // get an actionable error message instead of the misleading "Session IP mismatch".
  // We inline the two-step check here rather than changing checkAdminSession's signature.
  let sessionObj: { ip: string | null } | null = null;
  try {
    sessionObj = JSON.parse(stored) as { ip: string | null };
  } catch {
    return c.json(errorResponse('UNAUTHORIZED', 'Admin session corrupt. Please re-authenticate.'), 401);
  }
  if (sessionObj.ip === null) {
    return c.json(
      errorResponse('UNAUTHORIZED', 'Admin session invalid — session lacks IP binding. Please re-authenticate.'),
      401,
    );
  }
  if (!checkAdminSession(stored, ip)) {
    return c.json(errorResponse('UNAUTHORIZED', 'Session IP mismatch'), 401);
  }

  c.set('sessionToken', token);
  return next();
});

// ─── R2-M-03: CSRF defense-in-depth (Origin header check) ────────────────────
// SameSite=Strict on agent_guard_admin is the primary CSRF mitigation.
// When ADMIN_URL is set, non-GET requests with a mismatched Origin are rejected.
// Requests without an Origin header are allowed (server-to-server / programmatic).
adminApi.use('*', async (c, next) => {
  const path = c.req.path;
  if (path === '/login' || path === '/api/admin/login' || path === '/logout' || path === '/api/admin/logout')
    return next();
  const origin = c.req.header('Origin');
  const adminUrl = c.env.ADMIN_URL;
  if (adminUrl && origin && c.req.method !== 'GET' && origin !== adminUrl) {
    return c.json(errorResponse('FORBIDDEN', 'Request origin not allowed'), 403);
  }
  return next();
});

// ─── Mount sub-routers ────────────────────────────────────────────────────────
// Paths inside sub-routers are relative to the prefix below.

adminApi.route('/', authRouter); // /login, /logout, /shield-status
adminApi.route('/kill-switch', killSwitchRouter); // /kill-switch/*
adminApi.route('/overview', overviewRouter); // /overview/*
adminApi.route('/triage', triageRouter); // /triage/*
adminApi.route('/keys', keysRouter); // /keys/*
adminApi.route('/customers', customersRouter); // /customers/*
adminApi.route('/metrics/latency', latencyRouter); // /metrics/latency (GET)
adminApi.route('/threats', threatsRouter); // /threats/*
adminApi.route('/forensics', forensicsRouter); // /forensics/*
adminApi.route('/allowlists', allowlistsRouter); // /allowlists/*
adminApi.route('/settings', settingsRouter); // /settings/*

export type AdminApiType = typeof adminApi;
export default adminApi;
