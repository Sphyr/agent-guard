// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { MiddlewareHandler } from 'hono';
import type { Env } from '../types';
import { CONSOLE_IDLE_TIMEOUT_MS, CONSOLE_ABSOLUTE_CAP_MS, CONSOLE_SESSION_REFRESH_THROTTLE_MS } from './constants';

export interface ConsoleSession {
  user_id: string;
  github_id: number;
  github_login: string;
  // SEC-2026-0630-02: epoch-ms timestamps for idle + absolute session expiry.
  // created_at is fixed at login (absolute cap); last_seen advances on activity (idle).
  created_at: number;
  last_seen: number;
}

// KV TTL for a console session record: the idle window (rolling refresh resets it).
// The absolute cap is enforced in code via created_at, not by this TTL.
export const CONSOLE_SESSION_TTL_SEC = Math.floor(CONSOLE_IDLE_TIMEOUT_MS / 1000);

/** Best-effort deletion of a console session and its user→session pointer (parity with logout). */
async function deleteConsoleSession(env: Env, sessionId: string, userId: string): Promise<void> {
  await Promise.all([
    env.SESSIONS.delete(`console:session:${sessionId}`),
    env.SESSIONS.delete(`console:user_session_ptr:${userId}`),
  ]).catch(() => {
    /* best-effort — the records also TTL out on their own */
  });
}

/** Parse a named cookie from a Cookie header string. */
export function parseCookie(header: string, name: string): string | null {
  const match = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? (match[1] ?? null) : null;
}

/** Build Set-Cookie header value for console session. SameSite=Lax (same-origin SPA+API at console.sphyr.io). */
export function buildSessionCookie(sessionId: string): string {
  return `console_session=${sessionId}; HttpOnly; Secure; SameSite=Lax; Max-Age=604800; Path=/v1/console`;
}

/** Build Set-Cookie header that clears the console session cookie. */
export function clearSessionCookie(): string {
  return `console_session=; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Path=/v1/console`;
}

/**
 * Middleware: validates console_session cookie against KV.
 * Sets c.set('console_user', session) on success.
 * Returns 401 JSON on missing/expired session.
 */
export const consoleSessionMiddleware: MiddlewareHandler<{
  Bindings: Env;
  Variables: { console_user: ConsoleSession };
}> = async (c, next) => {
  const cookieHeader = c.req.header('Cookie') ?? '';
  const sessionId = parseCookie(cookieHeader, 'console_session');
  if (!sessionId) {
    return c.json({ code: 'UNAUTHENTICATED', message: 'Missing session cookie' }, 401);
  }

  const raw = await c.env.SESSIONS.get(`console:session:${sessionId}`);
  if (!raw) {
    return c.json({ code: 'SESSION_EXPIRED', message: 'Session expired or invalid' }, 401);
  }

  let session: ConsoleSession;
  try {
    session = JSON.parse(raw) as ConsoleSession;
    if (!session.user_id || typeof session.user_id !== 'string') {
      return c.json({ code: 'SESSION_EXPIRED', message: 'Invalid session data' }, 401);
    }
  } catch {
    return c.json({ code: 'SESSION_EXPIRED', message: 'Invalid session data' }, 401);
  }

  // ── SEC-2026-0630-02: idle + absolute session expiry ────────────────────────
  const now = Date.now();
  // Sessions minted before this change lack timestamps → force a clean re-auth.
  if (typeof session.created_at !== 'number' || typeof session.last_seen !== 'number') {
    await deleteConsoleSession(c.env, sessionId, session.user_id);
    return c.json({ code: 'SESSION_EXPIRED', message: 'Session expired' }, 401);
  }
  // Absolute cap (bounds a stolen cookie) OR idle timeout (inactivity logout).
  if (now - session.created_at > CONSOLE_ABSOLUTE_CAP_MS || now - session.last_seen > CONSOLE_IDLE_TIMEOUT_MS) {
    await deleteConsoleSession(c.env, sessionId, session.user_id);
    return c.json({ code: 'SESSION_EXPIRED', message: 'Session expired' }, 401);
  }
  // Rolling refresh (throttled): advance last_seen, PRESERVE created_at so the
  // absolute cap still fires. Re-put with the idle-window TTL so KV auto-evicts idle sessions.
  if (now - session.last_seen > CONSOLE_SESSION_REFRESH_THROTTLE_MS) {
    session = { ...session, last_seen: now };
    await c.env.SESSIONS.put(`console:session:${sessionId}`, JSON.stringify(session), {
      expirationTtl: CONSOLE_SESSION_TTL_SEC,
    });
  }

  c.set('console_user', session);
  return next();
};
