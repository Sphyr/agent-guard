// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * F-12: OAuth state CSRF cookie binding (RFC 6749 §10.12 + OAuth BCP §4.7).
 *
 * Verifies the double-submit cookie pattern:
 *   - The OAuth `state` parameter is paired with an HttpOnly cookie nonce
 *     (`sphyr_oauth_csrf`) stored in KV as `${nonce}:${routingFlag}`.
 *   - The callback validates `cookieNonce === storedNonce` (constant-time)
 *     before accepting the OAuth code.
 *   - The CSRF cookie is single-use and cleared on every callback exit path.
 *
 * Test cases:
 *   1. Missing CSRF cookie → 400 (missing state also → 400)
 *   2. Wrong nonce in cookie → 400 + console/auth.csrf_mismatch log event
 *   3. CSRF cookie cleared after successful login
 *   4. CSRF cookie cleared after nonce mismatch (error path)
 *   5. CSRF cookie cleared on redirect-type error paths
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import consoleRouter from '../../src/routes/console';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fetchMock } from '../helpers/fetch-mock';
import { mockGithubSuccess } from '../helpers/github-mocks';
import log from '../../src/lib/log';
import { fixtureNowMs } from '../helpers/clock';

// ─── Shared schema / lifecycle (mirrors tests/routes/console.test.ts) ────────

async function applyConsoleMigration(): Promise<void> {
  const stmts = [
    `CREATE TABLE IF NOT EXISTS console_keys (
       key_id      TEXT PRIMARY KEY,
       user_id     TEXT NOT NULL REFERENCES users(id),
       name        TEXT NOT NULL,
       hmac_secret TEXT NOT NULL DEFAULT '',
       created_at  INTEGER NOT NULL,
       revoked_at  INTEGER,
       revoked_by  TEXT
     )`,
    `CREATE INDEX IF NOT EXISTS idx_console_keys_user ON console_keys(user_id, created_at)`,
  ];
  for (const sql of stmts) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      // Ignore "duplicate column name" and "already exists" — idempotent on re-runs.
    }
  }
}

beforeAll(async () => {
  await applySchema();
  await applyConsoleMigration();
});

beforeEach(async () => {
  await env.DB.prepare('DELETE FROM console_keys').run();
  await resetTestState();
  const prefixes = ['console:oauth_state:', 'console:session:', 'console:user_session_ptr:'];
  for (const prefix of prefixes) {
    const result = await env.SESSIONS.list({ prefix });
    await Promise.all(result.keys.map((k: { name: string }) => env.SESSIONS.delete(k.name)));
  }
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
  fetchMock.deactivate();
});

// ─── Seed helpers (private to this file — keeps console.test.ts unchanged) ──

const REAL_NONCE = 'cookie-nonce-7f3a';
const WRONG_NONCE = 'attacker-nonce-1234';

async function seedConsoleUser(userId: string, githubId: number, githubLogin: string): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR IGNORE INTO users (id, stripe_id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, NULL, ?, ?, 'active', 'free', ?, ?)`,
    ).bind(userId, githubId, githubLogin, now, now),
    env.DB.prepare(`INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      userId,
      now,
    ),
  ]);
}

async function seedOauthState(state: string, nonce: string, routingFlag = '1'): Promise<void> {
  await env.SESSIONS.put(`console:oauth_state:${state}`, `${nonce}:${routingFlag}`, { expirationTtl: 600 });
}

/**
 * Extract the Set-Cookie values from a Response. Falls back to a single
 * Headers#get() call when getSetCookie is not available.
 */
function getSetCookies(res: Response): string[] {
  const h: unknown = res.headers;
  if (typeof (h as { getSetCookie?: () => string[] }).getSetCookie === 'function') {
    return (h as { getSetCookie: () => string[] }).getSetCookie();
  }
  const all = res.headers.get('Set-Cookie');
  return all ? [all] : [];
}

function hasClearedCsrfCookie(res: Response): boolean {
  return getSetCookies(res).some((c) => c.startsWith('sphyr_oauth_csrf=') && /Max-Age=0/i.test(c));
}

// ─── Test 1 — Missing CSRF cookie / missing state ────────────────────────────

describe('missing CSRF cookie or state → 400 [@security]', () => {
  it('returns 400 INVALID_STATE when state is in KV but CSRF cookie is absent', async () => {
    const state = 'state-test-1-no-cookie';
    await seedOauthState(state, REAL_NONCE);

    const res = await consoleRouter.fetch(
      new Request(`http://localhost/auth/callback?code=validcode&state=${state}`),
      env,
    );

    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_STATE');
    // KV state must NOT be consumed when the cookie is missing — the request
    // failed shape-validation before the single-use KV read.
    const stored = await env.SESSIONS.get(`console:oauth_state:${state}`);
    expect(stored).not.toBeNull();
  });

  it('returns 400 INVALID_INPUT when state query parameter is absent', async () => {
    const res = await consoleRouter.fetch(
      new Request('http://localhost/auth/callback?code=validcode', {
        headers: { Cookie: `sphyr_oauth_csrf=${REAL_NONCE}` },
      }),
      env,
    );
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_INPUT');
  });
});

// ─── Test 2 — Wrong nonce in cookie → 400 + log event ────────────────────────

describe('wrong CSRF nonce → 400 INVALID_STATE + csrf_mismatch log [@security]', () => {
  it('rejects callback with mismatched cookie nonce and emits console/auth.csrf_mismatch', async () => {
    const state = 'state-test-2-mismatch';
    await seedOauthState(state, REAL_NONCE);

    const warnSpy = vi.spyOn(log, 'warn');

    const res = await consoleRouter.fetch(
      new Request(`http://localhost/auth/callback?code=validcode&state=${state}`, {
        headers: { Cookie: `sphyr_oauth_csrf=${WRONG_NONCE}` },
      }),
      env,
    );

    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_STATE');

    // KV state must be consumed (single-use): after a mismatch the same (state, code)
    // pair cannot be retried by an attacker who later phishes the user's cookie.
    const stored = await env.SESSIONS.get(`console:oauth_state:${state}`);
    expect(stored).toBeNull();

    // Log event emitted for forensics — attribute names must match production code.
    const events = warnSpy.mock.calls.map(([event]) => event);
    expect(events).toContain('console/auth.csrf_mismatch');

    warnSpy.mockRestore();
  });
});

// ─── Test 3 — Successful login clears the CSRF cookie ────────────────────────

describe('success path clears sphyr_oauth_csrf cookie [@security]', () => {
  it('Set-Cookie includes both console_session and an expired sphyr_oauth_csrf', async () => {
    await seedConsoleUser('user_f12_success', 91201, 'f12successuser');
    const state = 'state-test-3-success';
    await seedOauthState(state, REAL_NONCE);
    mockGithubSuccess(91201, 'f12successuser', 'f12_success');

    const res = await consoleRouter.fetch(
      new Request(`http://localhost/auth/callback?code=validcode&state=${state}`, {
        headers: { Cookie: `sphyr_oauth_csrf=${REAL_NONCE}` },
      }),
      env,
    );

    expect(res.status).toBe(302);
    const cookies = getSetCookies(res);
    expect(cookies.some((c) => c.startsWith('console_session='))).toBe(true);
    expect(hasClearedCsrfCookie(res)).toBe(true);
  });
});

// ─── Test 4 — Nonce mismatch error path also clears the cookie ───────────────

describe('nonce-mismatch error path clears sphyr_oauth_csrf cookie [@security]', () => {
  it('Set-Cookie on 400 mismatch response includes an expired sphyr_oauth_csrf', async () => {
    const state = 'state-test-4-mismatch-clear';
    await seedOauthState(state, REAL_NONCE);

    const res = await consoleRouter.fetch(
      new Request(`http://localhost/auth/callback?code=validcode&state=${state}`, {
        headers: { Cookie: `sphyr_oauth_csrf=${WRONG_NONCE}` },
      }),
      env,
    );

    expect(res.status).toBe(400);
    expect(hasClearedCsrfCookie(res)).toBe(true);
  });
});

// ─── Test 5 — Redirect-type error paths clear the cookie ─────────────────────

describe('redirect-type error paths clear sphyr_oauth_csrf cookie [@security]', () => {
  it('GitHub token-exchange 5xx → 302 to /login?error=github_failed with cleared cookie', async () => {
    const state = 'state-test-5-redirect-error';
    await seedOauthState(state, REAL_NONCE);

    // Token-exchange returns 5xx — callback redirects to error page, not 200.
    fetchMock
      .get('https://github.com')
      .intercept({ path: '/login/oauth/access_token', method: 'POST' })
      .reply(500, JSON.stringify({ error: 'server_error' }), {
        headers: { 'Content-Type': 'application/json' },
      });

    const res = await consoleRouter.fetch(
      new Request(`http://localhost/auth/callback?code=validcode&state=${state}`, {
        headers: { Cookie: `sphyr_oauth_csrf=${REAL_NONCE}` },
      }),
      env,
    );

    expect(res.status).toBe(302);
    expect(res.headers.get('Location') ?? '').toContain('login?error=github_failed');
    expect(hasClearedCsrfCookie(res)).toBe(true);
  });
});
