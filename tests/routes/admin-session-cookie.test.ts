// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * H-09: Admin SPA auth migration — HttpOnly cookie session tests.
 *
 * Verifies that:
 *  1. POST /login sets Set-Cookie: agent_guard_admin=...; HttpOnly (not token in body)
 *  2. POST /login response body does NOT contain a `token` field
 *  3. GET /session with valid cookie → 200 { ok: true }
 *  4. GET /session with no cookie → 401
 *  5. POST /logout clears the cookie (Max-Age=0)
 *
 * Uses the adminApiRouter directly (test-mount at /).
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import adminApiRouter from '../../src/routes/admin-api';
import { applySchema, resetTestState } from '../helpers/db';
import { TEST_IP } from '../helpers/fixtures';

const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

// ─── Helper ───────────────────────────────────────────────────────────────────

async function loginAndGetCookie(): Promise<string> {
  const res = await adminApiRouter.fetch(
    new Request('http://localhost/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': TEST_IP },
      body: JSON.stringify({ key: ADMIN_KEY_ID }),
    }),
    env,
  );
  expect(res.status).toBe(200);
  const setCookie = res.headers.get('Set-Cookie') ?? '';
  const match = setCookie.match(/agent_guard_admin=([^;]+)/);
  expect(match).not.toBeNull();
  return `agent_guard_admin=${match![1]}`;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('Admin session cookie [@security]', () => {
  // 1. Login sets HttpOnly cookie
  it('POST /login sets Set-Cookie with agent_guard_admin and HttpOnly flag', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': TEST_IP },
        body: JSON.stringify({ key: ADMIN_KEY_ID }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    const setCookie = res.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('agent_guard_admin=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Strict');
    expect(setCookie).toContain('Path=/api/admin');
  });

  // 2. Login response body does NOT contain token
  it('POST /login response body does not contain a token field', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': TEST_IP },
        body: JSON.stringify({ key: ADMIN_KEY_ID }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.token).toBeUndefined();
    expect(body.ok).toBe(true);
  });

  // 3. GET /session with valid cookie returns 200
  it('GET /session with valid cookie returns 200 { ok: true }', async () => {
    const cookie = await loginAndGetCookie();
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/session', {
        method: 'GET',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean };
    expect(body.ok).toBe(true);
  });

  // 4. GET /session with no cookie returns 401
  it('GET /session with no cookie returns 401', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/session', { method: 'GET' }),
      env,
    );
    expect(res.status).toBe(401);
    const body = (await res.json()) as { code: string };
    expect(body.code).toBe('UNAUTHORIZED');
  });

  // 5. POST /logout clears the cookie (Max-Age=0)
  it('POST /logout response sets Max-Age=0 on agent_guard_admin cookie', async () => {
    const cookie = await loginAndGetCookie();
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/logout', {
        method: 'POST',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const setCookie = res.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('agent_guard_admin=');
    expect(setCookie).toContain('Max-Age=0');
  });

  // 5b. POST /logout clears the cookie with Path=/api/admin matching the set scope
  it('POST /logout clears the cookie with Path=/api/admin matching the set scope', async () => {
    const cookie = await loginAndGetCookie();
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/logout', {
        method: 'POST',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const setCookie = res.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('Max-Age=0');
    expect(setCookie).toContain('Path=/api/admin');
  });

  //  regression: GET /session does not leak admin IP
  it('GET /session does not leak admin IP', async () => {
    const cookie = await loginAndGetCookie();
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/session', {
        method: 'GET',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect('ip' in body).toBe(false);
  });

  // 6. Session check fails after logout (KV entry deleted)
  it('GET /session returns 401 after logout', async () => {
    const cookie = await loginAndGetCookie();

    // Logout
    const logoutRes = await adminApiRouter.fetch(
      new Request('http://localhost/logout', {
        method: 'POST',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(logoutRes.status).toBe(200);

    // Session should now be gone from KV
    const sessionRes = await adminApiRouter.fetch(
      new Request('http://localhost/session', {
        method: 'GET',
        headers: { Cookie: cookie, 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(sessionRes.status).toBe(401);
  });
});
