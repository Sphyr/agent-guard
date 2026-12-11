// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Legacy /admin cookie-scope regression test (B1-1 / W-D10).
 *
 * The legacy HTML admin (src/routes/admin.ts) sets the session cookie with
 * Path=/admin on both login and logout. The SPA admin API
 * (admin-session-cookie.test.ts) only covers Path=/api/admin, so the legacy
 * scope was untested. This drives adminRouter directly — the proven pattern in
 * admin.test.ts — because the admin-session-cookie.test.ts fixture mounts only
 * adminApiRouter and cannot reach the legacy router.
 *
 * Runs under the admin pool (vitest.admin.config.mts) — the file is registered
 * in that config's include array.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import adminRouter from '../../src/routes/admin';
import { applySchema, resetTestState } from '../helpers/db';

// The test ADMIN_KEY_ID is injected by vitest.admin.config.mts bindings.
const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';
const TEST_IP = '127.0.0.1';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

describe('legacy /admin cookie scope', () => {
  it('POST /login sets the session cookie scoped to Path=/admin', async () => {
    const res = await adminRouter.fetch(
      new Request('http://localhost/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': TEST_IP },
        body: `key=${encodeURIComponent(ADMIN_KEY_ID)}`,
      }),
      env,
    );
    // Successful login redirects to /admin/.
    expect(res.status).toBe(302);
    const setCookie = res.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('agent_guard_admin=');
    expect(setCookie).toContain('Path=/admin');
    expect(setCookie).toContain('HttpOnly');
  });

  it('POST /logout clears the cookie on the same Path=/admin scope', async () => {
    const res = await adminRouter.fetch(
      new Request('http://localhost/logout', {
        method: 'POST',
        headers: { 'CF-Connecting-IP': TEST_IP },
      }),
      env,
    );
    expect(res.status).toBe(302);
    const setCookie = res.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('agent_guard_admin=');
    expect(setCookie).toContain('Path=/admin');
    // A deletion sets Max-Age=0 (or an expiry in the past).
    expect(setCookie).toMatch(/Max-Age=0|Expires=/i);
  });
});
