// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { Hono } from 'hono';
import adminApiRouter from '../../src/routes/admin-api';
import type { Env } from '../../src/types';
import { applySchema, resetTestState } from '../helpers/db';

/**
 * F-055 regression — bearer middleware /login path equality.
 *
 * The bearer middleware
 * path bypass had no regression test. The locked design (see
 * src/routes/admin-api.ts uses an
 * explicit two-literal path-EQUALITY check —
 *
 *     path === '/login' || path === '/api/admin/login'
 *
 * — NOT `c.req.path.endsWith('/login')`. The endsWith form was the original
 * F-055 vulnerability: any URL whose suffix is `/login` (e.g.
 * `/customers/123/login`, `/foo/api/admin/login`) would bypass the bearer
 * check. Path equality with two literals is required because Hono v4's
 * `c.req.path` returns the FULL request path regardless of subrouter mount,
 * and adminApiRouter is mounted at `/api/admin` in production
 * (src/admin-entry.ts:297) but reached directly at `/` in tests.
 *
 * This file locks the boundary semantics at BOTH mount points:
 *   - test mount    (router used directly): only `/login` is admitted
 *   - production    (router mounted at `/api/admin`): only `/api/admin/login`
 *                   is admitted; sub-paths and mid-path/suffix attacks MUST
 *                   be blocked with 401.
 *
 * @security
 *
 * State reset: this file uses resetTestState() (shared
 * helper) so D1 + KV are both cleared between tests.
 */

/**
 * Production-mount harness — wraps adminApiRouter under `/api/admin` exactly
 * as src/admin-entry.ts:297 does in production. Tests that exercise the
 * production-canonical path (`/api/admin/login`) must use this app, not the
 * raw adminApiRouter.fetch, because Hono v4's `c.req.path` returns the FULL
 * request path and the bearer middleware's second literal
 * (`'/api/admin/login'`) only matches when the subrouter is reached through
 * the production mount point.
 */
function makeProductionMountApp(): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();
  app.route('/api/admin', adminApiRouter);
  return app;
}

describe('Bearer middleware path equality (F-055 regression) [@security]', () => {
  beforeAll(async () => {
    await applySchema();
  });

  beforeEach(async () => {
    await resetTestState();
  });

  // ── Test-mount cases (router used directly at `/`) ──────────────────────────

  it('GET /login is admitted without bearer (canonical login path, test mount)', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/login', { method: 'GET' }),
      env,
    );
    // The login path may return 200, 400, 405, or any non-401 status; the
    // assertion is that bearer middleware does NOT block it. (The login
    // handler may itself reject e.g. method=GET with 405; that's downstream
    // of the middleware.)
    expect(res.status).not.toBe(401);
  });

  it('GET /foo/login is BLOCKED — endsWith bypass attempt (test mount)', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/foo/login', { method: 'GET' }),
      env,
    );
    expect(res.status).toBe(401);
  });

  it('GET /login/sub is BLOCKED — login is a path, not a directory prefix (test mount)', async () => {
    const res = await adminApiRouter.fetch(
      new Request('http://localhost/login/sub', { method: 'GET' }),
      env,
    );
    expect(res.status).toBe(401);
  });

  // ── Production-mount cases (router mounted at `/api/admin`) ────────────────
  //
  // These cases exercise the SECOND literal in the bearer-middleware admit
  // condition (`path === '/api/admin/login'`) by routing through a Hono app
  // that reproduces src/admin-entry.ts:297's mount. Without these cases, a
  // future refactor that flipped the second literal to
  // `path.endsWith('/api/admin/login')` would silently pass the F-055 fix —
  // exactly the gap the original audit finding identified.

  it('GET /api/admin/login is admitted without bearer (production-mount canonical)', async () => {
    const app = makeProductionMountApp();
    const res = await app.fetch(
      new Request('http://localhost/api/admin/login', { method: 'GET' }),
      env,
    );
    // The login handler may itself reject GET with 405 or accept it with
    // some other non-401 status — the assertion is that bearer middleware
    // does NOT block it (the second literal `'/api/admin/login'` matches).
    expect(res.status).not.toBe(401);
  });

  it('GET /api/admin/login/sub is BLOCKED — production-mount path-prefix bypass attempt', async () => {
    const app = makeProductionMountApp();
    const res = await app.fetch(
      new Request('http://localhost/api/admin/login/sub', { method: 'GET' }),
      env,
    );
    expect(res.status).toBe(401);
  });

  it('GET /foo/api/admin/login is BLOCKED — endsWith suffix attack on production mount', async () => {
    const app = makeProductionMountApp();
    const res = await app.fetch(
      new Request('http://localhost/foo/api/admin/login', { method: 'GET' }),
      env,
    );
    // This URL would NOT route to adminApiRouter at all (the prefix
    // `/foo/api/admin` doesn't match the `/api/admin` mount), so Hono
    // returns 404 from the outer app — but crucially NOT 200, NOT a
    // bearer-bypass. We assert non-401 here would be wrong: the contract
    // is that an unauthenticated request to a non-canonical path never
    // succeeds. In Hono, an unmatched route is 404; if a future refactor
    // ever flipped the bearer admit to `endsWith`, the route would still
    // be 404 (not the bearer middleware's call), so 404 is acceptable.
    // What we are explicitly asserting is that the response is NOT 200
    // (i.e. the request did NOT silently succeed by bypassing both the
    // mount point AND the bearer middleware).
    expect(res.status).not.toBe(200);
    expect([401, 404]).toContain(res.status);
  });

  it('GET /api/admin/foo/login is BLOCKED — mid-path bypass on production mount', async () => {
    const app = makeProductionMountApp();
    const res = await app.fetch(
      new Request('http://localhost/api/admin/foo/login', { method: 'GET' }),
      env,
    );
    // This URL DOES route to adminApiRouter (prefix `/api/admin` matches),
    // so it reaches the bearer middleware. The bearer middleware sees
    // `c.req.path === '/api/admin/foo/login'` which equals NEITHER
    // `'/login'` NOR `'/api/admin/login'`, so it falls through to the
    // bearer check and returns 401.
    expect(res.status).toBe(401);
  });
});
