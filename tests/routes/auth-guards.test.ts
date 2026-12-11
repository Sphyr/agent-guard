// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Admin API auth-guard tests.
 * Covers: ATEST-01 (auth guards on all 5 admin route groups return 401 without bearer token).
 * Covers: (ADMIN_GUARD binding absence returns 503 on /api/admin/* paths).
 *
 * Pattern: one cheapest-representative GET per route group, sent with NO Authorization header.
 * The bearer middleware in src/routes/admin-api.ts (lines 45-51) rejects before any DB touch,
 * so no test data seeding is required — applySchema()/resetTestState() only.
 *
 *  pattern: imports admin-entry.ts default handler directly, strips ADMIN_GUARD from env,
 * and asserts 503. This exercises the M-20 equivalent middleware added without
 * requiring a separate cold-start vitest config.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import adminApiRouter from '../../src/routes/admin-api';
import adminEntry from '../../src/admin-entry';
import { applySchema, resetTestState } from '../helpers/db';
import type { Env } from '../../src/types';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

describe('auth guards — requests without bearer token return 401', () => {
  it('GET /customers without Authorization header returns 401 UNAUTHORIZED', async () => {
    const res = await adminApiRouter.fetch(new Request('http://localhost/customers'), env);
    expect(res.status).toBe(401);
    const data = (await res.json()) as { code: string; message: string };
    expect(data.code).toBe('UNAUTHORIZED');
    expect(typeof data.message).toBe('string');
    expect(data.message.length).toBeGreaterThan(0);
  });

  it('GET /threats/bans without Authorization header returns 401 UNAUTHORIZED', async () => {
    const res = await adminApiRouter.fetch(new Request('http://localhost/threats/bans'), env);
    expect(res.status).toBe(401);
    const data = (await res.json()) as { code: string; message: string };
    expect(data.code).toBe('UNAUTHORIZED');
    expect(typeof data.message).toBe('string');
    expect(data.message.length).toBeGreaterThan(0);
  });

  it('GET /forensics/events without Authorization header returns 401 UNAUTHORIZED', async () => {
    const res = await adminApiRouter.fetch(new Request('http://localhost/forensics/events'), env);
    expect(res.status).toBe(401);
    const data = (await res.json()) as { code: string; message: string };
    expect(data.code).toBe('UNAUTHORIZED');
    expect(typeof data.message).toBe('string');
    expect(data.message.length).toBeGreaterThan(0);
  });

  it('GET /allowlists/entropy without Authorization header returns 401 UNAUTHORIZED', async () => {
    const res = await adminApiRouter.fetch(new Request('http://localhost/allowlists/entropy'), env);
    expect(res.status).toBe(401);
    const data = (await res.json()) as { code: string; message: string };
    expect(data.code).toBe('UNAUTHORIZED');
    expect(typeof data.message).toBe('string');
    expect(data.message.length).toBeGreaterThan(0);
  });

  it('GET /settings/config without Authorization header returns 401 UNAUTHORIZED', async () => {
    const res = await adminApiRouter.fetch(new Request('http://localhost/settings/config'), env);
    expect(res.status).toBe(401);
    const data = (await res.json()) as { code: string; message: string };
    expect(data.code).toBe('UNAUTHORIZED');
    expect(typeof data.message).toBe('string');
    expect(data.message.length).toBeGreaterThan(0);
  });
});

// ─── ADMIN_GUARD binding absence check on /api/admin/* ─────────────────
// Tests the M-20 equivalent middleware added in admin-entry.ts.
// Uses the admin-entry default handler directly with ADMIN_GUARD stripped from env
// so the check fires without requiring a separate cold-start vitest config.
describe('ADMIN_GUARD missing returns 503 on /api/admin/*', () => {
  it('ADMIN_GUARD missing returns 503 on /api/admin/*', async () => {
    // Strip ADMIN_GUARD from env to simulate misconfigured deployment. The `_`-prefix
    // satisfies TS's own unused check; ESLint's no-unused-vars is not active on test files.
    const { ADMIN_GUARD: _removed, ...envWithoutGuard } = env as unknown as Env & Record<string, unknown>;
    const res = await adminEntry.fetch(
      new Request('http://localhost/api/admin/session', { method: 'GET' }),
      envWithoutGuard as unknown as Env,
    );
    expect(res.status).toBe(503);
    const body = (await res.json()) as { code: string };
    expect(body.code).toBe('SERVICE_UNAVAILABLE');
  });
});
