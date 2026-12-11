// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Admin keys route tests — product-toggle integration.
 *
 * Bootstrap mirrors tests/routes/admin-api.test.ts (vitest imports, env,
 * adminApiRouter, applySchema/resetTestState lifecycle, ADMIN_KEY_ID constant,
 * loginAndGetCookie helper).
 */

import { describe, it, beforeAll, beforeEach, expect } from 'vitest';
import { env } from 'cloudflare:test';
import adminApiRouter from '../../../src/routes/admin-api';
import { applySchema, resetTestState, seedKey } from '../../helpers/db';
import { fixtureNowMs } from '../../helpers/clock';

// The test ADMIN_KEY_ID is injected by vitest.config.mts bindings.
const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';
const TEST_KEY_ID = 'key_test_abc123';
// Per-agent identifier for per-agent key_sess index writes.
const TEST_AGENT_ID = 'test-agent-01';

// ─── Suite lifecycle ──────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function loginAndGetCookie(): Promise<string> {
  const res = await adminApiRouter.fetch(
    new Request('http://localhost/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '127.0.0.1' },
      body: JSON.stringify({ key: ADMIN_KEY_ID }),
    }),
    env,
  );
  const setCookie = res.headers.get('Set-Cookie') ?? '';
  const cookieMatch = setCookie.match(/agent_guard_admin=([^;]+)/);
  return cookieMatch?.[1] ?? '';
}

async function patchProducts(keyId: string, product: string, enabled: boolean, cookie: string): Promise<Response> {
  return adminApiRouter.fetch(
    new Request(`http://localhost/keys/${keyId}/products`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: `agent_guard_admin=${cookie}`,
        'CF-Connecting-IP': '127.0.0.1',
      },
      body: JSON.stringify({ product, enabled }),
    }),
    env,
  );
}

async function getProductsEnabled(keyId: string): Promise<string | null> {
  const row = await env.DB.prepare('SELECT products_enabled FROM key_flags WHERE key_id = ?')
    .bind(keyId)
    .first<{ products_enabled: string | null }>();
  return row?.products_enabled ?? null;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('PATCH /api/admin/keys/:key_id/products', () => {
  it('enables a product (adds to products_enabled)', async () => {
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway', updated_by: 'test' });
    const cookie = await loginAndGetCookie();

    const res = await patchProducts(TEST_KEY_ID, 'trace', true, cookie);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });

    const stored = await getProductsEnabled(TEST_KEY_ID);
    expect(stored).toBe('gateway,trace');
  });

  it('disables a product (removes from products_enabled)', async () => {
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway,trace', updated_by: 'test' });
    const cookie = await loginAndGetCookie();

    const res = await patchProducts(TEST_KEY_ID, 'trace', false, cookie);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });

    const stored = await getProductsEnabled(TEST_KEY_ID);
    expect(stored).toBe('gateway');
  });

  it('is idempotent — enabling an already-enabled product is a no-op', async () => {
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway,trace', updated_by: 'test' });
    const cookie = await loginAndGetCookie();

    const res = await patchProducts(TEST_KEY_ID, 'trace', true, cookie);
    expect(res.status).toBe(200);

    // Exact equality — NOT substring — catches 'gateway,trace,trace' dedup regression
    const stored = await getProductsEnabled(TEST_KEY_ID);
    expect(stored).toBe('gateway,trace');
  });

  it('writes admin_audit_log row with action_type product_toggle', async () => {
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway', updated_by: 'test' });
    const cookie = await loginAndGetCookie();

    await patchProducts(TEST_KEY_ID, 'trace', true, cookie);

    const row = await env.DB.prepare(
      'SELECT action_type, target_id, payload FROM admin_audit_log WHERE target_id = ? ORDER BY id DESC LIMIT 1',
    )
      .bind(TEST_KEY_ID)
      .first<{ action_type: string; target_id: string; payload: string }>();

    expect(row?.action_type).toBe('product_toggle');
    expect(row?.target_id).toBe(TEST_KEY_ID);
    const payload = JSON.parse(row?.payload ?? '{}') as { product: string; enabled: boolean; products_enabled: string };
    expect(payload.product).toBe('trace');
    expect(payload.enabled).toBe(true);
    expect(payload.products_enabled).toBe('gateway,trace');
  });

  it('attempts KV session-bust after D1 write (non-fatal)', async () => {
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway', updated_by: 'test' });
    const cookie = await loginAndGetCookie();

    // Pre-seed a KV session for the key using the per-agent secondary index format:
    // key_sess:${keyId}:${agentId} -> sessToken, sess:${sessToken} -> SessionData JSON
    const sessToken = 'test-sess-token-108';
    const sessionData = {
      key_id: TEST_KEY_ID,
      user_id: 'user_test',
      risk_score: 0,
      created_at: fixtureNowMs() - 1000,
      nonce: 'test-nonce-108',
      products_enabled: 'gateway',
    };
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID}`, sessToken, { expirationTtl: 3600 }); // shape
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}`, sessToken, { expirationTtl: 3600 }); // compat: current bustSession reads old format; removed when ships
    await env.SESSIONS.put(`sess:${sessToken}`, JSON.stringify(sessionData), { expirationTtl: 3600 });

    // PATCH should update D1 AND patch the live KV session
    const res = await patchProducts(TEST_KEY_ID, 'trace', true, cookie);
    expect(res.status).toBe(200);

    // Verify D1 updated
    const stored = await getProductsEnabled(TEST_KEY_ID);
    expect(stored).toBe('gateway,trace');

    // Verify KV session was patched
    const updatedRaw = await env.SESSIONS.get(`sess:${sessToken}`);
    const updated = JSON.parse(updatedRaw ?? '{}') as { products_enabled?: string };
    expect(updated.products_enabled).toBe('gateway,trace');

    // Sub-case: no live KV session — PATCH still returns 200 (non-fatal)
    await resetTestState();
    await seedKey({ key_id: TEST_KEY_ID, products_enabled: 'gateway', updated_by: 'test' });
    const cookie2 = await loginAndGetCookie();
    const res2 = await patchProducts(TEST_KEY_ID, 'trace', true, cookie2);
    expect(res2.status).toBe(200);
  });
});
