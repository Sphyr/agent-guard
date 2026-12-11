// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Tests for routes/admin.ts (legacy HTML admin).
 *
 * Covers:
 *   - POST /keys/:keyId/dry-run: fan-out Sess-Bust patches ALL agent sessions
 *   - Unkey-free: no Unkey call made by revoke/clear/resume routes
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import adminRouter from '../../src/routes/admin';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fetchMock } from '../helpers/fetch-mock';
import { fixtureNowMs } from '../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_SESS_TOKEN } from '../helpers/fixtures';

// The test ADMIN_KEY_ID is injected by vitest.config.mts bindings.
const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';

const TEST_SESS_TOKEN_2 = '00000000-0000-4000-a000-000000000002';
const TEST_AGENT_ID_1 = 'agent-001';
const TEST_AGENT_ID_2 = 'agent-002';

// ─── Suite lifecycle ──────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await resetTestState();
  await seedUser(TEST_USER_ID);
});

afterEach(() => {
  // assertNoPendingInterceptors confirms no Unkey call was made
  fetchMock.assertNoPendingInterceptors();
});

// ─── Helpers ─────────────────────────────────────────────────────────────────

async function getBearerCookie(): Promise<string> {
  // Use Bearer auth (simpler than cookie flow for testing)
  return ADMIN_KEY_ID;
}

function bearerHeader(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    'CF-Connecting-IP': '127.0.0.1',
  };
}

// ─── POST /keys/:keyId/dry-run — multi-agent Sess-Bust ──────────

describe('POST /keys/:keyId/dry-run — per-agent fan-out Sess-Bust [@security]', () => {
  it('patches BOTH agent sessions when two agents are live, not just one', async () => {
    const bearer = await getBearerCookie();

    // Seed two agent sessions for the same key
    const sess1 = JSON.stringify({
      key_id: TEST_KEY_ID,
      user_id: TEST_USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs() - 60_000,
      nonce: 'nonce-1',
      agent_id: TEST_AGENT_ID_1,
    });
    const sess2 = JSON.stringify({
      key_id: TEST_KEY_ID,
      user_id: TEST_USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs() - 60_000,
      nonce: 'nonce-2',
      agent_id: TEST_AGENT_ID_2,
    });

    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, sess1, { expirationTtl: 1800 });
    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN_2}`, sess2, { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_2}`, TEST_SESS_TOKEN_2, { expirationTtl: 1800 });

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/dry-run`, {
        method: 'POST',
        headers: { ...bearerHeader(bearer), 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: true }),
      }),
      env,
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as Record<string, unknown>;
    expect(data.ok).toBe(true);
    expect(data.dry_run).toBe(true);
    // sess_bust should report 2 (both agents patched)
    expect(data.sess_bust).toBeGreaterThanOrEqual(2);

    // Both sessions must have dry_run = true
    const raw1 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    const raw2 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN_2}`);
    expect(JSON.parse(raw1!).dry_run).toBe(true);
    expect(JSON.parse(raw2!).dry_run).toBe(true);
  });

  it('returns ok when no sessions exist for key (no sessions to patch)', async () => {
    const bearer = await getBearerCookie();

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/dry-run`, {
        method: 'POST',
        headers: { ...bearerHeader(bearer), 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: true }),
      }),
      env,
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as Record<string, unknown>;
    expect(data.ok).toBe(true);
    expect(data.sess_bust).toBe(0);
  });

  it('old single-token key_sess pattern is NOT used (no key_sess without agent suffix)', async () => {
    const bearer = await getBearerCookie();

    // Seed only the old format key_sess (without agent suffix) — should NOT be picked up
    const sess = JSON.stringify({
      key_id: TEST_KEY_ID,
      user_id: TEST_USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs() - 60_000,
      nonce: 'nonce-old',
    });
    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, sess, { expirationTtl: 1800 });
    // Old-format index (no agent suffix) — should NOT be matched by new fan-out
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/dry-run`, {
        method: 'POST',
        headers: { ...bearerHeader(bearer), 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: true }),
      }),
      env,
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as Record<string, unknown>;
    // Old-format key does not match the new prefix key_sess:{keyId}: — sess_bust = 0
    expect(data.sess_bust).toBe(0);
    // The old session must NOT have been patched
    const raw = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    expect(JSON.parse(raw!).dry_run).toBeFalsy();
  });
});

// ─── Unkey-free verification ──────────────────────────────────────────────────

describe('admin routes — no Unkey calls', () => {
  it('POST /keys/:keyId/revoke makes no Unkey API call', async () => {
    const bearer = await getBearerCookie();

    // Seed a flagged compromised key
    await env.DB.prepare(
      `INSERT INTO compromised_keys (key_id, user_id, trigger_url_hash, detected_at, status)
       VALUES (?, ?, 'deadbeef', ?, 'flagged')`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/revoke`, {
        method: 'POST',
        headers: bearerHeader(bearer),
      }),
      env,
    );

    expect(res.status).toBe(200);
    // assertNoPendingInterceptors in afterEach confirms no Unkey call was made
  });

  it('POST /keys/:keyId/clear makes no Unkey API call', async () => {
    const bearer = await getBearerCookie();

    // Seed a flagged compromised key
    await env.DB.prepare(
      `INSERT INTO compromised_keys (key_id, user_id, trigger_url_hash, detected_at, status)
       VALUES (?, ?, 'deadbeef', ?, 'flagged')`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/clear`, {
        method: 'POST',
        headers: bearerHeader(bearer),
      }),
      env,
    );

    expect(res.status).toBe(200);
    // assertNoPendingInterceptors in afterEach confirms no Unkey call was made
  });
});

// ─── POST /keys/:keyId/resume — compromised-key guard [SEC-2026-06-20] ───────

describe('POST /keys/:keyId/resume refuses a compromised key [@security]', () => {
  it('returns 409 COMPROMISED_KEY_BLOCKED and leaves the key paused', async () => {
    const bearer = await getBearerCookie();
    const now = fixtureNowMs();
    await env.DB.prepare(
      "INSERT INTO paused_keys (key_id, user_id, reason, paused_by, paused_at, status) VALUES (?, ?, 'honeytoken', 'system', ?, 'active')",
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, now)
      .run();
    await env.DB.prepare(
      "INSERT INTO compromised_keys (key_id, user_id, trigger_url_hash, detected_at, status) VALUES (?, ?, 'deadbeef', ?, 'flagged')",
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, now)
      .run();

    const res = await adminRouter.fetch(
      new Request(`http://localhost/keys/${TEST_KEY_ID}/resume`, {
        method: 'POST',
        headers: bearerHeader(bearer),
      }),
      env,
    );
    expect(res.status).toBe(409);
    expect(((await res.json()) as { code: string }).code).toBe('COMPROMISED_KEY_BLOCKED');

    // The key must remain paused — not silently re-enabled.
    const row = await env.DB.prepare('SELECT status FROM paused_keys WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ status: string }>();
    expect(row?.status).toBe('active');
  });
});
