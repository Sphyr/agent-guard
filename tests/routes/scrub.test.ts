// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * GDPR scrub endpoint route tests.
 *
 * Auth: `Authorization: Bearer <ADMIN_KEY_ID>` (same as admin Bearer path).
 * Route: DELETE /v1/users/:user_id  (mounted at /v1/users in the main app,
 *        but tested directly via the scrub sub-router which matches /:user_id).
 *
 * Contract:
 *   401 — no Authorization header
 *   200 — authenticated deletion of existing user
 *   404 — authenticated request for non-existent user
 */

import { describe, it, expect, beforeAll, beforeEach, vi, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import scrubRouter from '../../src/routes/scrub';
import { applySchema, resetTestState, seedUser, seedRequestLog } from '../helpers/db';
import { TEST_USER_ID } from '../helpers/fixtures';
import * as adminAuth from '../../src/lib/admin-auth';
import { saltedHash } from '../../src/lib/crypto';
import { fixtureNowMs } from '../helpers/clock';

// The test ADMIN_KEY_ID is injected by vitest.config.mts bindings.
const ADMIN_KEY_ID = 'key_test_admin_32bytes_padding!!';

// ─── Suite lifecycle ──────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  await seedUser(TEST_USER_ID, 5.0);
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── Helper ───────────────────────────────────────────────────────────────────

function makeScrubRequest(userId: string, authHeader?: string): Request {
  return new Request(`http://localhost/${userId}`, {
    method: 'DELETE',
    headers: authHeader ? { Authorization: authHeader } : {},
  });
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('GDPR scrub endpoint', () => {
  it('unauthenticated DELETE returns 401', async () => {
    const req = makeScrubRequest(TEST_USER_ID);
    const res = await scrubRouter.fetch(req, env);
    expect(res.status).toBe(401);
  });

  it('authenticated DELETE of existing user returns 200 and removes user row', async () => {
    // Set github profile fields before scrub so we can verify they are nulled
    await env.DB.prepare(
      "UPDATE users SET github_id = 55001, github_login = 'scrubme', github_name = 'Scrub Me', github_email = 'scrubme@example.com' WHERE id = ?",
    )
      .bind(TEST_USER_ID)
      .run();

    const req = makeScrubRequest(TEST_USER_ID, `Bearer ${ADMIN_KEY_ID}`);
    const res = await scrubRouter.fetch(req, env);
    expect(res.status).toBe(200);

    const body = (await res.json()) as Record<string, unknown>;
    expect(body.scrubbed).toBe(true);
    expect(typeof body.user_id_hash).toBe('string'); // pseudonym — raw user_id is not returned

    // Verify user PII is nulled out in D1 (scrubUser NULLs stripe_id and all github fields).
    // The users row itself is retained for referential integrity; only PII is wiped.
    const row = await env.DB.prepare(
      'SELECT stripe_id, github_id, github_login, github_name, github_email, status FROM users WHERE id = ?',
    )
      .bind(TEST_USER_ID)
      .first<{
        stripe_id: string | null;
        github_id: number | null;
        github_login: string | null;
        github_name: string | null;
        github_email: string | null;
        status: string;
      }>();
    // After scrub: all PII fields should be null, row still present.
    // F-048: D1 .first() returns undefined-or-null on miss; row must be defined.
    expect(row).toBeDefined();
    expect(row).not.toBeNull();
    expect(row!.stripe_id).toBeNull();
    expect(row!.github_id).toBeNull();
    expect(row!.github_login).toBeNull();
    expect(row!.github_name).toBeNull();
    expect(row!.github_email).toBeNull();
    expect(row!.status).toBe('scrubbed');
  });

  it('removes all console-surface PII (webhooks/secrets, keys, rules, audit log) [SEC-2026-06-20]', async () => {
    const now = fixtureNowMs();
    const sixtyFourHex = '0'.repeat(64);
    // Seed user-keyed console tables that scrubUser previously missed.
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO console_webhooks (id, user_id, url, secret, created_at, updated_at, label) VALUES ('wh_scrub', ?, 'https://evil.example/hook', ?, ?, ?, 'my hook')",
      ).bind(TEST_USER_ID, sixtyFourHex, now, now),
      env.DB.prepare(
        "INSERT INTO console_webhook_deliveries (id, webhook_id, event, delivered_at, created_at) VALUES ('del_scrub', 'wh_scrub', 'HONEYTOKEN', ?, ?)",
      ).bind(now, now),
      env.DB.prepare(
        "INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES ('ck_scrub', ?, 'prod key', ?, ?)",
      ).bind(TEST_USER_ID, sixtyFourHex, now),
      env.DB.prepare(
        "INSERT INTO notification_rules (id, user_id, channel_id, trigger_type, created_at) VALUES ('nr_scrub', ?, 'wh_scrub', 'HONEYTOKEN', ?)",
      ).bind(TEST_USER_ID, now),
      env.DB.prepare(
        "INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at) VALUES ('al_scrub', ?, 'key.created', 'key', 'ck_scrub', 'secret-label', '203.0.113.7', '{\"x\":1}', ?)",
      ).bind(TEST_USER_ID, now),
    ]);

    const res = await scrubRouter.fetch(makeScrubRequest(TEST_USER_ID, `Bearer ${ADMIN_KEY_ID}`), env);
    expect(res.status).toBe(200);

    // Zero residual rows across every user-keyed console table.
    const residual = async (sql: string, ...binds: string[]): Promise<number> =>
      (
        await env.DB.prepare(sql)
          .bind(...binds)
          .first<{ cnt: number }>()
      )?.cnt ?? -1;
    expect(await residual('SELECT COUNT(*) cnt FROM console_webhooks WHERE user_id = ?', TEST_USER_ID)).toBe(0);
    expect(await residual('SELECT COUNT(*) cnt FROM console_webhook_deliveries WHERE webhook_id = ?', 'wh_scrub')).toBe(
      0,
    );
    expect(await residual('SELECT COUNT(*) cnt FROM console_keys WHERE user_id = ?', TEST_USER_ID)).toBe(0);
    expect(await residual('SELECT COUNT(*) cnt FROM notification_rules WHERE user_id = ?', TEST_USER_ID)).toBe(0);
    expect(await residual('SELECT COUNT(*) cnt FROM console_audit_log WHERE user_id = ?', TEST_USER_ID)).toBe(0);
  });

  it('writes a durable gdpr_erasure receipt with hashed identity and full per-table counts', async () => {
    const now = fixtureNowMs();
    const sixtyFourHex = '0'.repeat(64);
    // Seed the user-keyed console tables so the receipt has non-zero deletes.
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO console_webhooks (id, user_id, url, secret, created_at, updated_at, label) VALUES ('wh_r', ?, 'https://x.example/h', ?, ?, ?, 'l')",
      ).bind(TEST_USER_ID, sixtyFourHex, now, now),
      env.DB.prepare(
        "INSERT INTO console_webhook_deliveries (id, webhook_id, event, delivered_at, created_at) VALUES ('del_r', 'wh_r', 'HONEYTOKEN', ?, ?)",
      ).bind(now, now),
      env.DB.prepare(
        "INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES ('ck_r', ?, 'k', ?, ?)",
      ).bind(TEST_USER_ID, sixtyFourHex, now),
      env.DB.prepare(
        "INSERT INTO notification_rules (id, user_id, channel_id, trigger_type, created_at) VALUES ('nr_r', ?, 'wh_r', 'HONEYTOKEN', ?)",
      ).bind(TEST_USER_ID, now),
      env.DB.prepare(
        "INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at) VALUES ('al_r', ?, 'key.created', 'key', 'ck_r', 'lbl', '203.0.113.7', '{}', ?)",
      ).bind(TEST_USER_ID, now),
    ]);

    const res = await scrubRouter.fetch(makeScrubRequest(TEST_USER_ID, `Bearer ${ADMIN_KEY_ID}`), env);
    expect(res.status).toBe(200);

    const receipt = await env.DB.prepare(
      "SELECT user_id_hash, trigger_type, rows_affected, payload, actor, ip_hash FROM erasure_audit WHERE trigger_type = 'gdpr_erasure' ORDER BY created_at DESC LIMIT 1",
    ).first<{
      user_id_hash: string;
      trigger_type: string;
      rows_affected: number;
      payload: string;
      actor: string;
      ip_hash: string | null;
    }>();
    expect(receipt).not.toBeNull();

    // Identity is hashed, never raw.
    const expectedHash = await saltedHash(TEST_USER_ID, env.LOG_SALT, 'user_id');
    expect(receipt!.user_id_hash).toBe(expectedHash);
    expect(receipt!.user_id_hash).not.toBe(TEST_USER_ID);
    expect(receipt!.actor).toBe('admin_mcp');

    // Full per-table breakdown, not a rationale-only undercount.
    const payload = JSON.parse(receipt!.payload) as {
      users_anonymised: number;
      request_logs_rationale_nulled: number;
      paused_keys: number;
      console_webhook_deliveries: number;
      notification_rules: number;
      console_webhooks: number;
      console_keys: number;
      console_audit_log: number;
    };
    expect(payload.users_anonymised).toBe(1);
    expect(payload.console_webhooks).toBe(1);
    expect(payload.console_webhook_deliveries).toBe(1);
    expect(payload.console_keys).toBe(1);
    expect(payload.notification_rules).toBe(1);
    expect(payload.console_audit_log).toBe(1);
    // rows_affected sums users + nulled logs + all six console deletes.
    expect(receipt!.rows_affected).toBe(
      payload.users_anonymised +
        payload.request_logs_rationale_nulled +
        payload.paused_keys +
        payload.console_webhook_deliveries +
        payload.notification_rules +
        payload.console_webhooks +
        payload.console_keys +
        payload.console_audit_log,
    );
  });

  it('authenticated DELETE of unknown user returns 404', async () => {
    const req = makeScrubRequest('nonexistent_user_id_xyz', `Bearer ${ADMIN_KEY_ID}`);
    const res = await scrubRouter.fetch(req, env);
    expect(res.status).toBe(404);
  });

  it('returns 429 when rate limited', async () => {
    vi.spyOn(adminAuth, 'checkAdminAuth').mockResolvedValueOnce({
      ok: false,
      code: 'RATE_LIMITED',
      message: 'Too many failed attempts. Try again in 15 minutes.',
    });
    const req = makeScrubRequest(TEST_USER_ID, `Bearer ${ADMIN_KEY_ID}`);
    const res = await scrubRouter.fetch(req, env);
    expect(res.status).toBe(429);
    const body = (await res.json()) as { code: string };
    expect(body.code).toBe('RATE_LIMITED');
  });
});
