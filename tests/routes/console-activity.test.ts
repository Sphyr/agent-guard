// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// audit log route tests. REQ-1 (table/constraint), REQ-2 (emitConsoleAudit),
// REQ-3 (emission from 8 SPEC mutation endpoints + 1 webhook rotate HIGH = 9 total),
// REQ-4 (no-op, secret exclusion, secret_rotated sentinel), REQ-5 (GET /activity filters,
// pagination, ownership, limit/cursor edge cases MEDIUM+LOW).
// Trace read audit (REQ-3 partial) is manual-only.

import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { consoleRouter } from '../../src/routes/console';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { fetchMock } from '../helpers/fetch-mock';
import { emitConsoleAudit } from '../../src/lib/db/console-audit';
import type { ConsoleActionType } from '../../src/lib/db/console-audit';

const USER_ID = 'user_activity_test';
const OTHER_USER_ID = 'user_activity_other';
const GITHUB_ID = 900001;
const GITHUB_ID_OTHER = 900002;
const now = fixtureNowMs();

// DDL mirrors migrations/0033_console_audit_log.sql AND schema.sql — keep in sync MEDIUM (DDL drift mitigation). owns the migration + schema.sql sync.
/** Apply migration DDL not yet in schema.sql (idempotent — CREATE TABLE IF NOT EXISTS / ALTER TABLE ignores duplicates). */
async function applyConsoleMigration(): Promise<void> {
  const stmts = [
    `CREATE TABLE IF NOT EXISTS console_webhooks (
       id                   TEXT PRIMARY KEY,
       user_id              TEXT NOT NULL REFERENCES users(id),
       url                  TEXT NOT NULL,
       events               TEXT NOT NULL DEFAULT '[]',
       secret               TEXT NOT NULL,
       status               TEXT NOT NULL DEFAULT 'active',
       last_delivery_at     INTEGER,
       last_delivery_status INTEGER,
       created_at           INTEGER NOT NULL,
       updated_at           INTEGER NOT NULL
     )`,
    `CREATE TABLE IF NOT EXISTS console_webhook_deliveries (
       id           TEXT PRIMARY KEY,
       webhook_id   TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
       event        TEXT NOT NULL,
       status_code  INTEGER,
       delivered_at INTEGER NOT NULL,
       created_at   INTEGER NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS idx_console_webhooks_user_id ON console_webhooks(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_console_webhook_deliveries_webhook_id
       ON console_webhook_deliveries(webhook_id, delivered_at DESC)`,
    `CREATE TABLE IF NOT EXISTS notification_rules (
       id                   TEXT PRIMARY KEY,
       user_id              TEXT NOT NULL REFERENCES users(id),
       channel_id           TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
       trigger_type         TEXT NOT NULL CHECK (trigger_type IN (
                              'HONEYTOKEN', 'BLOCK_RATE_SPIKE', 'CREDITS_LOW',
                              'LOW_BALANCE', 'KEY_BUDGET_EXCEEDED',
                              'NEAR_SPEND_CAP', 'CREDIT_EXPIRY_WARNING', 'FIRST_BLOCK_OF_DAY'
                            )),
       key_id               TEXT,
       threshold_value      INTEGER,
       window_seconds       INTEGER,
       dedup_window_seconds INTEGER NOT NULL DEFAULT 300,
       active               INTEGER NOT NULL DEFAULT 1,
       created_at           INTEGER NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS idx_notification_rules_user_id ON notification_rules(user_id)`,
    `CREATE TABLE IF NOT EXISTS console_audit_log (
       id          TEXT PRIMARY KEY,
       user_id     TEXT NOT NULL,
       action_type TEXT NOT NULL CHECK (action_type IN (
                     'key.created',
                     'key.revoked',
                     'key.flags_patched',
                     'channel.created',
                     'channel.deleted',
                     'channel.secret_rotated',
                     'rule.created',
                     'rule.patched',
                     'rule.deleted',
                     'trace.sessions_listed',
                     'trace.session_viewed'
                   )),
       target_type TEXT NOT NULL CHECK (target_type IN (
                     'key', 'channel', 'rule', 'account', 'session', 'trace'
                   )),
       target_id   TEXT,
       target_label TEXT,
       ip          TEXT,
       payload     TEXT NOT NULL DEFAULT '{}',
       created_at  INTEGER NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS idx_cal_user_created
       ON console_audit_log(user_id, created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_cal_user_target
       ON console_audit_log(user_id, target_type, target_id, created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_cal_action_created
       ON console_audit_log(action_type, created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_cal_user_target_id_created
       ON console_audit_log(user_id, target_id, created_at DESC)`,
  ];
  for (const sql of stmts) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      // Ignore "duplicate column name" / "already exists" — idempotent on re-runs.
    }
  }
}

beforeAll(async () => {
  await applySchema();
  await applyConsoleMigration();
});

/** Warm DNS cache so resolveViaDoH hits KV instead of live network (mirrors console-notifications.test.ts pattern). */
async function warmDnsCache(): Promise<void> {
  const { saltedHash } = await import('../../src/lib/crypto');
  const logSalt = 'test-log-salt-32bytes-padded!!!!!';
  const hostnamesAndIps: [string, string][] = [['example.test', '93.184.216.34']];
  for (const [hostname, ip] of hostnamesAndIps) {
    const cacheKey = `dns:${await saltedHash(hostname, logSalt, 'dns')}`;
    await env.SESSIONS.put(cacheKey, ip, { expirationTtl: 300 });
  }
}

async function seed(): Promise<void> {
  // Clean up in reverse dependency order
  await env.DB.prepare('DELETE FROM console_audit_log')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM notification_rules')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM console_webhook_deliveries')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM console_webhooks')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM console_keys')
    .run()
    .catch(() => {});
  await resetTestState();
  await warmDnsCache();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'activityuser', 'active', 'free', ?, ?)`,
    ).bind(USER_ID, GITHUB_ID, now, now),
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'activityother', 'active', 'free', ?, ?)`,
    ).bind(OTHER_USER_ID, GITHUB_ID_OTHER, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      USER_ID,
      now,
    ),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      OTHER_USER_ID,
      now,
    ),
  ]);
  // Reset rate-limit DO shards to prevent bleed between tests (mirrors console.test.ts pattern)
  const keysRlStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:keys:${USER_ID}`));
  await keysRlStub._resetForTest();
  fetchMock.activate();
  fetchMock.disableNetConnect();
}

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
  fetchMock.deactivate();
});

beforeEach(seed);

async function seedSession(sessionId: string, userId: string = USER_ID, githubId: number = GITHUB_ID): Promise<string> {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: userId,
      github_id: githubId,
      github_login: userId === USER_ID ? 'activityuser' : 'activityother',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 86400 },
  );
  return `console_session=${sessionId}`;
}

function authedFetch(cookie: string, path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers ?? {});
  headers.set('Cookie', cookie);
  // consoleRouter routes are mounted without a /v1/console prefix — match console.test.ts pattern
  return consoleRouter.fetch(new Request(`http://localhost${path}`, { ...init, headers }), env);
}

// ─── console audit log ───────────────────────────────────────────

describe('console audit log', () => {
  // ── console_audit_log table CHECK constraints ──────────────────────

  describe('console_audit_log table CHECK constraints', () => {
    it('rejects invalid action_type via CHECK constraint', async () => {
      await expect(
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_chk_01', 'user_chk_01', 'invalid.action', 'key', null, null, null, '{}', ?)`,
        )
          .bind(fixtureNowMs())
          .run(),
      ).rejects.toThrow();
    });
  });

  // ── emitConsoleAudit helper ────────────────────────────────────────

  describe('emitConsoleAudit helper', () => {
    it('inserts a row with all 9 columns populated', async () => {
      const id = await emitConsoleAudit(env.DB, {
        actor: USER_ID,
        action_type: 'key.created',
        target_type: 'key',
        target_id: 'K_unit_01',
        target_label: 'unit-key',
        ip: '198.51.100.7',
        payload: { name: 'unit-key' },
      });
      expect(typeof id).toBe('string');
      expect(id.length).toBeGreaterThan(0);

      const row = await env.DB.prepare('SELECT * FROM console_audit_log WHERE id = ?').bind(id).first<{
        id: string;
        user_id: string;
        action_type: string;
        target_type: string;
        target_id: string | null;
        target_label: string | null;
        ip: string | null;
        payload: string;
        created_at: number;
      }>();

      expect(row).not.toBeNull();
      expect(row!.id).toBe(id);
      expect(row!.user_id).toBe(USER_ID);
      expect(row!.action_type).toBe('key.created');
      expect(row!.target_type).toBe('key');
      expect(row!.target_id).toBe('K_unit_01');
      expect(row!.target_label).toBe('unit-key');
      expect(row!.ip).toBe('198.51.100.7');
      expect(JSON.parse(row!.payload).name).toBe('unit-key');
      expect(typeof row!.created_at).toBe('number');
      expect(row!.created_at).toBeGreaterThan(0);
    });

    it('throws when DB INSERT fails (fail-loud, no swallow)', async () => {
      await expect(
        emitConsoleAudit(env.DB, {
          actor: USER_ID,
          action_type: 'invalid.action' as unknown as ConsoleActionType,
          target_type: 'key',
          target_id: null,
          target_label: null,
          ip: null,
          payload: {},
        }),
      ).rejects.toThrow();
    });
  });

  // ── mutation endpoints emit audit rows ──────────────────────────────

  describe('mutation endpoints emit audit rows', () => {
    it('POST /keys emits key.created row with name + flag defaults; excludes api_key + hmac_secret', async () => {
      const cookie = await seedSession('activity-create-sess-01');

      // AUTH-04/135-05: mintConsoleKey is D1-only — no Unkey mock needed.
      const res = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'audit-key-create-01' }),
      });
      expect(res.status).toBe(201);
      const body = await res.json<{ key_id: string; key: string; name: string; hmac_secret: string }>();
      const capturedKeyId = body.key_id;

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'key.created'",
      )
        .bind(USER_ID)
        .all<{ id: string; target_id: string; target_label: string; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(capturedKeyId);
      expect(row.target_label).toBe('audit-key-create-01');
      expect(JSON.parse(row.payload).name).toBe('audit-key-create-01');
      //  secret exclusion: raw payload string must not contain api_key or hmac_secret tokens
      expect(row.payload).not.toContain('api_key');
      expect(row.payload).not.toContain('hmac_secret');
      expect(row.payload).not.toContain('sk_live');
    }); // Task 132-03-01

    it('DELETE /keys/:keyId emits key.revoked row with name in payload', async () => {
      const cookie = await seedSession('activity-revoke-sess-01');

      // AUTH-04/135-05: mintConsoleKey and key revocation are D1-only — no Unkey mock needed.
      const createRes = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'audit-key-revoke-01' }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ key_id: string }>();
      const keyId = createBody.key_id;

      const deleteRes = await authedFetch(cookie, `/keys/${keyId}`, {
        method: 'DELETE',
        headers: { Origin: 'https://console.sphyr.io' },
      });
      expect(deleteRes.status).toBe(200);

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE action_type = 'key.revoked' AND user_id = ?",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(keyId);
      expect(row.target_label).toBe('audit-key-revoke-01');
      expect(JSON.parse(row.payload).name).toBe('audit-key-revoke-01');
    }); // Task 132-03-02

    it('PATCH /keys/:keyId/flags emits key.flags_patched row with diff array', async () => {
      const cookie = await seedSession('activity-patch-sess-01');

      // AUTH-04/135-05: mintConsoleKey is D1-only — no Unkey mock needed.
      const createRes = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'audit-key-patch-01' }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ key_id: string }>();
      const keyId = createBody.key_id;

      // PATCH a flag — dry_run: false (default) → true
      const patchRes = await authedFetch(cookie, `/keys/${keyId}/flags`, {
        method: 'PATCH',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ dry_run: true }),
      });
      expect(patchRes.status).toBe(200);

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE action_type = 'key.flags_patched' AND user_id = ?",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(keyId);
      expect(row.target_label).toBe('audit-key-patch-01');

      const parsed = JSON.parse(row.payload);
      expect(Array.isArray(parsed.diff)).toBe(true);
      expect(parsed.diff.length).toBe(1);
      expect(parsed.diff[0]).toEqual({ field: 'dry_run', old: false, new: true });

      // REVIEWS LOW exclusion check: no identity/timestamp fields in diff
      const DIFF_EXCLUDED_FIELDS = ['id', 'key_id', 'user_id', 'created_at', 'updated_at', 'revoked_at'];
      expect(parsed.diff.some((d: { field: string }) => DIFF_EXCLUDED_FIELDS.includes(d.field))).toBe(false);
    }); // Task 132-03-03
    it('POST /webhooks emits channel.created row with kind/label/url_host (no full URL)', async () => {
      // Task 132-04-T1a
      const cookie = await seedSession('activity-ch-created-sess-01');
      const res = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-channel-01',
          url: 'https://example.test/audit-target',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(res.status).toBe(201);
      const body = await res.json<{ webhook: { id: string } }>();
      const webhookId = body.webhook.id;

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'channel.created'",
      )
        .bind(USER_ID)
        .all<{ id: string; target_id: string; target_label: string | null; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(webhookId);
      expect(row.target_label).toBe('audit-channel-01');
      const parsed = JSON.parse(row.payload);
      expect(parsed.kind).toBe('webhook');
      expect(parsed.label).toBe('audit-channel-01');
      expect(parsed.url_host).toBe('example.test');
      // raw payload must not contain URL path component
      expect(row.payload).not.toContain('audit-target');
    });

    it('DELETE /webhooks/:id emits channel.deleted row with label/kind via pre-delete RETURNING', async () => {
      // Task 132-04-T1b
      const cookie = await seedSession('activity-ch-deleted-sess-01');
      const createRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-channel-02',
          url: 'https://example.test/audit-target2',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ webhook: { id: string } }>();
      const webhookId = createBody.webhook.id;

      const delRes = await authedFetch(cookie, `/webhooks/${webhookId}`, {
        method: 'DELETE',
        headers: { Origin: 'https://console.sphyr.io' },
      });
      expect(delRes.status).toBe(200);

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'channel.deleted'",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string | null; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(webhookId);
      expect(row.target_label).toBe('audit-channel-02');
      const parsed = JSON.parse(row.payload);
      expect(parsed).toEqual({ label: 'audit-channel-02', kind: 'webhook' });
    });

    it('POST /webhooks/:webhookId/rotate emits channel.secret_rotated row — payload excludes the new secret value', async () => {
      // NEW HIGH (Cursor) — Task 3
      const cookie = await seedSession('activity-rotate-sess-01');
      const createRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-rotate-channel-01',
          url: 'https://example.test/rotate-target',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ webhook: { id: string } }>();
      const webhookId = createBody.webhook.id;

      const rotateRes = await authedFetch(cookie, `/webhooks/${webhookId}/rotate`, {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: '{}',
      });
      expect(rotateRes.status).toBe(200);
      const rotateBody = await rotateRes.json<{ secret: string; rotated_at: string }>();
      const newSecret = rotateBody.secret;

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'channel.secret_rotated'",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string | null; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(webhookId);
      expect(row.target_label).toBe('audit-rotate-channel-01');
      const parsed = JSON.parse(row.payload);
      expect(Array.isArray(parsed.diff)).toBe(true);
      expect(parsed.diff).toHaveLength(1);
      expect(parsed.diff[0]).toEqual({ field: 'secret_rotated', old: null, new: null });
      expect(typeof parsed.rotated_at).toBe('string');
      expect(new Date(parsed.rotated_at).getTime()).toBeGreaterThan(0);
      // REVIEWS HIGH critical assertion: new secret value must NOT appear in raw payload
      expect(row.payload).not.toContain(newSecret);
    });

    it('POST /notifications/rules emits rule.created row with trigger_type/key_id/threshold_value/window_seconds/channel_label', async () => {
      // Task 132-04-T2a
      const cookie = await seedSession('activity-rule-created-sess-01');
      // Create a channel first
      const chRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-rule-channel-01',
          url: 'https://example.test/rule-target',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(chRes.status).toBe(201);
      const chBody = await chRes.json<{ webhook: { id: string } }>();
      const channelId = chBody.webhook.id;

      // Clear channel.created audit row so only rule.created appears later
      await env.DB.prepare("DELETE FROM console_audit_log WHERE action_type = 'channel.created'").run();

      const ruleRes = await authedFetch(cookie, '/notifications/rules', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          trigger_type: 'BLOCK_RATE_SPIKE',
          channel_id: channelId,
          threshold_value: 5,
          window_seconds: 60,
        }),
      });
      expect(ruleRes.status).toBe(201);
      const ruleBody = await ruleRes.json<{ rule: { id: string } }>();
      const ruleId = ruleBody.rule.id;

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'rule.created'",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string | null; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(ruleId);
      expect(row.target_label).toBe('BLOCK_RATE_SPIKE');
      const parsed = JSON.parse(row.payload);
      expect(parsed.trigger_type).toBe('BLOCK_RATE_SPIKE');
      expect(parsed.channel_label).toBe('audit-rule-channel-01');
      expect(parsed.threshold_value).toBe(5);
      expect(parsed.window_seconds).toBe(60);
    });

    it('PATCH /notifications/rules/:id emits rule.patched row with diff array via pre-patch SELECT', async () => {
      // Task 132-04-T2b
      const cookie = await seedSession('activity-rule-patched-sess-01');
      const chRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-rule-channel-02',
          url: 'https://example.test/rule-patch-target',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(chRes.status).toBe(201);
      const chBody = await chRes.json<{ webhook: { id: string } }>();
      const channelId = chBody.webhook.id;

      const createRuleRes = await authedFetch(cookie, '/notifications/rules', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          trigger_type: 'BLOCK_RATE_SPIKE',
          channel_id: channelId,
          threshold_value: 5,
          window_seconds: 60,
        }),
      });
      expect(createRuleRes.status).toBe(201);
      const createRuleBody = await createRuleRes.json<{ rule: { id: string; threshold_value: number } }>();
      const ruleId = createRuleBody.rule.id;
      const prevThreshold = createRuleBody.rule.threshold_value;

      // Clear prior audit rows
      await env.DB.prepare('DELETE FROM console_audit_log').run();

      const patchRes = await authedFetch(cookie, `/notifications/rules/${ruleId}`, {
        method: 'PATCH',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ threshold_value: 10 }),
      });
      expect(patchRes.status).toBe(200);

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'rule.patched'",
      )
        .bind(USER_ID)
        .all<{ target_id: string; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(ruleId);
      const parsed = JSON.parse(row.payload);
      expect(Array.isArray(parsed.diff)).toBe(true);
      expect(parsed.diff).toHaveLength(1);
      expect(parsed.diff[0]).toEqual({ field: 'threshold_value', old: prevThreshold, new: 10 });
      // identity/timestamp fields must not appear in diff
      const EXCLUDED = ['id', 'user_id', 'created_at', 'last_fired_at', 'trigger_type'];
      expect(parsed.diff.some((d: { field: string }) => EXCLUDED.includes(d.field))).toBe(false);
    });

    it('DELETE /notifications/rules/:id emits rule.deleted row with trigger_type/channel_label via pre-delete RETURNING', async () => {
      // Task 132-04-T2c
      const cookie = await seedSession('activity-rule-deleted-sess-01');
      const chRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'audit-rule-channel-03',
          url: 'https://example.test/rule-del-target',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(chRes.status).toBe(201);
      const chBody = await chRes.json<{ webhook: { id: string } }>();
      const channelId = chBody.webhook.id;

      const createRuleRes = await authedFetch(cookie, '/notifications/rules', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ trigger_type: 'HONEYTOKEN', channel_id: channelId }),
      });
      expect(createRuleRes.status).toBe(201);
      const createRuleBody = await createRuleRes.json<{ rule: { id: string } }>();
      const ruleId = createRuleBody.rule.id;

      // Clear prior audit rows
      await env.DB.prepare('DELETE FROM console_audit_log').run();

      const delRes = await authedFetch(cookie, `/notifications/rules/${ruleId}`, {
        method: 'DELETE',
        headers: { Origin: 'https://console.sphyr.io' },
      });
      expect(delRes.status).toBe(200);

      const rows = await env.DB.prepare(
        "SELECT * FROM console_audit_log WHERE user_id = ? AND action_type = 'rule.deleted'",
      )
        .bind(USER_ID)
        .all<{ target_id: string; target_label: string | null; payload: string }>();
      expect(rows.results.length).toBe(1);
      const row = rows.results[0]!;
      expect(row.target_id).toBe(ruleId);
      expect(row.target_label).toBe('HONEYTOKEN');
      const parsed = JSON.parse(row.payload);
      expect(parsed.trigger_type).toBe('HONEYTOKEN');
      expect(parsed.channel_label).toBe('audit-rule-channel-03');
    });

    it('failed mutation (4xx response) emits no audit row', async () => {
      const cookie = await seedSession('activity-fail-sess-01');

      // Count rows before the failing call
      const beforeCount = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM console_audit_log WHERE action_type = 'key.revoked'",
      ).first<{ cnt: number }>();
      const before = beforeCount?.cnt ?? 0;

      // DELETE a key that does not exist — expect 404
      const res = await authedFetch(cookie, '/keys/key_does_not_exist_999', {
        method: 'DELETE',
        headers: { Origin: 'https://console.sphyr.io' },
      });
      expect(res.status).toBe(404);

      // Count rows after — must be unchanged
      const afterCount = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM console_audit_log WHERE action_type = 'key.revoked'",
      ).first<{ cnt: number }>();
      expect(afterCount?.cnt ?? 0).toBe(before);
    }); // Task 132-03-09
  });

  // ── payload format & no-op detection ────────────────────────────────

  describe('payload format & no-op detection', () => {
    it('PATCH with no actual field changes emits no audit row (no-op)', async () => {
      const cookie = await seedSession('activity-noop-sess-01');

      // Create a key first (default dry_run = false) — AUTH-04/135-05: D1-only, no Unkey mock.
      const createRes = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'audit-key-noop-01' }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ key_id: string }>();
      const keyId = createBody.key_id;

      // PATCH with dry_run: false (same as default) — should be a no-op
      const patchRes = await authedFetch(cookie, `/keys/${keyId}/flags`, {
        method: 'PATCH',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ dry_run: false }),
      });
      expect(patchRes.status).toBe(200);

      // No key.flags_patched row should have been written
      const countRow = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM console_audit_log WHERE action_type = 'key.flags_patched' AND target_id = ?",
      )
        .bind(keyId)
        .first<{ cnt: number }>();
      expect(countRow?.cnt ?? 0).toBe(0);
    }); // Task 132-04-01

    it('payload JSON never contains api_key or hmac_secret literal values across all action types', async () => {
      // Task 132-04-02
      const cookie = await seedSession('activity-secret-excl-sess-01');

      // POST /keys — AUTH-04/135-05: D1-only, no Unkey mock. Capture api_key + hmac_secret to verify they never leak into audit.
      const createRes = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'secret-excl-key-01' }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ key_id: string; key: string; hmac_secret: string }>();
      const { key: apiKey, hmac_secret: hmacSecret } = createBody;

      // POST /webhooks/:id/rotate — response returns new webhook secret; verify it never leaks into audit
      const chRes = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'webhook',
          label: 'secret-excl-ch',
          url: 'https://example.test/secexcl',
          events: ['HONEYTOKEN'],
        }),
      });
      expect(chRes.status).toBe(201);
      const chBody = await chRes.json<{ webhook: { id: string } }>();
      const webhookId = chBody.webhook.id;

      const rotateRes = await authedFetch(cookie, `/webhooks/${webhookId}/rotate`, {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: '{}',
      });
      expect(rotateRes.status).toBe(200);
      const rotateBody = await rotateRes.json<{ secret: string }>();
      const newWebhookSecret = rotateBody.secret;

      // Scan every audit row written for this user (key.created + channel.created + channel.secret_rotated)
      const rows = await env.DB.prepare('SELECT payload FROM console_audit_log WHERE user_id = ?')
        .bind(USER_ID)
        .all<{ payload: string }>();
      expect(rows.results.length).toBeGreaterThan(0);

      for (const row of rows.results) {
        expect(row.payload).not.toContain(apiKey);
        expect(row.payload).not.toContain(hmacSecret);
        expect(row.payload).not.toContain(newWebhookSecret);
        expect(row.payload).not.toContain('sk_live');
        expect(row.payload).not.toContain('hmac_secret');
        expect(row.payload).not.toContain('api_key');
      }
    }); // Task 132-04-02

    it('secret_rotated sentinel entry shape — {field: "secret_rotated", old: null, new: null}', async () => {
      // Direct emitConsoleAudit call verifying the helper accepts and stores the sentinel shape.
      // The actual webhook rotate endpoint that USES this sentinel is instrumented in Task 1b.
      await emitConsoleAudit(env.DB, {
        actor: USER_ID,
        action_type: 'key.flags_patched',
        target_type: 'key',
        target_id: 'fake_key_for_sentinel_test',
        target_label: 'sentinel-test',
        ip: null,
        payload: { diff: [{ field: 'secret_rotated', old: null, new: null }] },
      });

      const row = await env.DB.prepare(
        "SELECT payload FROM console_audit_log WHERE target_id = 'fake_key_for_sentinel_test'",
      ).first<{ payload: string }>();
      expect(row).not.toBeNull();
      const parsed = JSON.parse(row!.payload);
      expect(parsed.diff[0]).toEqual({ field: 'secret_rotated', old: null, new: null });
    });
  });

  // ── GET /v1/console/activity endpoint ───────────────────────────────

  describe('GET /v1/console/activity endpoint', () => {
    it('returns events newest-first with default period=7d', async () => {
      // Task 132-05-01
      const cookie = await seedSession('activity-read-sess-01');
      // Seed 3 rows with staggered created_at to verify sort order
      const t0 = fixtureNowMs() - 2000;
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_read_01', ?, 'key.created', 'key', 'k1', 'key-1', null, '{}', ?)`,
        ).bind(USER_ID, t0),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_read_02', ?, 'key.revoked', 'key', 'k1', 'key-1', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 500),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_read_03', ?, 'key.flags_patched', 'key', 'k1', 'key-1', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 1000),
      ]);

      const res = await authedFetch(cookie, '/activity');
      expect(res.status).toBe(200);
      const body = await res.json<{ events: Array<{ id: string; created_at: number }>; next_cursor: string | null }>();
      expect(body.events.length).toBe(3);
      // Verify newest-first order
      expect(body.events[0]!.created_at).toBeGreaterThanOrEqual(body.events[1]!.created_at);
      expect(body.events[1]!.created_at).toBeGreaterThanOrEqual(body.events[2]!.created_at);
      expect(body.next_cursor).toBeNull();
    });

    it("ownership enforced — caller cannot read another user's rows", async () => {
      // Task 132-05-02
      const cookieUser = await seedSession('activity-own-sess-01', USER_ID, GITHUB_ID);
      const cookieOther = await seedSession('activity-own-sess-02', OTHER_USER_ID, GITHUB_ID_OTHER);
      const t0 = fixtureNowMs() - 1000;

      // Seed 2 rows for USER_ID and 1 for OTHER_USER_ID
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_own_01', ?, 'key.created', 'key', 'ko1', 'own-1', null, '{}', ?)`,
        ).bind(USER_ID, t0),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_own_02', ?, 'key.revoked', 'key', 'ko1', 'own-1', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 100),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_own_03', ?, 'key.created', 'key', 'ko2', 'other-1', null, '{}', ?)`,
        ).bind(OTHER_USER_ID, t0 + 200),
      ]);

      // OTHER_USER_ID should only see their 1 row
      const res = await authedFetch(cookieOther, '/activity');
      expect(res.status).toBe(200);
      const body = await res.json<{ events: Array<{ id: string; user_id?: string }> }>();
      expect(body.events.length).toBe(1);
      expect(body.events[0]!.id).toBe('cal_own_03');

      // USER_ID should only see their 2 rows (not OTHER's)
      const resUser = await authedFetch(cookieUser, '/activity');
      expect(resUser.status).toBe(200);
      const bodyUser = await resUser.json<{ events: Array<{ id: string }> }>();
      expect(bodyUser.events.length).toBe(2);
      const ids = bodyUser.events.map((e) => e.id);
      expect(ids).not.toContain('cal_own_03');
    });

    it('?action_type=key.flags_patched filters to flag-patch events only', async () => {
      // Task 132-05-03
      const cookie = await seedSession('activity-filter-at-sess-01');
      const t0 = fixtureNowMs() - 1000;
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_at_01', ?, 'key.created', 'key', 'kf1', 'kf-1', null, '{}', ?)`,
        ).bind(USER_ID, t0),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_at_02', ?, 'key.flags_patched', 'key', 'kf1', 'kf-1', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 100),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_at_03', ?, 'channel.created', 'channel', 'ch1', 'ch-1', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 200),
      ]);

      const res = await authedFetch(cookie, '/activity?action_type=key.flags_patched');
      expect(res.status).toBe(200);
      const body = await res.json<{ events: Array<{ action_type: string }> }>();
      expect(body.events.length).toBe(1);
      expect(body.events.every((e) => e.action_type === 'key.flags_patched')).toBe(true);
    });

    it('?target_id=K1 filters to events for key K1 only', async () => {
      // Task 132-05-04
      const cookie = await seedSession('activity-filter-tid-sess-01');
      const t0 = fixtureNowMs() - 1000;
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_tid_01', ?, 'key.created', 'key', 'K1', 'key-k1-a', null, '{}', ?)`,
        ).bind(USER_ID, t0),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_tid_02', ?, 'key.revoked', 'key', 'K1', 'key-k1-a', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 100),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_tid_03', ?, 'key.created', 'key', 'K2', 'key-k2-a', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 200),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_tid_04', ?, 'key.revoked', 'key', 'K2', 'key-k2-a', null, '{}', ?)`,
        ).bind(USER_ID, t0 + 300),
      ]);

      const res = await authedFetch(cookie, '/activity?target_id=K1');
      expect(res.status).toBe(200);
      const body = await res.json<{ events: Array<{ target_id: string }> }>();
      expect(body.events.length).toBe(2);
      expect(body.events.every((e) => e.target_id === 'K1')).toBe(true);
    });

    it('cursor pagination advances through 2+ pages', async () => {
      // Task 132-05-05
      const cookie = await seedSession('activity-cursor-sess-01');
      const t0 = fixtureNowMs() - 5000;
      // Seed 5 rows at staggered timestamps
      const inserts = Array.from({ length: 5 }, (_, i) =>
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES (?, ?, 'key.created', 'key', ?, 'cursor-key', null, '{}', ?)`,
        ).bind(`cal_cur_0${i + 1}`, USER_ID, `kc${i + 1}`, t0 + i * 100),
      );
      await env.DB.batch(inserts);

      // Page 1: limit=2
      const res1 = await authedFetch(cookie, '/activity?limit=2');
      expect(res1.status).toBe(200);
      const body1 = await res1.json<{
        events: Array<{ id: string; created_at: number }>;
        next_cursor: string | null;
      }>();
      expect(body1.events.length).toBe(2);
      expect(body1.next_cursor).not.toBeNull();

      // Page 2: use next_cursor
      const res2 = await authedFetch(cookie, `/activity?limit=2&cursor=${encodeURIComponent(body1.next_cursor!)}`);
      expect(res2.status).toBe(200);
      const body2 = await res2.json<{
        events: Array<{ id: string; created_at: number }>;
        next_cursor: string | null;
      }>();
      expect(body2.events.length).toBe(2);

      // All events on page 2 must be older than the oldest event on page 1
      const page1OldestAt = body1.events[1]!.created_at;
      expect(body2.events.every((e) => e.created_at <= page1OldestAt)).toBe(true);

      // No duplicates between pages
      const page1Ids = new Set(body1.events.map((e) => e.id));
      expect(body2.events.every((e) => !page1Ids.has(e.id))).toBe(true);
    });

    it('includes actor.github_login + actor.avatar_url via live JOIN', async () => {
      //  actor enrichment
      const cookie = await seedSession('activity-actor-sess-01', USER_ID, GITHUB_ID);
      const t0 = fixtureNowMs() - 500;
      await env.DB.prepare(
        `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
         VALUES ('cal_actor_01', ?, 'key.created', 'key', 'ka1', 'actor-key', null, '{}', ?)`,
      )
        .bind(USER_ID, t0)
        .run();

      const res = await authedFetch(cookie, '/activity');
      expect(res.status).toBe(200);
      const body = await res.json<{ events: Array<{ actor: { github_login: string; avatar_url: string } }> }>();
      expect(body.events.length).toBeGreaterThan(0);
      expect(body.events[0]!.actor.github_login).toBe('activityuser');
      expect(body.events[0]!.actor.avatar_url).toBe(`https://avatars.githubusercontent.com/u/${GITHUB_ID}`);
    });

    it('returns target_label (snapshot) + target_current_label (live JOIN)', async () => {
      //  target enrichment
      const cookie = await seedSession('activity-label-sess-01', USER_ID, GITHUB_ID);

      // Create a key via POST /keys — AUTH-04/135-05: D1-only, no Unkey mock.
      const createRes = await authedFetch(cookie, '/keys', {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io', 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'snapshot-test' }),
      });
      expect(createRes.status).toBe(201);
      const createBody = await createRes.json<{ key_id: string }>();
      const keyId = createBody.key_id;

      // Simulate a rename by directly updating console_keys
      await env.DB.prepare('UPDATE console_keys SET name = ? WHERE key_id = ?').bind('renamed-key', keyId).run();

      // The audit row should have target_label = 'snapshot-test' (immutable snapshot)
      // and target_current_label = 'renamed-key' (live JOIN)
      const res = await authedFetch(cookie, `/activity?action_type=key.created&target_id=${keyId}`);
      expect(res.status).toBe(200);
      const body = await res.json<{
        events: Array<{ target_label: string | null; target_current_label: string | null }>;
      }>();
      expect(body.events.length).toBeGreaterThan(0);
      const evt = body.events[0]!;
      expect(evt.target_label).toBe('snapshot-test');
      expect(evt.target_current_label).toBe('renamed-key');
    });

    it('returns 400 INVALID_REQUEST when limit > 200', async () => {
      // NEW MEDIUM (Cursor)
      const cookie = await seedSession('activity-limit-sess-01');
      const res = await authedFetch(cookie, '/activity?limit=201');
      expect(res.status).toBe(400);
      const body = await res.json<{ code: string; message: string }>();
      expect(body.code).toBe('INVALID_REQUEST');
      expect(body.message).toContain('limit');
    });

    it('returns 400 INVALID_REQUEST for malformed cursor string (decodeCursor try/catch)', async () => {
      // NEW LOW (Gemini)
      const cookie = await seedSession('activity-badcursor-sess-01');
      const res = await authedFetch(cookie, '/activity?cursor=not-base64-at-all-%21%40%23%24%25');
      expect(res.status).toBe(400);
      const body = await res.json<{ code: string; message: string }>();
      expect(body.code).toBe('INVALID_REQUEST');
      expect(body.message).toContain('cursor');
    });

    it('cursor encoded by another user yields empty results (ownership WHERE filter applies before cursor offset)', async () => {
      // NEW LOW (Gemini)
      const cookieOther = await seedSession('activity-othercursor-sess-01', OTHER_USER_ID, GITHUB_ID_OTHER);
      const cookieUser = await seedSession('activity-othercursor-sess-02', USER_ID, GITHUB_ID);
      const t0 = fixtureNowMs() - 1000;

      // Seed 3 rows for OTHER_USER_ID
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_oc_01', ?, 'key.created', 'key', 'koc1', 'oc-1', null, '{}', ?)`,
        ).bind(OTHER_USER_ID, t0),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_oc_02', ?, 'key.revoked', 'key', 'koc1', 'oc-1', null, '{}', ?)`,
        ).bind(OTHER_USER_ID, t0 + 100),
        env.DB.prepare(
          `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
           VALUES ('cal_oc_03', ?, 'key.flags_patched', 'key', 'koc1', 'oc-1', null, '{}', ?)`,
        ).bind(OTHER_USER_ID, t0 + 200),
      ]);

      // As OTHER, GET /activity?limit=1 to capture a cursor from OTHER's events
      const resOther = await authedFetch(cookieOther, '/activity?limit=1');
      expect(resOther.status).toBe(200);
      const bodyOther = await resOther.json<{ events: Array<{ id: string }>; next_cursor: string | null }>();
      expect(bodyOther.next_cursor).not.toBeNull();
      const otherCursor = bodyOther.next_cursor!;

      // As USER (with 0 events), use OTHER's cursor — ownership WHERE filters first, result is empty
      const resUser = await authedFetch(cookieUser, `/activity?limit=10&cursor=${encodeURIComponent(otherCursor)}`);
      expect(resUser.status).toBe(200);
      const bodyUser = await resUser.json<{ events: Array<unknown> }>();
      expect(bodyUser.events.length).toBe(0);
    });

    it('returns 400 INVALID_REQUEST when action_type contains a value outside CONSOLE_ACTION_TYPES', async () => {
      // NEW LOW (Gemini)
      const cookie = await seedSession('activity-badaction-sess-01');
      const res = await authedFetch(cookie, '/activity?action_type=key.created&action_type=bogus.action');
      expect(res.status).toBe(400);
      const body = await res.json<{ code: string; message: string }>();
      expect(body.code).toBe('INVALID_REQUEST');
      expect(body.message).toContain('action_type');
    });
  });

  // ── REQ-3 (partial): trace read audit emission via waitUntil ─────────

  describe('REQ-3 (trace): trace read audit emission via waitUntil', () => {
    it.skip('GET /trace/sessions emits trace.sessions_listed via waitUntil (MANUAL — see VALIDATION.md)', async () => {
      // MANUAL VERIFICATION ONLY: waitUntil side effects are async and cannot be deterministically
      // asserted in Miniflare without getMiniflareWaitUntil helpers.
      // "Manual-Only Verifications" table, this test is satisfied by:
      //   1. GET /v1/console/trace/sessions on staging
      //   2. Query SELECT * FROM console_audit_log WHERE action_type = 'trace.sessions_listed'
      //   3. Verify a row exists with payload.filters matching the request filters
      // The automated test below verifies the failure path (audit error does not degrade response).
    });

    it('GET /trace/sessions does NOT fail when audit emission throws (waitUntil .catch swallows error)', async () => {
      // REVIEWS per Cursor: automated test that injected audit failure does NOT fail the trace response.
      // In the Miniflare test environment, c.executionCtx is not available, so the handler's
      // try/catch around executionCtx.waitUntil catches the error and logs via log.warn —
      //  best-effort contract is exercised by this code path.
      // Mock emitConsoleAudit to reject to prove the rejection itself is also handled gracefully.
      const cookie = await seedSession('activity-traceaudit-sess-01');

      const auditMod = await import('../../src/lib/db/console-audit');
      const spy = vi.spyOn(auditMod, 'emitConsoleAudit').mockRejectedValue(new Error('forced-audit-failure'));

      try {
        const res = await authedFetch(cookie, '/trace/sessions?period=24h');
        // CRITICAL assertion: trace endpoint returns 200 even when audit emission fails
        expect(res.status).toBe(200);
        const body = await res.json<{ sessions: unknown[] }>();
        // sessions field must be present (even if empty array — no request_logs for this test user)
        expect(Array.isArray(body.sessions)).toBe(true);
      } finally {
        spy.mockRestore();
      }
    });
  });
});
