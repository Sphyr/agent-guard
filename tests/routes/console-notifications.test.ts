// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// notification rules route tests.
// Converted from it.todo() stubs to real test assertions.
// REQ-2 (notification_rules table/FK) and REQ-4 (rule CRUD API) behaviors.

import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { consoleRouter } from '../../src/routes/console';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { freezeClock, unfreezeClock } from '../helpers/frozen-clock';

const USER_ID = 'user_notif_test';
const OTHER_USER_ID = 'user_notif_other';
const GITHUB_ID = 800001;
const GITHUB_ID_OTHER = 800002;
const now = fixtureNowMs();

// Warm DNS cache so resolveViaDoH hits KV instead of live network
async function warmDnsCache(): Promise<void> {
  const { saltedHash } = await import('../../src/lib/crypto');
  const logSalt = 'test-log-salt-32bytes-padded!!!!!';
  const hostnamesAndIps: [string, string][] = [
    ['hooks.example.com', '93.184.216.34'],
    ['hooks.slack.com', '52.1.2.3'],
  ];
  for (const [hostname, ip] of hostnamesAndIps) {
    const cacheKey = `dns:${await saltedHash(hostname, logSalt, 'dns')}`;
    await env.SESSIONS.put(cacheKey, ip, { expirationTtl: 300 });
  }
}

/** Apply migration DDL not yet in schema.sql (idempotent — ALTER TABLE ignores duplicates). */
async function applyConsoleMigration(): Promise<void> {
  const stmts = [
    `CREATE TABLE IF NOT EXISTS console_webhooks (
       id              TEXT PRIMARY KEY,
       user_id         TEXT NOT NULL REFERENCES users(id),
       url             TEXT NOT NULL,
       events          TEXT NOT NULL DEFAULT '[]',
       secret          TEXT NOT NULL,
       status          TEXT NOT NULL DEFAULT 'active',
       last_delivery_at     INTEGER,
       last_delivery_status INTEGER,
       created_at      INTEGER NOT NULL,
       updated_at      INTEGER NOT NULL
     )`,
    `CREATE TABLE IF NOT EXISTS console_webhook_deliveries (
       id          TEXT PRIMARY KEY,
       webhook_id  TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
       event       TEXT NOT NULL,
       status_code INTEGER,
       delivered_at INTEGER NOT NULL,
       created_at  INTEGER NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS idx_console_webhooks_user_id ON console_webhooks(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_console_webhook_deliveries_webhook_id
       ON console_webhook_deliveries(webhook_id, delivered_at DESC)`,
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

async function seed(): Promise<void> {
  // Clean up in reverse dependency order
  await env.DB.prepare('DELETE FROM notification_rules')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM console_webhook_deliveries')
    .run()
    .catch(() => {});
  await env.DB.prepare('DELETE FROM console_webhooks')
    .run()
    .catch(() => {});
  await resetTestState();
  await warmDnsCache();
  // Reset console:read rate-limit shard between tests to prevent bleed from the RL test
  await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:read:${USER_ID}`))._resetForTest();
  // Reset the notification-rules write shard for both users. Its budget (20/60s) otherwise
  // accumulates across the file's ~20 rule writes and bleeds into later tests (the FK CASCADE
  // rule-create POST was tipping into a 429), mirroring the console:read reset above.
  await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:notif_rules_write:${USER_ID}`))._resetForTest();
  await env.SESSION_GUARD.get(
    env.SESSION_GUARD.idFromName(`console:notif_rules_write:${OTHER_USER_ID}`),
  )._resetForTest();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'notifuser', 'active', 'free', ?, ?)`,
    ).bind(USER_ID, GITHUB_ID, now, now),
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'notifother', 'active', 'free', ?, ?)`,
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
}

async function seedSession(sessionId: string, userId: string = USER_ID, githubId: number = GITHUB_ID): Promise<string> {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: userId,
      github_id: githubId,
      github_login: userId === USER_ID ? 'notifuser' : 'notifother',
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
  return consoleRouter.fetch(new Request(`http://localhost${path}`, { ...init, headers }), env);
}

/** Creates a webhook channel for USER_ID and returns its id */
async function createChannel(
  label: string = 'Test channel',
  kind: 'webhook' | 'slack' = 'webhook',
  sessionId: string = 'sess_ch_create',
): Promise<string> {
  const cookie = await seedSession(sessionId);
  const url =
    kind === 'slack'
      ? 'https://hooks.slack.com/services/TABCDE12345/BXYZ/secret123'
      : 'https://hooks.example.com/sphyr';
  const res = await authedFetch(cookie, '/webhooks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
    body: JSON.stringify({ url, events: ['HONEYTOKEN'], label, kind }),
  });
  const body = await res.json<{ webhook: { id: string } }>();
  return body.webhook.id;
}

// ─── GET /v1/console/notifications/rules ────────────────────────────────────

describe('GET /v1/console/notifications/rules', () => {
  beforeEach(seed);

  it('returns empty array when user has no rules', async () => {
    const cookie = await seedSession('sess_nr_get_01');
    const res = await authedFetch(cookie, '/notifications/rules');
    expect(res.status).toBe(200);
    const body = await res.json<{ rules: unknown[] }>();
    expect(body.rules).toEqual([]);
  });

  it('returns all rules for the authenticated user, enriched with channel {id, label, kind, url_host}', async () => {
    const channelId = await createChannel('My Slack', 'slack', 'sess_nr_get_ch');
    const cookie = await seedSession('sess_nr_get_02');
    // Create a rule
    await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        channel_id: channelId,
        trigger_type: 'BLOCK_RATE_SPIKE',
        threshold_value: 5,
        window_seconds: 60,
      }),
    });
    const res = await authedFetch(cookie, '/notifications/rules');
    expect(res.status).toBe(200);
    const body = await res.json<{
      rules: {
        id: string;
        trigger_type: string;
        channel: { id: string; label: string | null; kind: string; url_host: string };
      }[];
    }>();
    expect(body.rules).toHaveLength(1);
    expect(body.rules[0]!.trigger_type).toBe('BLOCK_RATE_SPIKE');
    expect(body.rules[0]!.channel).toBeDefined();
    expect(body.rules[0]!.channel.id).toBe(channelId);
    expect(body.rules[0]!.channel.kind).toBe('slack');
    expect(body.rules[0]!.channel.label).toBe('My Slack');
    expect(body.rules[0]!.channel.url_host).toBe('hooks.slack.com');
  });

  it('channel enrichment excludes url and secret fields', async () => {
    const channelId = await createChannel('Secret test', 'webhook', 'sess_nr_sec_ch');
    const cookie = await seedSession('sess_nr_sec_01');
    await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    const res = await authedFetch(cookie, '/notifications/rules');
    const body = await res.json<{ rules: { channel: Record<string, unknown> }[] }>();
    expect(body.rules).toHaveLength(1);
    expect(body.rules[0]!.channel).not.toHaveProperty('url');
    expect(body.rules[0]!.channel).not.toHaveProperty('secret');
  });

  it('enforces read rate limit (60 req/60s per console:read:{user_id})', async () => {
    // The limiter counts per fixed 60-second wall-clock window. On the real clock,
    // a minute boundary falling inside the 61 requests starts a new window and the
    // 61st is allowed (seen in CI at hh:mm:00.9). Freeze time so all 61 share a window.
    freezeClock();
    try {
      const cookie = await seedSession('sess_nr_rl_01');
      // Reset the RL shard
      const rlStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:read:${USER_ID}`));
      await rlStub._resetForTest();

      // Make 60 requests — all allowed
      for (let i = 0; i < 60; i++) {
        const res = await authedFetch(cookie, '/notifications/rules');
        expect(res.status).toBe(200);
      }
      // 61st must be rate-limited
      const res = await authedFetch(cookie, '/notifications/rules');
      expect(res.status).toBe(429);
      const body = await res.json<{ code: string }>();
      expect(body.code).toBe('RATE_LIMITED');
    } finally {
      unfreezeClock();
    }
  });
});

// ─── POST /v1/console/notifications/rules ───────────────────────────────────

describe('POST /v1/console/notifications/rules', () => {
  beforeEach(seed);

  it('rejects BLOCK_RATE_SPIKE without threshold_value → 400', async () => {
    const channelId = await createChannel('ch1', 'webhook', 'sess_nr_post_ch1');
    const cookie = await seedSession('sess_nr_post_01');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'BLOCK_RATE_SPIKE', window_seconds: 60 }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toMatch(/threshold_value/);
  });

  it('rejects BLOCK_RATE_SPIKE without window_seconds → 400', async () => {
    const channelId = await createChannel('ch2', 'webhook', 'sess_nr_post_ch2');
    const cookie = await seedSession('sess_nr_post_02');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'BLOCK_RATE_SPIKE', threshold_value: 5 }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toMatch(/window_seconds/);
  });

  it('creates BLOCK_RATE_SPIKE rule with threshold + window → 201', async () => {
    const channelId = await createChannel('ch3', 'webhook', 'sess_nr_post_ch3');
    const cookie = await seedSession('sess_nr_post_03');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        channel_id: channelId,
        trigger_type: 'BLOCK_RATE_SPIKE',
        threshold_value: 5,
        window_seconds: 60,
      }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ rule: { id: string; trigger_type: string; channel_id: string } }>();
    expect(body.rule).toBeDefined();
    expect(body.rule.trigger_type).toBe('BLOCK_RATE_SPIKE');
    expect(body.rule.channel_id).toBe(channelId);
  });

  it('rejects CREDIT_EXPIRY_WARNING without threshold_value → 400', async () => {
    const channelId = await createChannel('ch4', 'webhook', 'sess_nr_post_ch4');
    const cookie = await seedSession('sess_nr_post_04');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'CREDIT_EXPIRY_WARNING' }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toMatch(/threshold_value/);
  });

  it('rejects LOW_BALANCE without threshold_value → 400', async () => {
    const channelId = await createChannel('ch5', 'webhook', 'sess_nr_post_ch5');
    const cookie = await seedSession('sess_nr_post_05');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'LOW_BALANCE' }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toMatch(/threshold_value/);
  });

  it('rejects KEY_BUDGET_EXCEEDED with threshold_value=100 → 400 (must be 1–99)', async () => {
    const channelId = await createChannel('ch6', 'webhook', 'sess_nr_post_ch6');
    const cookie = await seedSession('sess_nr_post_06');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'KEY_BUDGET_EXCEEDED', threshold_value: 100 }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('rejects channel_id that belongs to another user → 404 (NOT 403)', async () => {
    // Create a webhook owned by OTHER_USER
    const otherCookie = await seedSession('sess_nr_post_other', OTHER_USER_ID, GITHUB_ID_OTHER);
    const createRes = await authedFetch(otherCookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/other', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string } }>();

    const cookie = await seedSession('sess_nr_post_07');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: webhook.id, trigger_type: 'HONEYTOKEN' }),
    });
    expect(res.status).toBe(404);
  });

  it('requires CSRF Origin header → 403 on missing Origin', async () => {
    const cookie = await seedSession('sess_nr_post_08');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel_id: 'ch_any', trigger_type: 'HONEYTOKEN' }),
    });
    expect(res.status).toBe(403);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('CSRF_REJECTED');
  });

  it('CREDIT_EXPIRY_WARNING defaults dedup_window_seconds=86400 when caller omits field', async () => {
    const channelId = await createChannel('ch_dedup', 'webhook', 'sess_nr_post_ch_dedup');
    const cookie = await seedSession('sess_nr_post_09');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'CREDIT_EXPIRY_WARNING', threshold_value: 30 }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ rule: { dedup_window_seconds: number } }>();
    expect(body.rule.dedup_window_seconds).toBe(86400);

    // Verify via GET
    const listRes = await authedFetch(cookie, '/notifications/rules');
    const listBody = await listRes.json<{ rules: { dedup_window_seconds: number; trigger_type: string }[] }>();
    const rule = listBody.rules.find((r) => r.trigger_type === 'CREDIT_EXPIRY_WARNING');
    expect(rule).toBeDefined();
    expect(rule!.dedup_window_seconds).toBe(86400);
  });

  it('KV write-through: env.SESSIONS.put called with notif_rules:{user_id} after 201', async () => {
    const channelId = await createChannel('ch_kv', 'webhook', 'sess_nr_post_ch_kv');
    const cookie = await seedSession('sess_nr_post_10');
    const res = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    expect(res.status).toBe(201);
    // Verify KV key was written
    const cached = await env.SESSIONS.get(`notif_rules:${USER_ID}`);
    expect(cached).not.toBeNull();
    const rules = JSON.parse(cached!);
    expect(Array.isArray(rules)).toBe(true);
  });
});

// ─── PATCH /v1/console/notifications/rules/:id ───────────────────────────────

describe('PATCH /v1/console/notifications/rules/:id', () => {
  beforeEach(seed);

  it('updates active field → rule returned with active=0', async () => {
    const channelId = await createChannel('ch_patch', 'webhook', 'sess_nr_patch_ch');
    const cookie = await seedSession('sess_nr_patch_01');
    // Create a rule
    const createRes = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    const { rule } = await createRes.json<{ rule: { id: string } }>();

    const patchRes = await authedFetch(cookie, `/notifications/rules/${rule.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ active: 0 }),
    });
    expect(patchRes.status).toBe(200);
    const body = await patchRes.json<{ rule: { active: number } }>();
    expect(body.rule.active).toBe(0);
  });

  it('returns 404 for rule not owned by caller', async () => {
    // Create a rule for OTHER_USER
    const otherCookie = await seedSession('sess_nr_patch_other', OTHER_USER_ID, GITHUB_ID_OTHER);
    const otherChRes = await authedFetch(otherCookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/other', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await otherChRes.json<{ webhook: { id: string } }>();
    const ruleRes = await authedFetch(otherCookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: webhook.id, trigger_type: 'HONEYTOKEN' }),
    });
    const { rule: otherRule } = await ruleRes.json<{ rule: { id: string } }>();

    const cookie = await seedSession('sess_nr_patch_02');
    const patchRes = await authedFetch(cookie, `/notifications/rules/${otherRule.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ active: 0 }),
    });
    expect(patchRes.status).toBe(404);
  });

  it('requires CSRF Origin header → 403 on missing Origin', async () => {
    const cookie = await seedSession('sess_nr_patch_03');
    const res = await authedFetch(cookie, '/notifications/rules/nr_fake_id', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ active: 0 }),
    });
    expect(res.status).toBe(403);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('CSRF_REJECTED');
  });
});

// ─── DELETE /v1/console/notifications/rules/:id ──────────────────────────────

describe('DELETE /v1/console/notifications/rules/:id', () => {
  beforeEach(seed);

  it('removes the rule and returns {ok: true}', async () => {
    const channelId = await createChannel('ch_del', 'webhook', 'sess_nr_del_ch');
    const cookie = await seedSession('sess_nr_del_01');
    const createRes = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    const { rule } = await createRes.json<{ rule: { id: string } }>();

    const delRes = await authedFetch(cookie, `/notifications/rules/${rule.id}`, {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(delRes.status).toBe(200);
    const body = await delRes.json<{ ok: boolean }>();
    expect(body.ok).toBe(true);

    // Verify rule is gone from DB
    const row = await env.DB.prepare('SELECT id FROM notification_rules WHERE id = ?').bind(rule.id).first();
    expect(row).toBeNull();
  });

  it('second DELETE of same id → 404', async () => {
    const channelId = await createChannel('ch_del2', 'webhook', 'sess_nr_del2_ch');
    const cookie = await seedSession('sess_nr_del_02');
    const createRes = await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    const { rule } = await createRes.json<{ rule: { id: string } }>();

    await authedFetch(cookie, `/notifications/rules/${rule.id}`, {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });

    const secondDelRes = await authedFetch(cookie, `/notifications/rules/${rule.id}`, {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(secondDelRes.status).toBe(404);
  });

  it('returns 404 when user B deletes user A rule (cross-tenant)', async () => {
    // IDOR guard: deleteNotificationRule scopes by (id, user_id). Seed a rule owned by
    // OTHER_USER directly (no API — avoids consuming the shared 10-webhooks-per-user budget),
    // then delete it as the main user → must 404 (not 200), and the rule must survive.
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_nr_del_xtenant', ?, 'https://hooks.example.com/other', '["HONEYTOKEN"]', 'enc:placeholder', 'active', ?, ?)`,
    )
      .bind(OTHER_USER_ID, now, now)
      .run();
    await env.DB.prepare(
      `INSERT INTO notification_rules (id, user_id, channel_id, trigger_type, created_at, active)
       VALUES ('nr_del_xtenant_rule', ?, 'whk_nr_del_xtenant', 'HONEYTOKEN', ?, 1)`,
    )
      .bind(OTHER_USER_ID, now)
      .run();

    const cookie = await seedSession('sess_nr_del_xtenant');
    const delRes = await authedFetch(cookie, '/notifications/rules/nr_del_xtenant_rule', {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(delRes.status).toBe(404);

    // The rule must NOT have been deleted by the cross-tenant request.
    const row = await env.DB.prepare('SELECT id FROM notification_rules WHERE id = ?')
      .bind('nr_del_xtenant_rule')
      .first();
    expect(row).not.toBeNull();
  });

  it('requires CSRF Origin header → 403 on missing Origin', async () => {
    const cookie = await seedSession('sess_nr_del_03');
    const res = await authedFetch(cookie, '/notifications/rules/nr_fake_id', {
      method: 'DELETE',
    });
    expect(res.status).toBe(403);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('CSRF_REJECTED');
  });
});

// ─── notification_rules schema-level behaviors ───────────────────────

describe('notification_rules schema-level behaviors', () => {
  beforeEach(seed);

  it('FK CASCADE: deleting a webhook removes dependent notification_rules automatically', async () => {
    const channelId = await createChannel('ch_cascade', 'webhook', 'sess_nr_cascade_ch');
    const cookie = await seedSession('sess_nr_cascade_01');
    // Create a rule bound to the channel
    await authedFetch(cookie, '/notifications/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ channel_id: channelId, trigger_type: 'HONEYTOKEN' }),
    });
    // Verify rule exists
    const beforeDelete = await env.DB.prepare('SELECT id FROM notification_rules WHERE channel_id = ?')
      .bind(channelId)
      .all();
    expect(beforeDelete.results).toHaveLength(1);

    // Delete the channel (webhook)
    const delRes = await authedFetch(cookie, `/webhooks/${channelId}`, {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(delRes.status).toBe(200);

    // Rule must be auto-deleted by FK CASCADE
    const afterDelete = await env.DB.prepare('SELECT id FROM notification_rules WHERE channel_id = ?')
      .bind(channelId)
      .all();
    expect(afterDelete.results).toHaveLength(0);

    // GET /notifications/rules should not include the deleted rule
    const listRes = await authedFetch(cookie, '/notifications/rules');
    const listBody = await listRes.json<{ rules: unknown[] }>();
    expect(listBody.rules).toHaveLength(0);
  });

  it('trigger_type CHECK constraint: D1 rejects INSERT with unknown trigger_type', async () => {
    // Bypass route layer to verify DB-level constraint
    const channelId = await createChannel('ch_check', 'webhook', 'sess_nr_check_ch');
    let threw = false;
    try {
      await env.DB.prepare(
        `INSERT INTO notification_rules (id, user_id, channel_id, trigger_type, dedup_window_seconds, created_at, active)
         VALUES ('nr_test_check', ?, ?, 'NOT_A_REAL_TRIGGER', 300, ?, 1)`,
      )
        .bind(USER_ID, channelId, now)
        .run();
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
  });
});
