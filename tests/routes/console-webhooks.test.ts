import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { consoleRouter } from '../../src/routes/console';
import { applySchema, resetTestState, buildTestKeyring } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { encryptHmacSecret } from '../../src/lib/crypto';

// Pre-warm DNS KV cache for hostnames used in tests so resolveViaDoH
// hits KV instead of making live DoH network requests (Miniflare blocks egress).
// Cache key format mirrors dns.ts: dns:${saltedHash(hostname, logSalt, 'dns')}
async function warmDnsCache(): Promise<void> {
  const { saltedHash } = await import('../../src/lib/crypto');
  const logSalt = 'test-log-salt-32bytes-padded!!!!!';
  const hostnamesAndIps: [string, string][] = [
    ['hooks.example.com', '93.184.216.34'],
    ['hooks.slack.com', '54.192.0.10'],
  ];
  for (const [hostname, ip] of hostnamesAndIps) {
    const cacheKey = `dns:${await saltedHash(hostname, logSalt, 'dns')}`;
    await env.SESSIONS.put(cacheKey, ip, { expirationTtl: 300 });
  }
}

const USER_ID = 'user_whk_test';
const GITHUB_ID = 900002;
const now = fixtureNowMs();

/** Apply migration DDL that is not yet in schema.sql (idempotent). */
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

async function seed() {
  // Delete webhook data first to avoid FK constraint violations when cleanData (inside resetTestState) deletes users
  await env.DB.prepare('DELETE FROM console_webhook_deliveries').run();
  await env.DB.prepare('DELETE FROM console_webhooks').run();
  await resetTestState();
  await warmDnsCache();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'whkuser', 'active', 'free', ?, ?)`,
    ).bind(USER_ID, GITHUB_ID, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      USER_ID,
      now,
    ),
  ]);
}

async function seedSession(sessionId: string) {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: USER_ID,
      github_id: GITHUB_ID,
      github_login: 'whkuser',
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

describe('GET /v1/console/webhooks', () => {
  beforeEach(seed);

  it('returns empty array when no webhooks exist', async () => {
    const cookie = await seedSession('sess_whk_01');
    const res = await authedFetch(cookie, '/webhooks');
    expect(res.status).toBe(200);
    const body = await res.json<{ webhooks: unknown[] }>();
    expect(body.webhooks).toEqual([]);
  });

  it('returns only webhooks owned by the authenticated user', async () => {
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_own', ?, 'https://a.example.com', '["HONEYTOKEN"]', 'sec', 'active', ?, ?)`,
    )
      .bind(USER_ID, now, now)
      .run();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES ('other_user', 999998, 'otheruser2', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_other', 'other_user', 'https://b.example.com', '[]', 'sec', 'active', ?, ?)`,
    )
      .bind(now, now)
      .run();

    const cookie = await seedSession('sess_whk_02');
    const res = await authedFetch(cookie, '/webhooks');
    const body = await res.json<{ webhooks: { id: string }[] }>();
    expect(body.webhooks).toHaveLength(1);
    expect(body.webhooks[0]!.id).toBe('whk_own');
  });
});

describe('POST /v1/console/webhooks', () => {
  beforeEach(seed);

  it('creates a webhook with valid url and events', async () => {
    const cookie = await seedSession('sess_whk_03');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN', 'KEY_PAUSED'] }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { id: string; url: string; events: string[] } }>();
    expect(body.webhook.url).toBe('https://hooks.example.com/sphyr');
    expect(body.webhook.events).toContain('HONEYTOKEN');

    // Verify in DB
    const row = await env.DB.prepare('SELECT * FROM console_webhooks WHERE id = ?').bind(body.webhook.id).first();
    expect(row).not.toBeNull();
  });

  it('rejects a non-HTTPS url', async () => {
    const cookie = await seedSession('sess_whk_04');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'http://hooks.example.com', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(400);
  });

  it('rejects unknown event names', async () => {
    const cookie = await seedSession('sess_whk_05');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com', events: ['NOT_A_REAL_EVENT'] }),
    });
    expect(res.status).toBe(400);
  });

  it('returns 403 for missing CSRF origin', async () => {
    const cookie = await seedSession('sess_whk_06');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://hooks.example.com', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(403);
  });
});

describe('DELETE /v1/console/webhooks/:id', () => {
  beforeEach(seed);

  it('deletes an owned webhook', async () => {
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_del', ?, 'https://del.example.com', '[]', 'sec', 'active', ?, ?)`,
    )
      .bind(USER_ID, now, now)
      .run();

    const cookie = await seedSession('sess_whk_07');
    const res = await authedFetch(cookie, '/webhooks/whk_del', {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT id FROM console_webhooks WHERE id = ?').bind('whk_del').first();
    expect(row).toBeNull();
  });

  it('returns 404 for a webhook not owned by this user', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES ('other_user2', 999997, 'otheruser3', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_notmine', 'other_user2', 'https://x.example.com', '[]', 'sec', 'active', ?, ?)`,
    )
      .bind(now, now)
      .run();

    const cookie = await seedSession('sess_whk_08');
    const res = await authedFetch(cookie, '/webhooks/whk_notmine', {
      method: 'DELETE',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(res.status).toBe(404);
  });
});

// ─── SSRF protection ───────────────────────────────────────────────────────────

// ─── H-04: Webhook signing secret delivery ───────────────────────────────────

describe('POST /v1/console/webhooks — secret delivery', () => {
  beforeEach(seed);

  it('response includes secret field as 64-char hex', async () => {
    const cookie = await seedSession('sess_h04_01');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { id: string }; secret: string }>();
    expect(body.secret).toMatch(/^[0-9a-f]{64}$/);
  });

  it('response includes both webhook and secret fields', async () => {
    const cookie = await seedSession('sess_h04_02');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { id: string; url: string }; secret: string }>();
    expect(body.webhook).toBeDefined();
    expect(body.webhook.url).toBe('https://hooks.example.com/sphyr');
    expect(body.secret).toBeDefined();
  });
});

describe('GET /v1/console/webhooks — secret not leaked', () => {
  beforeEach(seed);

  it('GET /webhooks response does NOT include secret field', async () => {
    const cookie = await seedSession('sess_h04_03');
    // Create a webhook first
    await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    // Then list webhooks
    const listRes = await authedFetch(cookie, '/webhooks');
    expect(listRes.status).toBe(200);
    const listBody = await listRes.json<{ webhooks: Record<string, unknown>[] }>();
    expect(listBody.webhooks).toHaveLength(1);
    // secret must not be present in GET response
    expect(listBody.webhooks[0]!.secret).toBeUndefined();
  });
});

describe('POST /v1/console/webhooks/:id/rotate', () => {
  beforeEach(seed);

  it('returns new secret and valid ISO rotated_at timestamp', async () => {
    const cookie = await seedSession('sess_h04_04');
    // Create a webhook
    const createRes = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    // Rotate
    const rotateRes = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(rotateRes.status).toBe(200);
    const rotateBody = await rotateRes.json<{ secret: string; rotated_at: string }>();
    expect(rotateBody.secret).toMatch(/^[0-9a-f]{64}$/);
    // rotated_at must be a valid ISO 8601 timestamp
    expect(new Date(rotateBody.rotated_at).toISOString()).toBe(rotateBody.rotated_at);
  });

  it('rotated secret is different from the original', async () => {
    const cookie = await seedSession('sess_h04_05');
    const createRes = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook, secret: originalSecret } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    const rotateRes = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    const { secret: newSecret } = await rotateRes.json<{ secret: string; rotated_at: string }>();
    expect(newSecret).not.toBe(originalSecret);
  });

  it('rotate fails with 404 when user B tries to rotate user A webhook', async () => {
    // Create user A's webhook
    const cookieA = await seedSession('sess_h04_06a');
    const createRes = await authedFetch(cookieA, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    // Create user B and seed their session
    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES ('user_h04_b', 900003, 'whkuserb', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.SESSIONS.put(
      'console:session:sess_h04_06b',
      JSON.stringify({
        user_id: 'user_h04_b',
        github_id: 900003,
        github_login: 'whkuserb',
        created_at: fixtureNowMs(),
        last_seen: fixtureNowMs(),
      }),
      { expirationTtl: 86400 },
    );
    const cookieB = 'console_session=sess_h04_06b';

    // User B tries to rotate user A's webhook
    const rotateRes = await authedFetch(cookieB, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(rotateRes.status).toBe(404);
    const body = await rotateRes.json<{ code: string }>();
    expect(body.code).toBe('NOT_FOUND');
  });

  it('rotate returns 403 for missing CSRF origin', async () => {
    const cookie = await seedSession('sess_h04_07');
    const createRes = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    const rotateRes = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      // no Origin header
    });
    expect(rotateRes.status).toBe(403);
  });

  it('@security rotate returns 429 RATE_LIMITED after 10 rotations in an hour', async () => {
    const cookie = await seedSession('sess_h04_rl');

    // Reset the rate-limit DO shard for this user before running the test
    const rlStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:webhooks_rotate:${USER_ID}`));
    await rlStub._resetForTest();

    // Create a webhook to rotate
    const createRes = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    // Send 10 rotate requests — all should succeed (rate limit is 10/hour)
    const LIMIT = 10;
    for (let i = 0; i < LIMIT; i++) {
      const res = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
        method: 'POST',
        headers: { Origin: 'https://console.sphyr.io' },
      });
      expect(res.status).not.toBe(429);
    }

    // 11th request — must be rate-limited
    const rateLimitedRes = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(rateLimitedRes.status).toBe(429);
    const body = await rateLimitedRes.json<{ code: string }>();
    expect(body.code).toBe('RATE_LIMITED');
  });
});

// ─── SSRF protection ───────────────────────────────────────────────────────────

describe('POST /v1/console/webhooks — SSRF registration guard', () => {
  beforeEach(seed);

  const ssrfCases = [
    { label: 'loopback IPv4', url: 'https://127.0.0.1/hook' },
    { label: 'private class-A', url: 'https://10.0.0.1/hook' },
    { label: 'private class-B', url: 'https://172.16.0.1/hook' },
    { label: 'private class-C', url: 'https://192.168.1.1/hook' },
    { label: 'link-local (IMDS)', url: 'https://169.254.169.254/latest/meta-data/' },
    { label: 'CGNAT', url: 'https://100.64.0.1/hook' },
    { label: 'localhost hostname', url: 'https://localhost/hook' },
    { label: '.local hostname', url: 'https://myserver.local/hook' },
    { label: '.internal hostname', url: 'https://api.corp.internal/hook' },
    { label: 'IPv6 loopback bracketed', url: 'https://[::1]/hook' },
  ];

  for (const { label, url } of ssrfCases) {
    it(`rejects ${label} (${url})`, async () => {
      const cookie = await seedSession(`sess_ssrf_reg_${label.replace(/\s/g, '_')}`);
      const res = await authedFetch(cookie, '/webhooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
        body: JSON.stringify({ url, events: ['HONEYTOKEN'] }),
      });
      expect(res.status).toBe(400);
      const body = await res.json<{ code: string }>();
      expect(body.code).toBe('INVALID_REQUEST');
    });
  }

  it('allows a normal public HTTPS endpoint', async () => {
    const cookie = await seedSession('sess_ssrf_allow');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(201);
  });
});

describe('POST /v1/console/webhooks/:id/test — SSRF test-trigger guard', () => {
  beforeEach(seed);

  it('rejects test trigger when stored webhook URL is a private IP', async () => {
    // Seed a webhook that bypassed registration (e.g. direct DB insert).
    // H-03: secret must be encrypted so getWebhookForDelivery can decrypt it before the URL check runs.
    const encryptedSec = await encryptHmacSecret('a'.repeat(64), buildTestKeyring());
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_ssrf_test', ?, 'https://192.168.0.1/hook', '["HONEYTOKEN"]', ?, 'active', ?, ?)`,
    )
      .bind(USER_ID, encryptedSec, now, now)
      .run();

    const cookie = await seedSession('sess_ssrf_test');
    const res = await authedFetch(cookie, '/webhooks/whk_ssrf_test/test', {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('test-trigger fails with 404 when user B targets user A webhook [@security]', async () => {
    // Cross-tenant IDOR guard: getWebhookForDelivery scopes by (id, user_id), so user B
    // looking up user A's webhook id resolves no row → 404 before any SSRF check or
    // outbound delivery. Without the user_id scope, B could fire A's webhook.
    const encryptedSec = await encryptHmacSecret('a'.repeat(64), buildTestKeyring());
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_xtenant_test', ?, 'https://hooks.example.com/sphyr', '["HONEYTOKEN"]', ?, 'active', ?, ?)`,
    )
      .bind(USER_ID, encryptedSec, now, now)
      .run();

    // Seed user B + their session
    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES ('user_whk_xtenant_b', 900007, 'whkxtenantb', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.SESSIONS.put(
      'console:session:sess_whk_xtenant_b',
      JSON.stringify({
        user_id: 'user_whk_xtenant_b',
        github_id: 900007,
        github_login: 'whkxtenantb',
        created_at: fixtureNowMs(),
        last_seen: fixtureNowMs(),
      }),
      { expirationTtl: 86400 },
    );
    const cookieB = 'console_session=sess_whk_xtenant_b';

    const res = await authedFetch(cookieB, '/webhooks/whk_xtenant_test/test', {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(res.status).toBe(404);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('NOT_FOUND');
  });
});

// ─── H-03: AES-GCM at-rest encryption for console_webhooks.secret ─────────────

describe('POST /v1/console/webhooks — secret encrypted at rest [@security]', () => {
  beforeEach(seed);

  it('response secret is raw 64-hex and D1 row stores enc: prefix', async () => {
    const cookie = await seedSession('sess_h03_wh_01');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { id: string }; secret: string }>();

    // Response delivers raw 64-hex secret (not the enc: wrapped value)
    expect(body.secret).toMatch(/^[0-9a-f]{64}$/);
    expect(body.secret).not.toMatch(/^enc:/);

    // D1 row stores the AES-GCM ciphertext with enc: prefix
    const row = await env.DB.prepare('SELECT secret FROM console_webhooks WHERE id = ?')
      .bind(body.webhook.id)
      .first<{ secret: string }>();
    expect(row).not.toBeNull();
    expect(row!.secret).toMatch(/^enc:/);
    expect(row!.secret).not.toBe(body.secret);
  });
});

describe('POST /v1/console/webhooks/:id/test — corrupt enc: secret returns 404 fail-closed [@security]', () => {
  beforeEach(seed);

  it('returns 404 when stored enc: value is corrupt (wrong-key encrypted)', async () => {
    // Insert a webhook whose secret looks like a valid enc: blob but was encrypted
    // with a different key — decryptHmacSecret will throw, getWebhookForDelivery
    // returns null, and the route must return 404 (fail-closed).
    const ALT_KEY = 'YWx0ZXJuYXRlX2htYWNfZW5jcnlwdGlvbl9rZXlfMzI='; // not TEST_ENC_KEY
    const corruptSecret = await encryptHmacSecret('a'.repeat(64), buildTestKeyring(ALT_KEY));
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_corrupt_enc', ?, 'https://hooks.example.com/sphyr', '["HONEYTOKEN"]', ?, 'active', ?, ?)`,
    )
      .bind(USER_ID, corruptSecret, now, now)
      .run();

    const cookie = await seedSession('sess_h03_corrupt_01');
    const res = await authedFetch(cookie, '/webhooks/whk_corrupt_enc/test', {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(res.status).toBe(404);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('NOT_FOUND');
  });
});

describe('SUBSCRIBABLE_EVENTS', () => {
  it('GLOBAL_PAUSE is not in SUBSCRIBABLE_EVENTS', async () => {
    const { SUBSCRIBABLE_EVENTS } = await import('../../src/lib/db/console-webhooks');
    expect(SUBSCRIBABLE_EVENTS).not.toContain('GLOBAL_PAUSE');
  });
});

// ─── kind + label + Slack URL validation ─────────────────

describe('kind + label + Slack URL validation', () => {
  beforeEach(seed);

  it('POST /webhooks with kind="slack" and a valid Slack URL → 201 + response includes kind: "slack"', async () => {
    const cookie = await seedSession('sess_131_01');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.slack.com/services/TABCDE12345/BXYZ123/secret123',
        events: ['HONEYTOKEN'],
        kind: 'slack',
      }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { kind: string } }>();
    expect(body.webhook.kind).toBe('slack');
  });

  it('POST /webhooks with kind="slack" and a non-Slack URL → 400 with INVALID_REQUEST + message includes "Slack"', async () => {
    const cookie = await seedSession('sess_131_02');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/not-slack',
        events: ['HONEYTOKEN'],
        kind: 'slack',
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toMatch(/[Ss]lack/);
  });

  it('POST /webhooks with kind="slack" and a URL matching hooks.slack.com pattern → 201', async () => {
    const cookie = await seedSession('sess_131_03');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.slack.com/services/TABCDE12345/BXYZ/secret123',
        events: ['HONEYTOKEN'],
        kind: 'slack',
      }),
    });
    expect(res.status).toBe(201);
  });

  it('POST /webhooks with kind="webhook" (no Slack regex check) → 201', async () => {
    const cookie = await seedSession('sess_131_04');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        kind: 'webhook',
      }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { kind: string } }>();
    expect(body.webhook.kind).toBe('webhook');
  });

  it('POST /webhooks with kind omitted (back-compat) → 201 with kind="webhook"', async () => {
    const cookie = await seedSession('sess_131_05');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
      }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { kind: string } }>();
    expect(body.webhook.kind).toBe('webhook');
  });

  it('POST /webhooks with kind="invalid" → 400 with INVALID_REQUEST', async () => {
    const cookie = await seedSession('sess_131_06');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        kind: 'invalid',
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('POST /webhooks with label longer than 60 chars → 400 with INVALID_REQUEST', async () => {
    const cookie = await seedSession('sess_131_07');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        label: 'a'.repeat(61),
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('POST /webhooks with label exactly 60 chars → 201', async () => {
    const cookie = await seedSession('sess_131_08');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        label: 'a'.repeat(60),
      }),
    });
    expect(res.status).toBe(201);
  });

  it('POST /webhooks with label="My channel" → 201 + response.webhook.label === "My channel"', async () => {
    const cookie = await seedSession('sess_131_09');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        label: 'My channel',
      }),
    });
    expect(res.status).toBe(201);
    const body = await res.json<{ webhook: { label: string | null } }>();
    expect(body.webhook.label).toBe('My channel');
  });

  it('GET /webhooks → each row contains both kind and label fields', async () => {
    const cookie = await seedSession('sess_131_10');
    // Create a webhook
    await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
        label: 'Test label',
        kind: 'webhook',
      }),
    });
    const res = await authedFetch(cookie, '/webhooks');
    expect(res.status).toBe(200);
    const body = await res.json<{ webhooks: Record<string, unknown>[] }>();
    expect(body.webhooks).toHaveLength(1);
    expect(body.webhooks[0]).toHaveProperty('kind');
    expect(body.webhooks[0]).toHaveProperty('label');
    expect(body.webhooks[0]!.kind).toBe('webhook');
    expect(body.webhooks[0]!.label).toBe('Test label');
  });

  it('GET /webhooks — row inserted via direct D1 (simulating pre-131 row) returns kind="webhook" and label=null per migration 0030 defaults', async () => {
    const cookie = await seedSession('sess_131_11');
    // Insert directly (no kind/label specified → D1 DEFAULT applies)
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES ('whk_131_legacy', ?, 'https://hooks.example.com/legacy', '["HONEYTOKEN"]', 'sec', 'active', ?, ?)`,
    )
      .bind(USER_ID, now, now)
      .run();
    const res = await authedFetch(cookie, '/webhooks');
    expect(res.status).toBe(200);
    const body = await res.json<{ webhooks: { id: string; kind: string; label: string | null }[] }>();
    const row = body.webhooks.find((w) => w.id === 'whk_131_legacy');
    expect(row).toBeDefined();
    expect(row!.kind).toBe('webhook');
    expect(row!.label).toBeNull();
  });

  // ─── Legacy event-subscription isolation (REVIEWS Cursor HIGH 3) ─────────────

  it('POST /webhooks with events: ["BLOCK_RATE_SPIKE"] → 400 + error names BLOCK_RATE_SPIKE', async () => {
    const cookie = await seedSession('sess_131_12');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['BLOCK_RATE_SPIKE'],
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toContain('BLOCK_RATE_SPIKE');
  });

  it('POST /webhooks with events: ["FIRST_BLOCK_OF_DAY"] → 400 (legacy-path isolation)', async () => {
    const cookie = await seedSession('sess_131_13');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['FIRST_BLOCK_OF_DAY'],
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('POST /webhooks with events: ["CREDIT_EXPIRY_WARNING"] → 400 (legacy-path isolation)', async () => {
    const cookie = await seedSession('sess_131_14');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['CREDIT_EXPIRY_WARNING'],
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
  });

  it('POST /webhooks with events: ["HONEYTOKEN"] → 201 (original 5 still accepted)', async () => {
    const cookie = await seedSession('sess_131_15');
    const res = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({
        url: 'https://hooks.example.com/sphyr',
        events: ['HONEYTOKEN'],
      }),
    });
    expect(res.status).toBe(201);
  });
});

describe('POST /v1/console/webhooks/:id/rotate — rotated secret encrypted at rest [@security]', () => {
  beforeEach(async () => {
    await seed();
    // Reset the rotate rate-limit DO shard — previous RL test may have exhausted the limit.
    const rlStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`console:webhooks_rotate:${USER_ID}`));
    await rlStub._resetForTest();
  });

  it('rotated secret in response is raw 64-hex and D1 row stores enc: prefix', async () => {
    const cookie = await seedSession('sess_h03_rot_01');
    // Create a webhook
    const createRes = await authedFetch(cookie, '/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
      body: JSON.stringify({ url: 'https://hooks.example.com/sphyr', events: ['HONEYTOKEN'] }),
    });
    const { webhook } = await createRes.json<{ webhook: { id: string }; secret: string }>();

    // Rotate
    const rotateRes = await authedFetch(cookie, `/webhooks/${webhook.id}/rotate`, {
      method: 'POST',
      headers: { Origin: 'https://console.sphyr.io' },
    });
    expect(rotateRes.status).toBe(200);
    const rotateBody = await rotateRes.json<{ secret: string; rotated_at: string }>();

    // Response delivers raw 64-hex secret
    expect(rotateBody.secret).toMatch(/^[0-9a-f]{64}$/);
    expect(rotateBody.secret).not.toMatch(/^enc:/);

    // D1 row stores the AES-GCM ciphertext with enc: prefix
    const row = await env.DB.prepare('SELECT secret FROM console_webhooks WHERE id = ?')
      .bind(webhook.id)
      .first<{ secret: string }>();
    expect(row).not.toBeNull();
    expect(row!.secret).toMatch(/^enc:/);
    expect(row!.secret).not.toBe(rotateBody.secret);
  });
});
