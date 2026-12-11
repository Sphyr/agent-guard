import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { SUBSCRIBABLE_EVENTS } from '../../src/lib/db/console-webhooks';
import { env } from 'cloudflare:test';
import {
  isWebhookUrlSafe,
  checkWebhookUrlSafety,
  enqueueWebhookEvent,
  enqueueNotificationEvent,
} from '../../src/lib/webhooks';
import log from '../../src/lib/log';
import { CLOUD_METADATA_HOSTNAMES } from '../../src/lib/constants';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

describe('isWebhookUrlSafe', () => {
  beforeAll(async () => {
    // Pre-warm DNS KV cache so resolveViaDoH uses KV instead of live network.
    const { saltedHash } = await import('../../src/lib/crypto');
    const logSalt = 'test-log-salt-32bytes-padded!!!!!';
    const key = `dns:${await saltedHash('hooks.example.com', logSalt, 'dns')}`;
    await env.SESSIONS.put(key, '93.184.216.34', { expirationTtl: 300 });
  });

  it('returns true for a public HTTPS URL', async () => {
    expect(await isWebhookUrlSafe('https://hooks.example.com/webhook', env)).toBe(true);
  });

  it('returns false for localhost', async () => {
    expect(await isWebhookUrlSafe('https://localhost/webhook', env)).toBe(false);
  });

  it('returns false for a .local hostname', async () => {
    expect(await isWebhookUrlSafe('https://internal.local/webhook', env)).toBe(false);
  });

  it('returns false for a private IP literal', async () => {
    expect(await isWebhookUrlSafe('https://10.0.0.1/webhook', env)).toBe(false);
  });

  it('returns false for 169.254.169.254 (AWS metadata)', async () => {
    expect(await isWebhookUrlSafe('https://169.254.169.254/latest/meta-data', env)).toBe(false);
  });

  // Cloud metadata hostnames from CLOUD_METADATA_HOSTNAMES — centralized in src/lib/constants.ts
  it.each([...CLOUD_METADATA_HOSTNAMES])('returns false for cloud IMDS hostname: %s', async (hostname) => {
    expect(await isWebhookUrlSafe(`https://${hostname}/`, env)).toBe(false);
  });

  it('returns false for an invalid URL', async () => {
    expect(await isWebhookUrlSafe('not-a-url', env)).toBe(false);
  });
});

// REVIEW.md W-1 (2026-06-09): delivery paths must pin the fetch to the
// DoH-validated IP via cf.resolveOverride so a short-TTL DNS flip cannot swap
// the hostname to a private IP between the safety check and the connection.
describe('checkWebhookUrlSafety — DNS-rebinding pin contract [@security]', () => {
  beforeAll(async () => {
    const { saltedHash } = await import('../../src/lib/crypto');
    const logSalt = 'test-log-salt-32bytes-padded!!!!!';
    const key = `dns:${await saltedHash('hooks.example.com', logSalt, 'dns')}`;
    await env.SESSIONS.put(key, '93.184.216.34', { expirationTtl: 300 });
  });

  it('returns the resolved IP as resolveOverride for a safe hostname URL', async () => {
    const result = await checkWebhookUrlSafety('https://hooks.example.com/webhook', env);
    expect(result).toEqual({ safe: true, resolveOverride: '93.184.216.34' });
  });

  it('returns a null resolveOverride for a public IP-literal URL (no DNS to rebind)', async () => {
    const result = await checkWebhookUrlSafety('https://93.184.216.34/webhook', env);
    expect(result).toEqual({ safe: true, resolveOverride: null });
  });

  it('returns { safe: false } for a private IP literal', async () => {
    const result = await checkWebhookUrlSafety('https://10.0.0.1/webhook', env);
    expect(result).toEqual({ safe: false });
  });

  // SEC-2026-0630-03: destination port allowlist (443-only) on the webhook path.
  it('returns { safe: false } for an explicit non-443 port', async () => {
    const result = await checkWebhookUrlSafety('https://hooks.example.com:8080/webhook', env);
    expect(result).toEqual({ safe: false });
  });

  it('allows an explicit :443 port (WHATWG normalizes to default) for a safe hostname', async () => {
    const result = await checkWebhookUrlSafety('https://hooks.example.com:443/webhook', env);
    expect(result).toEqual({ safe: true, resolveOverride: '93.184.216.34' });
  });

  it('returns { safe: false } for a hostname resolving to a private IP', async () => {
    const { saltedHash } = await import('../../src/lib/crypto');
    const logSalt = 'test-log-salt-32bytes-padded!!!!!';
    const key = `dns:${await saltedHash('rebind.example.com', logSalt, 'dns')}`;
    await env.SESSIONS.put(key, '192.168.1.10', { expirationTtl: 300 });
    const result = await checkWebhookUrlSafety('https://rebind.example.com/webhook', env);
    expect(result).toEqual({ safe: false });
  });
});

const USER_ID = 'user_whe_test_01';
const WEBHOOK_ID = 'wh_test_abc123';

/** Apply the console_webhooks migration DDL (idempotent — IF NOT EXISTS throughout). */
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
      // Ignore "already exists" errors — idempotent on re-runs.
    }
  }
}

describe('enqueueWebhookEvent', () => {
  beforeAll(async () => {
    await applySchema();
    await applyConsoleMigration();
  });

  beforeEach(async () => {
    // Clean webhook tables first to avoid FK violations when resetTestState deletes users.
    await env.DB.prepare('DELETE FROM console_webhook_deliveries').run();
    await env.DB.prepare('DELETE FROM console_webhooks').run();
    await resetTestState();
    await seedUser(USER_ID);
  });

  it('enqueues one message per active subscribed webhook', async () => {
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`,
    )
      .bind(
        WEBHOOK_ID,
        USER_ID,
        'https://hooks.example.com/wh',
        '["HONEYTOKEN"]',
        'enc:dummy',
        fixtureNowMs(),
        fixtureNowMs(),
      )
      .run();

    const sentMessages: unknown[] = [];
    const mockQueue = {
      send: async (msg: unknown) => {
        sentMessages.push(msg);
      },
      sendBatch: async (msgs: Iterable<{ body: unknown }>) => {
        for (const m of msgs) sentMessages.push(m.body);
      },
    } as unknown as Queue;

    await enqueueWebhookEvent({ ...env, WEBHOOK_QUEUE: mockQueue }, USER_ID, 'HONEYTOKEN', {
      key_id_prefix: 'k1_abc123def4',
      detail: 'honeytoken_triggered:canary.test',
    });

    expect(sentMessages).toHaveLength(1);
    const msg = sentMessages[0] as { webhook_id: string; event: string };
    expect(msg.webhook_id).toBe(WEBHOOK_ID);
    expect(msg.event).toBe('HONEYTOKEN');
  });

  it('enqueues nothing when user has no subscribed webhooks', async () => {
    let sendBatchCalled = false;
    const mockQueue = {
      sendBatch: async (_msgs: Iterable<{ body: unknown }>) => {
        sendBatchCalled = true;
      },
    } as unknown as Queue;

    await enqueueWebhookEvent({ ...env, WEBHOOK_QUEUE: mockQueue }, USER_ID, 'HONEYTOKEN', {
      key_id_prefix: 'k1_abc123def4',
      detail: 'honeytoken_triggered:canary.test',
    });

    expect(sendBatchCalled).toBe(false);
  });

  it('does nothing when WEBHOOK_QUEUE binding is absent', async () => {
    await expect(
      enqueueWebhookEvent({ ...env, WEBHOOK_QUEUE: undefined as unknown as Queue }, USER_ID, 'HONEYTOKEN', {
        key_id_prefix: 'k1_abc123def4',
        detail: 'test',
      }),
    ).resolves.toBeUndefined();
  });

  it('does not enqueue for disabled webhooks', async () => {
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'disabled', ?, ?)`,
    )
      .bind(
        'wh_disabled',
        USER_ID,
        'https://hooks.example.com/wh2',
        '["HONEYTOKEN"]',
        'enc:dummy',
        fixtureNowMs(),
        fixtureNowMs(),
      )
      .run();

    let sendBatchCalled = false;
    const mockQueue = {
      sendBatch: async (_msgs: Iterable<{ body: unknown }>) => {
        sendBatchCalled = true;
      },
    } as unknown as Queue;

    await enqueueWebhookEvent({ ...env, WEBHOOK_QUEUE: mockQueue }, USER_ID, 'HONEYTOKEN', {
      key_id_prefix: 'k1_abc123def4',
      detail: 'test',
    });

    expect(sendBatchCalled).toBe(false);
  });

  it('does not enqueue for failing webhooks', async () => {
    await env.DB.prepare(
      `INSERT INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'failing', ?, ?)`,
    )
      .bind(
        'wh_failing',
        USER_ID,
        'https://hooks.example.com/wh3',
        '["HONEYTOKEN"]',
        'enc:dummy',
        fixtureNowMs(),
        fixtureNowMs(),
      )
      .run();

    let sendBatchCalled = false;
    const mockQueue = {
      sendBatch: async (_msgs: Iterable<{ body: unknown }>) => {
        sendBatchCalled = true;
      },
    } as unknown as Queue;

    await enqueueWebhookEvent({ ...env, WEBHOOK_QUEUE: mockQueue }, USER_ID, 'HONEYTOKEN', {
      key_id_prefix: 'k1_abc123def4',
      detail: 'test',
    });

    expect(sendBatchCalled).toBe(false);
  });
});

// =============================================================================
// SUBSCRIBABLE_EVENTS extension + enqueueNotificationEvent stubs
// =============================================================================

describe('SUBSCRIBABLE_EVENTS extension + enqueueNotificationEvent', () => {
  // ─── Real test (Task 2 shipped this — makes it green immediately) ──────────

  it('SUBSCRIBABLE_EVENTS has exactly 8 entries including all 3 additions', () => {
    expect(SUBSCRIBABLE_EVENTS).toHaveLength(8);
    expect(SUBSCRIBABLE_EVENTS).toContain('BLOCK_RATE_SPIKE');
    expect(SUBSCRIBABLE_EVENTS).toContain('FIRST_BLOCK_OF_DAY');
    expect(SUBSCRIBABLE_EVENTS).toContain('CREDIT_EXPIRY_WARNING');
    // Original 5 entries still present (backward compat for existing rules)
    expect(SUBSCRIBABLE_EVENTS).toContain('HONEYTOKEN');
    expect(SUBSCRIBABLE_EVENTS).toContain('ENTROPY_BLOCKED');
    expect(SUBSCRIBABLE_EVENTS).toContain('KEY_PAUSED');
    expect(SUBSCRIBABLE_EVENTS).toContain('LOW_BALANCE');
    expect(SUBSCRIBABLE_EVENTS).toContain('KEY_BUDGET_EXCEEDED');
  });

  // ─── enqueueNotificationEvent behavioral tests ──────────

  it('enqueueNotificationEvent sends a single message via NOTIFICATIONS_QUEUE.send() (not sendBatch) with correct NotificationEventMessage shape', async () => {
    const sentMessages: unknown[] = [];
    const mockQueue = {
      send: vi.fn(async (msg: unknown) => {
        sentMessages.push(msg);
      }),
    } as unknown as Queue;

    const mockEnv = { ...env, NOTIFICATIONS_QUEUE: mockQueue };
    const eventData = { key_id_prefix: 'k1_abc123def4', detail: 'block_rate_spike' };

    await enqueueNotificationEvent(
      mockEnv,
      'user_whe_test_01',
      'BLOCK_RATE_SPIKE',
      'key_abc123',
      'sess_hash_xyz',
      eventData,
    );

    // Must use .send() once — not .sendBatch() (single-message design)
    expect(mockQueue.send).toHaveBeenCalledTimes(1);
    expect(sentMessages).toHaveLength(1);

    // Verify NotificationEventMessage shape: all required fields present with correct values
    const msg = sentMessages[0] as Record<string, unknown>;
    expect(msg.trigger_type).toBe('BLOCK_RATE_SPIKE');
    expect(msg.user_id).toBe('user_whe_test_01');
    expect(msg.key_id).toBe('key_abc123');
    expect(msg.session_hash).toBe('sess_hash_xyz');
    expect(msg.event_data).toEqual(eventData);
    expect(typeof msg.enqueued_at).toBe('number');
    expect(msg.enqueued_at).toBeGreaterThan(0);

    // Must NOT have sendBatch called (wrong pattern for notification queue)
    expect((mockQueue as unknown as { sendBatch?: unknown }).sendBatch).toBeUndefined();
  });

  it("enqueueNotificationEvent warns 'notifications.queue_not_bound' and returns without throwing when NOTIFICATIONS_QUEUE binding is absent", async () => {
    const warnSpy = vi.spyOn(log, 'warn').mockImplementation(() => {});

    try {
      const mockEnv = { ...env, NOTIFICATIONS_QUEUE: undefined as unknown as Queue };

      await expect(
        enqueueNotificationEvent(mockEnv, 'user_whe_test_01', 'BLOCK_RATE_SPIKE', null, null, {}),
      ).resolves.toBeUndefined();

      expect(warnSpy).toHaveBeenCalledWith(
        'notifications.queue_not_bound',
        expect.objectContaining({ trigger_type: 'BLOCK_RATE_SPIKE', user_id: 'user_whe_test_01' }),
      );
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("enqueueNotificationEvent warns 'notifications.enqueue_failed' when queue.send() throws, without re-throwing — caller should not fail on notification errors", async () => {
    const warnSpy = vi.spyOn(log, 'warn').mockImplementation(() => {});

    try {
      const mockQueue = {
        send: vi.fn().mockRejectedValue(new Error('queue unavailable')),
      } as unknown as Queue;

      const mockEnv = { ...env, NOTIFICATIONS_QUEUE: mockQueue };

      await expect(
        enqueueNotificationEvent(mockEnv, 'user_whe_test_01', 'FIRST_BLOCK_OF_DAY', 'key_xyz', null, {
          detail: 'first block',
        }),
      ).resolves.toBeUndefined();

      expect(warnSpy).toHaveBeenCalledWith(
        'notifications.enqueue_failed',
        expect.objectContaining({ trigger_type: 'FIRST_BLOCK_OF_DAY', user_id: 'user_whe_test_01' }),
      );
    } finally {
      warnSpy.mockRestore();
    }
  });
});
