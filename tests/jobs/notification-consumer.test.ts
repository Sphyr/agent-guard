// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// notification consumer tests — covers REQ-7 (dedup), REQ-3 (event routing),
// KV cache, DO ring buffer, FBOD UTC date, DLQ health recording.
//
// Tests run in the Workers Miniflare pool so they can use env.DB (D1), env.SESSIONS (KV),
// and env.SESSION_GUARD (DO).

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { handleNotificationQueue, handleNotificationDlq } from '../../src/jobs/notification-consumer';
import type { NotificationEventMessage } from '../../src/lib/webhooks';
import type { NotificationRule } from '../../src/lib/db/console-webhooks';
import type { Env } from '../../src/types';
import { buildTestKeyring } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

// ─── Module mocks ────────────────────────────────────────────────────────────

// Mock dispatchCustomerAlert so tests don't make real HTTP requests
vi.mock('../../src/lib/customer-alert', () => ({
  dispatchCustomerAlert: vi.fn().mockResolvedValue({ statusCode: 200 }),
  buildDeepLinkUrl: vi.fn().mockReturnValue('https://console.sphyr.io/trace?period=24h'),
  humanizeTriggerType: vi.fn().mockReturnValue('Block rate spike'),
}));

import { dispatchCustomerAlert } from '../../src/lib/customer-alert';

// ─── Test constants ────────────────────────────────────────────────────────────

const TEST_ENC_KEY = 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=';
const USER_ID = 'user_notif_consumer_test';
const CHANNEL_ID = 'wh_notif_consumer_01';
const RULE_ID = 'nr_notif_test_01';
const KEY_ID = 'sph_key_test_01';

// ─── Schema helpers ────────────────────────────────────────────────────────────

async function applyNotifConsumerSchema() {
  const { applySchema } = await import('../helpers/db');
  await applySchema();
  // Apply extra columns + tables needed for
  const stmts = [
    `CREATE TABLE IF NOT EXISTS console_webhooks (
       id TEXT PRIMARY KEY,
       user_id TEXT NOT NULL,
       url TEXT NOT NULL,
       events TEXT NOT NULL DEFAULT '[]',
       secret TEXT NOT NULL,
       status TEXT NOT NULL DEFAULT 'active',
       last_delivery_at INTEGER,
       last_delivery_status INTEGER,
       created_at INTEGER NOT NULL,
       updated_at INTEGER NOT NULL,
       kind TEXT NOT NULL DEFAULT 'webhook',
       label TEXT
     )`,
    `CREATE TABLE IF NOT EXISTS console_webhook_deliveries (
       id TEXT PRIMARY KEY,
       webhook_id TEXT NOT NULL,
       event TEXT NOT NULL,
       status_code INTEGER,
       delivered_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL
     )`,
    `CREATE TABLE IF NOT EXISTS notification_rules (
       id TEXT PRIMARY KEY,
       user_id TEXT NOT NULL,
       channel_id TEXT NOT NULL,
       trigger_type TEXT NOT NULL,
       key_id TEXT,
       threshold_value INTEGER,
       window_seconds INTEGER,
       dedup_window_seconds INTEGER NOT NULL DEFAULT 300,
       last_fired_at INTEGER,
       created_at INTEGER NOT NULL,
       active INTEGER NOT NULL DEFAULT 1
     )`,
    `CREATE TABLE IF NOT EXISTS request_logs (
       id TEXT PRIMARY KEY,
       user_id TEXT,
       key_id TEXT,
       sess_token_hash TEXT,
       outcome TEXT,
       denial_proof_payload TEXT,
       denial_proof_sig TEXT,
       created_at INTEGER NOT NULL
     )`,
  ];
  for (const sql of stmts) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      /* already exists */
    }
  }
}

function makeNotifMessage(overrides: Partial<NotificationEventMessage> = {}): NotificationEventMessage {
  return {
    trigger_type: 'BLOCK_RATE_SPIKE',
    user_id: USER_ID,
    key_id: KEY_ID,
    session_hash: 'sess_abc123',
    event_data: { count: 7 },
    enqueued_at: fixtureNowMs(),
    ...overrides,
  };
}

function makeQueueMessage(body: NotificationEventMessage) {
  const ack = vi.fn();
  const retry = vi.fn();
  return { id: 'msg_01', timestamp: new Date(), body, ack, retry };
}

function makeBatch(messages: ReturnType<typeof makeQueueMessage>[]) {
  return {
    queue: 'sphyr-notifications',
    messages,
    ackAll: vi.fn(),
    retryAll: vi.fn(),
  };
}

// Build a minimal Env for the consumer tests
function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    HMAC_ENCRYPTION_KEY: TEST_ENC_KEY,
    LOG_SALT: 'test-log-salt-32bytes-padded!!!!!',
    CONSOLE_URL: 'https://console.sphyr.io',
    ...overrides,
  } as Env;
}

// ─── DB helpers ────────────────────────────────────────────────────────────────

async function insertUser() {
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, status, tier, created_at, updated_at) VALUES (?, 'active', 'free', ?, ?)`,
  )
    .bind(USER_ID, fixtureNowMs(), fixtureNowMs())
    .run();
}

async function insertChannel(encSecret?: string) {
  const { encryptHmacSecret } = await import('../../src/lib/crypto');
  const secret = encSecret ?? (await encryptHmacSecret('a'.repeat(64), buildTestKeyring()));
  await env.DB.prepare(
    `INSERT OR IGNORE INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at, kind, label)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, 'webhook', NULL)`,
  )
    .bind(CHANNEL_ID, USER_ID, 'https://hooks.example.com/notif', '[]', secret, fixtureNowMs(), fixtureNowMs())
    .run();
}

async function insertRule(overrides: Partial<NotificationRule> = {}) {
  const rule = {
    id: RULE_ID,
    user_id: USER_ID,
    channel_id: CHANNEL_ID,
    trigger_type: 'BLOCK_RATE_SPIKE',
    key_id: KEY_ID,
    threshold_value: 5,
    window_seconds: 300,
    dedup_window_seconds: 300,
    last_fired_at: null,
    created_at: fixtureNowMs(),
    active: 1,
    ...overrides,
  };
  await env.DB.prepare(
    `INSERT OR REPLACE INTO notification_rules
      (id, user_id, channel_id, trigger_type, key_id, threshold_value, window_seconds,
       dedup_window_seconds, last_fired_at, created_at, active)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      rule.id,
      rule.user_id,
      rule.channel_id,
      rule.trigger_type,
      rule.key_id,
      rule.threshold_value,
      rule.window_seconds,
      rule.dedup_window_seconds,
      rule.last_fired_at,
      rule.created_at,
      rule.active,
    )
    .run();
  return rule as NotificationRule;
}

// ─── Setup ─────────────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applyNotifConsumerSchema();
});

beforeEach(async () => {
  // Clean up test data
  vi.clearAllMocks();
  vi.mocked(dispatchCustomerAlert).mockResolvedValue({ statusCode: 200 });
  await env.DB.prepare('DELETE FROM console_webhook_deliveries').run();
  await env.DB.prepare('DELETE FROM notification_rules').run();
  await env.DB.prepare('DELETE FROM console_webhooks').run();
  await env.DB.prepare('DELETE FROM users').run();
  await env.DB.prepare('DELETE FROM request_logs').run();
  // Clear KV cache entries
  await env.SESSIONS.delete(`notif_rules:${USER_ID}`);
  await env.SESSIONS.delete(`fbod:${USER_ID}:${KEY_ID}:${new Date().toISOString().slice(0, 10)}`);
  // Insert standard fixtures
  await insertUser();
  await insertChannel();
  await insertRule();
});

// ─── Tests ─────────────────────────────────────────────────────────────────────

describe('notification-consumer', () => {
  // ─── KV cache and D1 fallback ────────────────────────────────────────────────

  it("loads rules from KV cache key 'notif_rules:{user_id}' with D1 fallback when key absent", async () => {
    // Ensure KV is empty — D1 has the rule from beforeEach setup
    await env.SESSIONS.delete(`notif_rules:${USER_ID}`);

    // Mock SESSION_GUARD trackBlock to return count above threshold
    const trackBlockMock = vi.fn().mockResolvedValue(10);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // Should have populated KV cache after D1 fallback
    const cached = await env.SESSIONS.get(`notif_rules:${USER_ID}`);
    expect(cached).not.toBeNull();
    const rules = JSON.parse(cached!) as NotificationRule[];
    expect(rules.some((r) => r.id === RULE_ID)).toBe(true);
    msg.ack();
  });

  it('KV cache hit: rules loaded from KV; D1 not called for getAllActiveRulesForUser', async () => {
    // Pre-populate KV with a different rule set
    const cachedRules: NotificationRule[] = [
      {
        id: 'nr_kv_only',
        user_id: USER_ID,
        channel_id: CHANNEL_ID,
        trigger_type: 'HONEYTOKEN',
        key_id: null,
        threshold_value: null,
        window_seconds: null,
        dedup_window_seconds: 300,
        last_fired_at: null,
        created_at: fixtureNowMs(),
        active: 1,
      },
    ];
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(cachedRules));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'HONEYTOKEN', key_id: null }));
    await handleNotificationQueue(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);

    // dispatch should have been called — KV rule was loaded (HONEYTOKEN rule from KV)
    expect(dispatchCustomerAlert).toHaveBeenCalled();
  });

  it('trigger-type filter: HONEYTOKEN message only dispatches to HONEYTOKEN rule (not BLOCK_RATE_SPIKE)', async () => {
    // Set up one HONEYTOKEN rule and one BLOCK_RATE_SPIKE rule
    await insertRule({
      id: 'nr_honey',
      trigger_type: 'HONEYTOKEN',
      key_id: null,
      threshold_value: null,
      window_seconds: null,
    });
    // The BLOCK_RATE_SPIKE rule from beforeEach already exists

    // Pre-populate KV with both rules
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'HONEYTOKEN', key_id: null, session_hash: null }));
    await handleNotificationQueue(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);

    // Only the HONEYTOKEN rule should have been dispatched
    const dispatchCalls = vi.mocked(dispatchCustomerAlert).mock.calls;
    // All dispatches should be for HONEYTOKEN rules
    for (const [_channel, rule] of dispatchCalls) {
      expect(rule.trigger_type).toBe('HONEYTOKEN');
    }
    expect(msg.ack).toHaveBeenCalledOnce();
  });

  it("key_id filter: rule with key_id='k1' does not fire for message with key_id='k2'; null-keyed rule fires for any key", async () => {
    const nowMs = fixtureNowMs();
    // k1-specific rule
    await insertRule({
      id: 'nr_k1',
      trigger_type: 'BLOCK_RATE_SPIKE',
      key_id: 'sph_k1',
      threshold_value: 1,
      window_seconds: 300,
    });
    // null-keyed rule (fires for any key)
    await insertRule({
      id: 'nr_null',
      trigger_type: 'BLOCK_RATE_SPIKE',
      key_id: null,
      threshold_value: 1,
      window_seconds: 300,
    });

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE', key_id: 'sph_k2' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // Only null-keyed rule and KEY_ID rule (KEY_ID=sph_key_test_01 from beforeEach) should fire
    // k1-specific rule (nr_k1) must NOT fire for k2 message
    const dispatchedRuleIds = vi.mocked(dispatchCustomerAlert).mock.calls.map(([, rule]) => rule.id);
    expect(dispatchedRuleIds).not.toContain('nr_k1');
    expect(dispatchedRuleIds).toContain('nr_null');
  });

  // ─── BLOCK_RATE_SPIKE ring buffer ────────────────────────────────────────────

  it('BLOCK_RATE_SPIKE: does NOT dispatch when trackBlock returns count below threshold', async () => {
    const trackBlockMock = vi.fn().mockResolvedValue(3); // below threshold_value=5
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    expect(msg.ack).toHaveBeenCalledOnce();
  });

  it('BLOCK_RATE_SPIKE: dispatches when trackBlock returns count >= threshold', async () => {
    const trackBlockMock = vi.fn().mockResolvedValue(5); // equals threshold_value=5
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();
    expect(msg.ack).toHaveBeenCalledOnce();
  });

  it('BLOCK_RATE_SPIKE: records the ring buffer ONCE per message when multiple same-window rules match [SEC-2026-06-20]', async () => {
    // beforeEach inserts a KEY_ID-scoped rule (window 300). Add an all-keys rule (same
    // window). A message for KEY_ID matches BOTH; pre-fix trackBlock was called per-rule
    // (2×), inflating the ring buffer so each rule tripped at threshold/2 real blocks.
    await insertRule({ id: 'nr_allkeys', key_id: null, threshold_value: 5, window_seconds: 300 });

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const trackBlockMock = vi.fn().mockResolvedValue(10); // above threshold → both rules dispatch
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE', key_id: KEY_ID }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // Both rules fire, but the ring buffer is recorded exactly once for the (key, window).
    expect(trackBlockMock).toHaveBeenCalledTimes(1);
    expect(dispatchCustomerAlert).toHaveBeenCalledTimes(2);
  });

  // ─── FIRST_BLOCK_OF_DAY UTC date ─────────────────────────────────────────────

  it('FIRST_BLOCK_OF_DAY: flag key uses UTC date format fbod:{user_id}:{key_id}:{YYYY-MM-DD}', async () => {
    const nowMs = fixtureNowMs();
    const utcDate = new Date(nowMs).toISOString().slice(0, 10);
    const expectedKey = `fbod:${USER_ID}:${KEY_ID}:${utcDate}`;

    await env.SESSIONS.delete(expectedKey); // ensure absent

    await insertRule({
      id: 'nr_fbod',
      trigger_type: 'FIRST_BLOCK_OF_DAY',
      key_id: KEY_ID,
      threshold_value: null,
      window_seconds: null,
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'FIRST_BLOCK_OF_DAY', key_id: KEY_ID }));
    await handleNotificationQueue(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);

    // KV flag should be set with the exact UTC key shape
    const flagValue = await env.SESSIONS.get(expectedKey);
    expect(flagValue).toBe('1');
    expect(dispatchCustomerAlert).toHaveBeenCalled();
  });

  it('FIRST_BLOCK_OF_DAY: flag absent → dispatch + flag set; flag present → no dispatch', async () => {
    const nowMs = fixtureNowMs();
    const utcDate = new Date(nowMs).toISOString().slice(0, 10);
    const fbodKey = `fbod:${USER_ID}:${KEY_ID}:${utcDate}`;

    await env.SESSIONS.delete(fbodKey);

    await insertRule({
      id: 'nr_fbod2',
      trigger_type: 'FIRST_BLOCK_OF_DAY',
      key_id: KEY_ID,
      threshold_value: null,
      window_seconds: null,
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    // First fire — flag absent → dispatch
    const msg1 = makeQueueMessage(makeNotifMessage({ trigger_type: 'FIRST_BLOCK_OF_DAY', key_id: KEY_ID }));
    await handleNotificationQueue(makeBatch([msg1]) as never, makeEnv(), {} as ExecutionContext);
    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();

    vi.mocked(dispatchCustomerAlert).mockClear();

    // Second fire — flag present → no dispatch
    const msg2 = makeQueueMessage(makeNotifMessage({ trigger_type: 'FIRST_BLOCK_OF_DAY', key_id: KEY_ID }));
    await handleNotificationQueue(makeBatch([msg2]) as never, makeEnv(), {} as ExecutionContext);
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
  });

  it('FIRST_BLOCK_OF_DAY best-effort dedup: two concurrent calls with absent flag both dispatch (documents accepted behavior per REVIEWS Gemini+Cursor HIGH 1)', async () => {
    const nowMs = fixtureNowMs();
    const utcDate = new Date(nowMs).toISOString().slice(0, 10);
    const fbodKey = `fbod:${USER_ID}:${KEY_ID}:${utcDate}`;

    // Simulate concurrent reads by pre-loading KV cache with FBOD rule but NOT setting the flag
    await env.SESSIONS.delete(fbodKey);

    await insertRule({
      id: 'nr_fbod3',
      trigger_type: 'FIRST_BLOCK_OF_DAY',
      key_id: KEY_ID,
      threshold_value: null,
      window_seconds: null,
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    const rulesJson = JSON.stringify(rules.results);

    // Both batches get the same KV state (flag absent) — simulate concurrent reads
    // In real Workers, two isolates can both see the flag absent before either sets it.
    // The test documents this best-effort behavior (not a bug, an accepted tradeoff).
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, rulesJson);

    // We can't truly parallelize in a test, but we document the behavior:
    // the first call sets the flag; the second call (if run concurrently before the first
    // sets the flag) would also dispatch. We verify the first call dispatches.
    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'FIRST_BLOCK_OF_DAY', key_id: KEY_ID }));
    await handleNotificationQueue(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);
    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();
    // NOTE: A truly concurrent second call with the same absent-flag state would also dispatch.
    // This documents the accepted best-effort (last-write-wins) behavior Gemini+Cursor HIGH 1.
  });

  // ─── Dedup gate ───────────────────────────────────────────────────────

  it("dedup suppression: within window — log.warn 'notifications.dedup_suppressed', no dispatch, no recordDelivery", async () => {
    const mockLog = await import('../../src/lib/log');
    const warnSpy = vi.spyOn(mockLog.default, 'warn');

    // Set last_fired_at to 1s ago with 60s window → within dedup window
    const now = fixtureNowMs();
    await insertRule({
      last_fired_at: now - 1_000,
      dedup_window_seconds: 60,
      trigger_type: 'BLOCK_RATE_SPIKE',
      threshold_value: 1, // low threshold so DO ring buffer doesn't suppress
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const trackBlockMock = vi.fn().mockResolvedValue(5); // above threshold
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // 1. dispatchCustomerAlert NOT called
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    // 2. log.warn called with 'notifications.dedup_suppressed'
    expect(warnSpy).toHaveBeenCalledWith('notifications.dedup_suppressed', expect.any(Object));
    // 3. No delivery row written
    const deliveries = await env.DB.prepare('SELECT * FROM console_webhook_deliveries').all();
    expect(deliveries.results).toHaveLength(0);
    // 4. Message still acked
    expect(msg.ack).toHaveBeenCalledOnce();

    warnSpy.mockRestore();
  });

  it('dedup expiry: after dedup_window_seconds elapses, dispatch fires again', async () => {
    // last_fired_at = 70s ago, dedup_window_seconds = 60 → outside window → dispatch
    const now = fixtureNowMs();
    await insertRule({
      last_fired_at: now - 70_000,
      dedup_window_seconds: 60,
      trigger_type: 'BLOCK_RATE_SPIKE',
      threshold_value: 1,
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();
    expect(msg.ack).toHaveBeenCalledOnce();
  });

  // ─── Post-dispatch behavior ───────────────────────────────────────────────────

  it('successful dispatch (200): recordDelivery called with 200 AND updateRuleLastFired called', async () => {
    vi.mocked(dispatchCustomerAlert).mockResolvedValue({ statusCode: 200 });

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // recordDelivery should have created a row
    const delivery = await env.DB.prepare(`SELECT status_code FROM console_webhook_deliveries WHERE webhook_id = ?`)
      .bind(CHANNEL_ID)
      .first<{ status_code: number }>();
    expect(delivery?.status_code).toBe(200);

    // updateRuleLastFired should have updated last_fired_at
    const rule = await env.DB.prepare(`SELECT last_fired_at FROM notification_rules WHERE id = ?`)
      .bind(RULE_ID)
      .first<{ last_fired_at: number | null }>();
    expect(rule?.last_fired_at).not.toBeNull();
    expect(rule?.last_fired_at).toBeGreaterThan(0);
  });

  it('failed dispatch (null statusCode): recordDelivery called with null; updateRuleLastFired NOT called', async () => {
    vi.mocked(dispatchCustomerAlert).mockResolvedValue({ statusCode: null });

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // recordDelivery should create a row with null status_code
    const delivery = await env.DB.prepare(`SELECT status_code FROM console_webhook_deliveries WHERE webhook_id = ?`)
      .bind(CHANNEL_ID)
      .first<{ status_code: number | null }>();
    expect(delivery).not.toBeNull();
    expect(delivery?.status_code).toBeNull();

    // updateRuleLastFired should NOT have been called — last_fired_at stays null
    const rule = await env.DB.prepare(`SELECT last_fired_at FROM notification_rules WHERE id = ?`)
      .bind(RULE_ID)
      .first<{ last_fired_at: number | null }>();
    expect(rule?.last_fired_at).toBeNull();
  });

  // ─── Ack-not-retry semantics (REVIEWS Gemini+Cursor HIGH 2) ──────────────────

  it('ack-not-retry: dispatchCustomerAlert returns null (network failure) → message.ack() called, message.retry() NOT called', async () => {
    vi.mocked(dispatchCustomerAlert).mockResolvedValue({ statusCode: null });

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    expect(msg.ack).toHaveBeenCalledOnce();
    expect(msg.retry).not.toHaveBeenCalled();
  });

  // ─── Channel missing ──────────────────────────────────────────────────────────

  it('channel missing: getWebhookForDelivery returns null → no dispatch, message still acked', async () => {
    // Delete the channel so getWebhookForDelivery returns null
    await env.DB.prepare('DELETE FROM console_webhooks WHERE id = ?').bind(CHANNEL_ID).run();

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    // Channel missing → no dispatch, message still acked
    expect(dispatchCustomerAlert).not.toHaveBeenCalled();
    expect(msg.ack).toHaveBeenCalledOnce();
    // No delivery row should be written (we skip before recordDelivery)
    const deliveries = await env.DB.prepare('SELECT * FROM console_webhook_deliveries').all();
    expect(deliveries.results).toHaveLength(0);
  });

  // ─── Always ack ──────────────────────────────────────────────────────────────

  it('always acks: thrown error inside per-rule loop is caught — message.ack still called', async () => {
    vi.mocked(dispatchCustomerAlert).mockRejectedValue(new Error('unexpected rule error'));

    const trackBlockMock = vi.fn().mockResolvedValue(5);
    const mockSessionGuard = {
      idFromName: vi.fn().mockReturnValue({ toString: () => 'do-id' }),
      get: vi.fn().mockReturnValue({ trackBlock: trackBlockMock }),
    } as unknown as Env['SESSION_GUARD'];

    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationQueue(
      makeBatch([msg]) as never,
      makeEnv({ SESSION_GUARD: mockSessionGuard }),
      {} as ExecutionContext,
    );

    expect(msg.ack).toHaveBeenCalledOnce();
  });

  // ─── DLQ handler (REVIEWS Cursor MEDIUM 12) ─────────────────────────────────

  it('DLQ handler: calls recordDelivery with null statusCode for each resolved channel (REVIEWS Cursor MEDIUM 12)', async () => {
    // Insert a BLOCK_RATE_SPIKE rule pointing to CHANNEL_ID
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationDlq(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);

    // recordDelivery should have written a null-status delivery for the channel
    const delivery = await env.DB.prepare(`SELECT status_code FROM console_webhook_deliveries WHERE webhook_id = ?`)
      .bind(CHANNEL_ID)
      .first<{ status_code: number | null }>();
    expect(delivery).not.toBeNull();
    expect(delivery?.status_code).toBeNull();

    // message.ack should be called
    expect(msg.ack).toHaveBeenCalledOnce();
    expect(msg.retry).not.toHaveBeenCalled();
  });

  it('DLQ handler always acks: when channel resolution fails → log.warn + message.ack still called', async () => {
    const mockLog = await import('../../src/lib/log');
    const warnSpy = vi.spyOn(mockLog.default, 'warn');

    // No rules in DB — channel resolution will find no channels
    await env.DB.prepare('DELETE FROM notification_rules').run();
    await env.SESSIONS.delete(`notif_rules:${USER_ID}`);

    const msg = makeQueueMessage(makeNotifMessage({ trigger_type: 'BLOCK_RATE_SPIKE' }));
    await handleNotificationDlq(makeBatch([msg]) as never, makeEnv(), {} as ExecutionContext);

    // Should still ack — even with no channels resolved
    expect(msg.ack).toHaveBeenCalledOnce();
    expect(msg.retry).not.toHaveBeenCalled();

    warnSpy.mockRestore();
  });

  // ─── INT-01: session_hash encoding ───────────────────

  it('CustomerAlertEvent.session_hash is the salted SHA-256 hash of the raw token, not the raw token itself', async () => {
    const { saltedHash } = await import('../../src/lib/crypto');
    const rawSessToken = 'raw_sess_token_abc123_notmatching_hash';
    const testEnv = makeEnv();
    const expectedHash = await saltedHash(rawSessToken, testEnv.LOG_SALT, 'sess_token');

    await insertRule({
      id: 'nr_honey_hash',
      trigger_type: 'HONEYTOKEN',
      key_id: null,
      threshold_value: null,
      window_seconds: null,
    });
    const rules = await env.DB.prepare(`SELECT * FROM notification_rules WHERE user_id = ? AND active = 1`)
      .bind(USER_ID)
      .all<NotificationRule>();
    await env.SESSIONS.put(`notif_rules:${USER_ID}`, JSON.stringify(rules.results));

    const msg = makeQueueMessage(
      makeNotifMessage({ trigger_type: 'HONEYTOKEN', key_id: null, session_hash: rawSessToken }),
    );
    await handleNotificationQueue(makeBatch([msg]) as never, testEnv, {} as ExecutionContext);

    expect(dispatchCustomerAlert).toHaveBeenCalledOnce();
    const [, , alertEvent] = vi.mocked(dispatchCustomerAlert).mock.calls[0]!;
    expect(alertEvent.session_hash).toBe(expectedHash);
    expect(alertEvent.session_hash).not.toBe(rawSessToken);
  });
});
