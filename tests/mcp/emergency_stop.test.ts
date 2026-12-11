import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerEmergencyStopTool } from '../../src/mcp/tools/emergency_stop';
import { applySchema, cleanData, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_IP,
  TEST_SESS_TOKEN,
  TEST_AGENT_ID,
  seedSession,
  clearKvForKey,
} from '../helpers/fixtures';

type EmergencyStopArgs = {
  target: 'key' | 'global';
  target_key_id?: string;
  reason: string;
  action?: 'pause' | 'resume';
};
type EmergencyStopResult = { content: Array<{ type: string; text: string }>; isError?: boolean };

// Session token for a second agent used in multi-agent tests
const TEST_SESS_TOKEN_2 = '00000000-0000-4000-a000-000000000002';
const TEST_AGENT_ID_1 = 'agent-001';
const TEST_AGENT_ID_2 = 'agent-002';

function extractHandler(ip = TEST_IP): (args: EmergencyStopArgs) => Promise<EmergencyStopResult> {
  return createToolExtractor<EmergencyStopArgs, EmergencyStopResult>(
    registerEmergencyStopTool,
    env as unknown as Parameters<typeof registerEmergencyStopTool>[1],
    ip,
  );
}

function parseResult(result: EmergencyStopResult): Record<string, any> {
  return JSON.parse(result.content[0]!.text);
}

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await clearKvForKey();
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('Pause path — user_id resolution (L2)', () => {
  it('writes resolved user_id to paused_keys when a live session exists [@security]', async () => {
    // Seed the session token AND the per-agent secondary index
    // so the KV cascade in emergency_stop can resolve user_id via key_sess:{keyId}:{agentId} → sess.
    await seedSession();
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });

    const handler = extractHandler();
    const result = await handler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'test pause',
      action: 'pause',
    });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.status).toBe('KEY_PAUSED');

    const row = await env.DB.prepare('SELECT user_id FROM paused_keys WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ user_id: string }>();
    expect(row).not.toBeNull();
    expect(row!.user_id).toBe(TEST_USER_ID);
  });

  it('writes null user_id when no session and no request logs exist [@security]', async () => {
    // No session seeded, no request logs — user_id cannot be resolved.
    // SQLite allows NULL in FK columns so this is safe.

    const handler = extractHandler();
    const result = await handler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'test pause null user',
      action: 'pause',
    });

    expect(result.isError).toBeFalsy();

    const row = await env.DB.prepare('SELECT user_id FROM paused_keys WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ user_id: string | null }>();
    expect(row).not.toBeNull();
    // null is the correct value for dormant keys with no resolvable owner
    expect(row!.user_id).toBeNull();
  });

  it('writes user_id resolved from console_keys when no active session [@security]', async () => {
    // No KV session; D1 fallback reads from console_keys (request_logs.user_id was replaced with user_id_hash — not reversible)
    await env.DB.prepare(
      `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'test-key', 'enc:test_secret_placeholder', ?)`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const handler = extractHandler();
    const result = await handler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'test pause via d1 fallback',
      action: 'pause',
    });

    expect(result.isError).toBeFalsy();

    const row = await env.DB.prepare('SELECT user_id FROM paused_keys WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ user_id: string }>();
    expect(row!.user_id).toBe(TEST_USER_ID);
  });
});

describe('Pause path — multi-agent session eviction [@security]', () => {
  it('evicts ALL agent sessions for the key, not just one', async () => {
    // Seed two agent sessions sharing the same key_id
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

    const handler = extractHandler();
    const result = await handler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'test multi-agent eviction',
      action: 'pause',
    });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.status).toBe('KEY_PAUSED');

    // Both session tokens must be deleted from KV
    const raw1 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    const raw2 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN_2}`);
    expect(raw1).toBeNull();
    expect(raw2).toBeNull();

    // Both index keys must be deleted
    const idx1 = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`);
    const idx2 = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_2}`);
    expect(idx1).toBeNull();
    expect(idx2).toBeNull();

    // D1 pause record must exist with correct user_id
    const row = await env.DB.prepare('SELECT user_id FROM paused_keys WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ user_id: string }>();
    expect(row!.user_id).toBe(TEST_USER_ID);
  });
});

describe('Resume path — D1-only', () => {
  it('returns KEY_RESUMED after D1 resume, makes no Unkey API call [@security]', async () => {
    // Seed a paused key row
    await env.DB.prepare(
      `INSERT INTO paused_keys (key_id, user_id, paused_by, reason, paused_at) VALUES (?, ?, 'test', 'test', ?)`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const handler = extractHandler();
    const result = await handler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'test resume ok',
      action: 'resume',
    });

    // assertNoPendingInterceptors() in afterEach confirms no Unkey call was made
    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.status).toBe('KEY_RESUMED');
  });
});
