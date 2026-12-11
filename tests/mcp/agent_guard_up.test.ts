import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env } from 'cloudflare:test';
import { createToolExtractor } from '../helpers/mcp';
import { registerAgentGuardUpTool } from '../../src/mcp/tools/agent_guard_up';
import { applySchema, cleanData, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_IP, TEST_SESS_TOKEN, seedSession, clearKvForKey } from '../helpers/fixtures';

type AgentGuardUpArgs = { sess_token: string };
type AgentGuardUpResult = { content: Array<{ type: string; text: string }>; isError?: boolean };

function extractHandler(ip = TEST_IP): (args: AgentGuardUpArgs) => Promise<AgentGuardUpResult> {
  return createToolExtractor<AgentGuardUpArgs, AgentGuardUpResult>(
    registerAgentGuardUpTool,
    env as unknown as Parameters<typeof registerAgentGuardUpTool>[1],
    ip,
  );
}

function parseResult(result: AgentGuardUpResult): Record<string, unknown> {
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await clearKvForKey();
});

describe('agent_guard_up', () => {
  it('returns ACTIVE status for a valid session', async () => {
    await seedSession();
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.status).toBe('ACTIVE');
    expect(body.version).toBeDefined();
    expect(body.timestamp).toBeDefined();
    expect(body.degraded_whitelist).toBeNull();
  });

  it('returns error for invalid session token', async () => {
    const handler = extractHandler();
    const result = await handler({ sess_token: '00000000-0000-4000-a000-000000000099' });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('SESS_INVALID');
  });

  it('returns error when session IP does not match', async () => {
    await seedSession({ bound_ip: '198.51.100.1' });
    const handler = extractHandler(TEST_IP); // TEST_IP != 198.51.100.1
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('SESS_IP_MISMATCH');
  });

  it('returns DEGRADED status when globally paused', async () => {
    await seedSession();
    await env.DB.prepare("UPDATE system_config SET value = 'true' WHERE key = 'global_pause'").run();
    // Also update KV cache so isGloballyPaused sees the new value
    await env.SESSIONS.put('config:global_pause', 'true');

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.status).toBe('DEGRADED');
    expect(body.degraded_whitelist).toEqual(['api.openai.com', 'api.anthropic.com']);
  });

  it('returns KEY_PAUSED error when the key is paused', async () => {
    await seedSession();
    // Insert a paused_keys record for this key
    await env.DB.prepare(
      `INSERT INTO paused_keys (key_id, user_id, paused_by, reason, paused_at)
       VALUES (?, ?, 'admin', 'test pause', ?)`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('KEY_PAUSED');
  });
});
