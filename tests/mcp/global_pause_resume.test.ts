import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor, type ToolResult } from '../helpers/mcp';
import { registerEmergencyStopTool } from '../../src/mcp/tools/emergency_stop';
import { registerAgentGuardUpTool } from '../../src/mcp/tools/agent_guard_up';
import { applySchema, cleanData, seedUser } from '../helpers/db';
import { TEST_USER_ID, TEST_KEY_ID, TEST_IP, TEST_SESS_TOKEN, TEST_AGENT_ID, seedSession, clearKvForKey } from '../helpers/fixtures';

// ─── Handler extraction ─────────────────────────────────────────────────────

type EmergencyStopArgs = {
  target: 'key' | 'global';
  target_key_id?: string;
  reason: string;
  action?: 'pause' | 'resume';
};

function extractEmergencyStopHandler(ip = TEST_IP): (args: EmergencyStopArgs) => Promise<ToolResult> {
  return createToolExtractor<EmergencyStopArgs, ToolResult>(
    registerEmergencyStopTool,
    env as unknown as Parameters<typeof registerEmergencyStopTool>[1],
    ip,
  );
}

function extractAgentGuardUpHandler(ip = TEST_IP): (args: { sess_token: string }) => Promise<ToolResult> {
  return createToolExtractor<{ sess_token: string }, ToolResult>(
    registerAgentGuardUpTool,
    env as unknown as Parameters<typeof registerAgentGuardUpTool>[1],
    ip,
  );
}

function parseResult(result: ToolResult): Record<string, unknown> {
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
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

describe('global pause/resume flow', () => {
  it('pausing globally sets agent_guard_up to DEGRADED', async () => {
    await seedSession();

    // 1. Verify ACTIVE state before pause
    const upHandler = extractAgentGuardUpHandler();
    const activeBefore = await upHandler({ sess_token: TEST_SESS_TOKEN });
    expect(parseResult(activeBefore).status).toBe('ACTIVE');

    // 2. Trigger global pause
    const stopHandler = extractEmergencyStopHandler();
    const pauseResult = await stopHandler({
      target: 'global',
      reason: 'scheduled maintenance',
      action: 'pause',
    });
    expect(pauseResult.isError).toBeFalsy();
    const pauseBody = parseResult(pauseResult);
    expect(pauseBody.status).toBe('GLOBAL_PAUSE_ACTIVATED');

    // 3. Verify agent_guard_up now returns DEGRADED
    const degradedResult = await upHandler({ sess_token: TEST_SESS_TOKEN });
    expect(degradedResult.isError).toBeFalsy();
    const degradedBody = parseResult(degradedResult);
    expect(degradedBody.status).toBe('DEGRADED');
    expect(degradedBody.degraded_whitelist).toEqual(['api.openai.com', 'api.anthropic.com']);
  });

  it('resuming globally restores agent_guard_up to ACTIVE', async () => {
    await seedSession();

    // 1. Pause globally
    const stopHandler = extractEmergencyStopHandler();
    await stopHandler({ target: 'global', reason: 'test', action: 'pause' });

    // 2. Resume globally
    const resumeResult = await stopHandler({
      target: 'global',
      reason: 'maintenance complete',
      action: 'resume',
    });
    expect(resumeResult.isError).toBeFalsy();
    const resumeBody = parseResult(resumeResult);
    expect(resumeBody.status).toBe('GLOBAL_PAUSE_LIFTED');

    // 3. Verify ACTIVE again
    const upHandler = extractAgentGuardUpHandler();
    const activeResult = await upHandler({ sess_token: TEST_SESS_TOKEN });
    expect(parseResult(activeResult).status).toBe('ACTIVE');
  });

  it('key pause blocks agent_guard_up for that specific key', async () => {
    // seedSession() now writes key_sess:{keyId}:{agentId} automatically.
    await seedSession();

    // Pause the key — AUTH-04: Unkey removed from pause path (D1-only)
    const stopHandler = extractEmergencyStopHandler();
    const pauseResult = await stopHandler({
      target: 'key',
      target_key_id: TEST_KEY_ID,
      reason: 'suspicious activity',
      action: 'pause',
    });
    expect(pauseResult.isError).toBeFalsy();

    // pause evicts all sessions — re-seed so agent_guard_up reaches the KEY_PAUSED check.
    // In production an agent would call audit_sess again, then get KEY_PAUSED on the next tool call.
    await seedSession();

    // agent_guard_up should return KEY_PAUSED
    const upHandler = extractAgentGuardUpHandler();
    const blockedResult = await upHandler({ sess_token: TEST_SESS_TOKEN });
    expect(blockedResult.isError).toBe(true);
    expect(parseResult(blockedResult).code).toBe('KEY_PAUSED');
  });
});
