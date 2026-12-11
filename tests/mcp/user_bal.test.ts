import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { createToolExtractor } from '../helpers/mcp';
import { registerUserBalTool } from '../../src/mcp/tools/user_bal';
import { applySchema, cleanData, seedUser, setBalance } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { TEST_USER_ID, TEST_KEY_ID, TEST_IP, TEST_SESS_TOKEN, seedSession, clearKvForKey } from '../helpers/fixtures';

type UserBalArgs = { sess_token: string };
type UserBalResult = { content: Array<{ type: string; text: string }>; isError?: boolean };

function extractHandler(ip = TEST_IP): (args: UserBalArgs) => Promise<UserBalResult> {
  return createToolExtractor<UserBalArgs, UserBalResult>(
    registerUserBalTool,
    env as unknown as Parameters<typeof registerUserBalTool>[1],
    ip,
  );
}

function parseResult(result: UserBalResult): Record<string, unknown> {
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

describe('user_bal', () => {
  it('returns correct balance for a valid session', async () => {
    await seedSession();
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.user_id).toBe(TEST_USER_ID);
    expect(body.key_id).toBe(TEST_KEY_ID);
    expect(body.balance).toBe(10.0);
    expect(body.currency).toBe('USD');
    expect(body.low_balance_warning).toBe(false);
  });

  it('shows low balance warning when balance < $1', async () => {
    await seedSession();
    await setBalance(TEST_USER_ID, 0.5);

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.balance).toBe(0.5);
    expect(body.low_balance_warning).toBe(true);
    // F-048: was bare .toBeTruthy() — replaced with type+non-empty assertions.
    expect(typeof body.low_balance_hint).toBe('string');
    expect(body.low_balance_hint).not.toBe('');
  });

  it('returns zero balance for user with no credits', async () => {
    await seedSession();
    await setBalance(TEST_USER_ID, 0);

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body.balance).toBe(0);
    expect(body.low_balance_warning).toBe(true);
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
    const handler = extractHandler(TEST_IP);
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('SESS_IP_MISMATCH');
  });

  it('returns KEY_PAUSED error when the key is paused', async () => {
    await seedSession();
    await env.DB.prepare(
      `INSERT INTO paused_keys (key_id, user_id, paused_by, reason, paused_at)
       VALUES (?, ?, 'admin', 'test', ?)`,
    )
      .bind(TEST_KEY_ID, TEST_USER_ID, fixtureNowMs())
      .run();

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('KEY_PAUSED');
  });

  it('returns GLOBAL_PAUSE error when system is globally paused', async () => {
    await seedSession();
    await env.DB.prepare("UPDATE system_config SET value = 'true' WHERE key = 'global_pause'").run();
    await env.SESSIONS.put('config:global_pause', 'true');

    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBe(true);
    const body = parseResult(result);
    expect(body.code).toBe('GLOBAL_PAUSE');
  });

  // 13-02-02 Nyquist: overage_enabled field must not appear in user_bal response
  // (deleted as part of legacy subscription/overage model removal)
  it('does not include overage_enabled field in response (legacy overage model removed)', async () => {
    await seedSession();
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN });

    expect(result.isError).toBeFalsy();
    const body = parseResult(result);
    expect(body).not.toHaveProperty('overage_enabled');
  });
});
