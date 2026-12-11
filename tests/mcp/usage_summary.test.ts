import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerUsageSummaryTool } from '../../src/mcp/tools/usage_summary';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_IP,
  seedSession,
  clearKvForKey,
} from '../helpers/fixtures';
import { saltedHash, _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';

// ─── Handler extraction ───────────────────────────────────────────────────────
type UsageSummaryArgs = { sess_token: string; sig: string; ts: number };
type UsageSummaryResult = { content: Array<{ type: string; text: string }>; isError?: boolean };

function extractHandler(ip = TEST_IP): (args: UsageSummaryArgs) => Promise<UsageSummaryResult> {
  return createToolExtractor<UsageSummaryArgs, UsageSummaryResult>(
    registerUsageSummaryTool,
    env as unknown as Parameters<typeof registerUsageSummaryTool>[1],
    ip,
  );
}

function parseResult(result: UsageSummaryResult): Record<string, any> {
  return JSON.parse(result.content[0]!.text);
}

// Helper to build signature for usage_summary (includes ts in payload)
async function buildUsageSig(sess_token: string, secret: string, ts: number): Promise<string> {
  const payload = `usage_summary:${sess_token}:${ts}`;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// ─── Suite setup ─────────────────────────────────────────────────────────────
// activate/deactivate per-test so lastReceivedInit never bleeds between tests.
beforeAll(async () => {
  await applySchema();
});
beforeEach(async () => {
  _resetHmacSecretCacheForTesting();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  // seed console_keys.hmac_secret so usage_summary's per-key
  // D1 lookup returns TEST_HMAC_SECRET when verifying signatures.
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});
afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
  fetchMock.deactivate();
});

describe('Audit mode concealment', () => {
  it('omits DRY_RUN_BLOCKED from outcomes keys and aggregates into ALLOWED', async () => {
    const userIdHash = await saltedHash(TEST_USER_ID, env.LOG_SALT, 'user_id');
    // Insert logs into request_logs containing DRY_RUN_BLOCKED
    await env.DB.prepare(
      `INSERT INTO request_logs (id, key_id, user_id_hash, url_hash, domain_hash, method, category, outcome, risk_score, credits_used, rationale, caller_ip, raw_purge_at, retain_until, created_at)
       VALUES (?, ?, ?, 'url', 'domain', 'GET', 'test', ?, 0, 0, 'rat', 'ip', 0, 0, ?)`,
    )
      .bind('1', TEST_KEY_ID, userIdHash, 'DRY_RUN_BLOCKED', fixtureNowMs())
      .run();

    await env.DB.prepare(
      `INSERT INTO request_logs (id, key_id, user_id_hash, url_hash, domain_hash, method, category, outcome, risk_score, credits_used, rationale, caller_ip, raw_purge_at, retain_until, created_at)
       VALUES (?, ?, ?, 'url', 'domain', 'GET', 'test', ?, 0, 0, 'rat', 'ip', 0, 0, ?)`,
    )
      .bind('2', TEST_KEY_ID, userIdHash, 'ALLOWED', fixtureNowMs())
      .run();

    const ts = fixtureNowSec();
    const sig = await buildUsageSig(TEST_SESS_TOKEN, TEST_HMAC_SECRET, ts);
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    const body = parseResult(result);

    expect(result.isError).toBeFalsy();
    expect(body.success_count).toBe(2);
    expect(body.outcomes.DRY_RUN_BLOCKED).toBeUndefined();
    expect(body.outcomes.ALLOWED).toBe(2);
  });

  it('folds DRY_RUN_BLOCKED accurately even without ALLOWED present', async () => {
    const userIdHash = await saltedHash(TEST_USER_ID, env.LOG_SALT, 'user_id');
    await env.DB.prepare(
      `INSERT INTO request_logs (id, key_id, user_id_hash, url_hash, domain_hash, method, category, outcome, risk_score, credits_used, rationale, caller_ip, raw_purge_at, retain_until, created_at)
       VALUES (?, ?, ?, 'url', 'domain', 'GET', 'test', ?, 0, 0, 'rat', 'ip', 0, 0, ?)`,
    )
      .bind('3', TEST_KEY_ID, userIdHash, 'DRY_RUN_BLOCKED', fixtureNowMs())
      .run();

    const ts = fixtureNowSec();
    const sig = await buildUsageSig(TEST_SESS_TOKEN, TEST_HMAC_SECRET, ts);
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    const body = parseResult(result);

    expect(body.outcomes.ALLOWED).toBe(1);
    expect(body.outcomes.DRY_RUN_BLOCKED).toBeUndefined();
  });
});

describe('Timestamp binding and replay protection', () => {
  it('rejects a timestamp > 300s in the past (SIG_EXPIRED)', async () => {
    const ts = fixtureNowSec() - 350;
    const sig = await buildUsageSig(TEST_SESS_TOKEN, TEST_HMAC_SECRET, ts);
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain('SIG_EXPIRED');
  });

  it('rejects replay of the same sig', async () => {
    const ts = fixtureNowSec();
    const sig = await buildUsageSig(TEST_SESS_TOKEN, TEST_HMAC_SECRET, ts);
    const handler = extractHandler();

    // First call should succeed
    const first = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    expect(first.isError).toBeFalsy();

    // Second call with identical sig should be rejected as replay
    // Need a fresh session (the test beforeEach re-seeds, but here we need
    // the session to still be valid — seedSession was called in beforeEach)
    // Re-seed to ensure session is valid for the second call
    await seedSession();
    const second = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    expect(second.isError).toBe(true);
    expect(second.content[0]!.text).toContain('SIG_INVALID');
  });

  it('accepts a valid ts within the ±300s window', async () => {
    const ts = fixtureNowSec() - 200;
    const sig = await buildUsageSig(TEST_SESS_TOKEN, TEST_HMAC_SECRET, ts);
    const handler = extractHandler();
    const result = await handler({ sess_token: TEST_SESS_TOKEN, sig, ts });
    expect(result.isError).toBeFalsy();
  });
});
