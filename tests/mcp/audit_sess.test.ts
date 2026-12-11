import { describe, it, expect, vi, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../helpers/fetch-mock';
import { createToolExtractor } from '../helpers/mcp';
import { registerAuditSessTool } from '../../src/mcp/tools/audit_sess';
import { applySchema, resetTestState, seedKey, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { TEST_USER_ID, TEST_KEY_ID, TEST_HMAC_SECRET, TEST_IP, TEST_AGENT_ID } from '../helpers/fixtures';
import { buildHandshakeSig } from '../helpers/hmac';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';
import { pauseKey } from '../../src/lib/db/keys';
import { setGlobalPause } from '../../src/lib/db/config';
import * as credits from '../../src/lib/db/credits';
import { IP_BACKSTOP_RPS, DEFAULTS } from '../../src/lib/constants';
import * as cryptoLib from '../../src/lib/crypto';

// ─── Handler extraction ───────────────────────────────────────────────────────
// Same pattern as sphyr_net.test.ts: capture the registered handler.

type AuditSessArgs = {
  key_id: string;
  agent_id: string;
  ts: string;
  client_nonce: string;
  sig: string;
};

type AuditSessResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

function extractHandler(ip = TEST_IP): (args: AuditSessArgs) => Promise<AuditSessResult> {
  return createToolExtractor<AuditSessArgs, AuditSessResult>(
    registerAuditSessTool,
    env as unknown as Parameters<typeof registerAuditSessTool>[1],
    ip,
    createExecutionContext(),
  );
}

function parseResult(result: AuditSessResult): Record<string, unknown> {
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

// AUTH-08 handshake scaffolding helpers.
// Build a valid handshake args object for the canonical test key.
const TEST_TS = String(fixtureNowSec());
const TEST_CLIENT_NONCE = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';

async function buildValidHandshake(overrides: Partial<AuditSessArgs> = {}): Promise<AuditSessArgs> {
  const key_id = overrides.key_id ?? TEST_KEY_ID;
  const agent_id = overrides.agent_id ?? TEST_AGENT_ID;
  const ts = overrides.ts ?? String(fixtureNowSec());
  const client_nonce = overrides.client_nonce ?? TEST_CLIENT_NONCE;
  const sig = overrides.sig ?? (await buildHandshakeSig(key_id, agent_id, ts, client_nonce, TEST_HMAC_SECRET));
  return { key_id, agent_id, ts, client_nonce, sig };
}

// ─── Suite setup ─────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await resetTestState();
  await seedUser(TEST_USER_ID, 10.0);
  // Seed a console_keys row with the encrypted signing_secret so getHmacSecret()
  // resolves (AUTH-09 lookup). Required by the HMAC handshake verification.
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  // Seed key_flags so getKeyFlags() resolves (required after D1-only auth).
  await seedKey();
  // Reset the per-IP audit-sess rate-limit DO shard. clearKvForKey() resets
  // the key-scoped SessionGuardDO shards but NOT the ip_audit:${ip} shard
  // used by checkRateLimit() in audit_sess.ts (IP_BACKSTOP_RPS=500). Without
  // this reset the counter accumulates across tests and triggers RATE_LIMITED
  // in slow (coverage-instrumented) runs.
  if (env.SESSION_GUARD) {
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`ip_audit:${TEST_IP}`))._resetForTest();
  }
});

afterEach(async () => {
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Rate-limit gate (fires before handshake verification) ───────────────────
// This test does NOT require handshake implementation because the
// rate-limit check fires BEFORE the HMAC auth path.

describe('rate-limit gate [@security]', () => {
  it('rejects with RATE_LIMITED when per-IP audit-sess rate limit exceeded (IP_BACKSTOP_RPS=500)', async () => {
    // The handler calls checkRateLimit() with IP_BACKSTOP_RPS=500 on the ip_audit:{ip} shard.
    // DO stub pre-load pattern (Gate 2d): freeze the clock, pre-load the ip_audit shard with
    // 500 allowed calls via direct sequential DO stub calls, then invoke the handler once and
    // assert RATE_LIMITED. This avoids making 500 full handler calls (and their auth paths).
    // Frozen clock ensures all pre-load calls and the handler call share the same 1-second bucket.
    // IMPORTANT: only fake 'Date' — not 'setTimeout'. The constant-time padding in
    // audit_sess uses setTimeout(r, padMs); mocking setTimeout would cause it to
    // hang indefinitely (fake timers are not auto-advanced in this test).
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2025-01-15T12:00:00.000Z'));
    try {
      const burstIp = '203.0.113.99';
      const handler = createToolExtractor<AuditSessArgs, AuditSessResult>(
        registerAuditSessTool,
        env as unknown as Parameters<typeof registerAuditSessTool>[1],
        burstIp,
        createExecutionContext(),
      );

      // Reset the per-IP DO shard for the burst IP first, then pre-load to the ceiling.
      const ipShardKey = `ip_audit:${burstIp}`;
      const ipStub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(ipShardKey));
      await ipStub._resetForTest();
      // Pre-load 500 allowed calls sequentially — fills the shard to IP_BACKSTOP_RPS ceiling.
      // Sequential loop (not Promise.all) ensures all calls land in the same frozen 1-second bucket.
      for (let i = 0; i < IP_BACKSTOP_RPS; i++) {
        await ipStub.checkRateLimit(IP_BACKSTOP_RPS);
      }

      // The 501st call via the handler must return RATE_LIMITED.
      // Rate-limit fires before the HMAC check so the sig validity does not matter.
      // Use frozen ts consistent with the fake clock (1737000000 = approx 2025-01-16).
      const handshake = await buildValidHandshake({ ts: String(Math.floor(1737000000)) });
      const r = await handler(handshake);
      const body = parseResult(r);
      expect(body.code).toBe('RATE_LIMITED');
      const remediation = body.remediation as Record<string, unknown>;
      expect(remediation).toBeDefined();
      expect((remediation as { action?: string }).action).toBe('BACKOFF');
      const params = (remediation as { parameters?: Record<string, unknown> }).parameters;
      expect(typeof params!.retry_after_ms).toBe('number');
    } finally {
      vi.useRealTimers();
    }
  });
});

// ─── AUTH-08 handshake success (activated) ───────────────────────────

describe('AUTH-08 handshake success [@security]', () => {
  it('returns sess_token, nonce in response body after successful handshake', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake();
    const result = await handler(handshake);
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(typeof body.sess_token).toBe('string');
    expect((body.sess_token as string).length).toBeGreaterThan(0);
    expect(typeof body.nonce).toBe('string');
    expect((body.nonce as string).length).toBeGreaterThan(0);
    expect(typeof body.key_id).toBe('string');
    expect(body.key_id).toBe(TEST_KEY_ID);
    // rate_limit_remaining must NOT appear (Unkey-specific, removed per plan)
    expect(body.rate_limit_remaining).toBeUndefined();
  });

  it('omits risk_score from response body', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake();
    const result = await handler(handshake);
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.risk_score).toBeUndefined();
  });

  // ─── SESS-01: balance field (enriched response) ───────────────────────────
  it('returns balance equal to the seeded credit value', async () => {
    // beforeEach seeds TEST_USER_ID with balance=10.0 credits.
    // createUser() in audit_sess uses INSERT OR IGNORE — the pre-seeded row
    // survives unchanged, so getCreditBalance returns the seeded value.
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.balance).toBe(10.0);
  });

  // ─── SESS-02: expires_at field (ISO-8601) ─────────────────────────────────
  it('returns expires_at as a parseable ISO-8601 string', async () => {
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(typeof body.expires_at).toBe('string');
    expect(Number.isNaN(Date.parse(body.expires_at as string))).toBe(false);
  });

  // ─── SESS-03: agent_id field echoed ──────────────────────────────────────
  it('echoes agent_id supplied in handshake args', async () => {
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.agent_id).toBe(TEST_AGENT_ID);
  });
});

// ─── SESS-01 graceful degradation (W1 — transient balance read failure) ──────

describe('SESS-01 graceful balance degradation [@security]', () => {
  it('returns balance=null and still succeeds when getCreditBalance throws', async () => {
    // Spy on getCreditBalance in the credits module to simulate a transient D1 error.
    const spy = vi.spyOn(credits, 'getCreditBalance').mockRejectedValueOnce(new Error('simulated transient D1 error'));
    try {
      const handler = extractHandler();
      const result = await handler(await buildValidHandshake());
      const body = parseResult(result);
      // Handshake must still succeed (no error envelope)
      expect(result.isError).toBeFalsy();
      expect(body.code).toBeUndefined();
      // balance must degrade to null (not a number, not missing)
      expect(body.balance).toBeNull();
      // other enriched fields must still be present
      expect(typeof body.expires_at).toBe('string');
      expect(body.agent_id).toBe(TEST_AGENT_ID);
    } finally {
      spy.mockRestore();
    }
  });
});

// ─── Session atomicity (Audit Findings #1, #2) ───────────────────────────────

describe('Session atomicity', () => {
  it('secondary index exists immediately after handshake', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake();
    const result = await handler(handshake);
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const indexedToken = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID}`);
    expect(indexedToken).toBe(sessToken);
  });

  it("evicts only this agent's session on second handshake", async () => {
    const handler = extractHandler();
    const handshake1 = await buildValidHandshake({ client_nonce: '00000000-aaaa-4000-a000-000000000001' });
    const result1 = await handler(handshake1);
    const body1 = parseResult(result1);
    expect(result1.isError).toBeFalsy();
    const firstSessToken = body1.sess_token as string;

    // Verify first session is in KV
    const firstSessionData = await env.SESSIONS.get(`sess:${firstSessToken}`);
    expect(firstSessionData).toBeTruthy();

    // Do a second handshake with a fresh client_nonce for the same agent
    const handshake2 = await buildValidHandshake({ client_nonce: '00000000-bbbb-4000-a000-000000000002' });
    const result2 = await handler(handshake2);
    const body2 = parseResult(result2);
    expect(result2.isError).toBeFalsy();
    const secondSessToken = body2.sess_token as string;

    // First session should be evicted
    const evictedSession = await env.SESSIONS.get(`sess:${firstSessToken}`);
    expect(evictedSession).toBeNull();

    // Index should point to new session
    const indexedToken = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID}`);
    expect(indexedToken).toBe(secondSessToken);
  });

  it('two agents sharing one key get independent sessions', async () => {
    const AGENT_A = TEST_AGENT_ID;
    const AGENT_B = 'test-agent-02';
    const NONCE_A = '00000000-aaaa-4000-a000-000000000001';
    const NONCE_B = '00000000-bbbb-4000-a000-000000000002';

    const handlerA = extractHandler();
    const handlerB = extractHandler();

    // Agent A handshake
    const tsA = String(fixtureNowSec());
    const sigA = await buildHandshakeSig(TEST_KEY_ID, AGENT_A, tsA, NONCE_A, TEST_HMAC_SECRET);
    const resultA = await handlerA({
      key_id: TEST_KEY_ID,
      agent_id: AGENT_A,
      ts: tsA,
      client_nonce: NONCE_A,
      sig: sigA,
    });
    const bodyA = parseResult(resultA);
    expect(resultA.isError).toBeFalsy();
    const sessTokenA = bodyA.sess_token as string;

    // Agent B handshake (same key_id, different agent_id)
    // Need to reset the rate limit DO between calls for agent B (different nonce, same IP)
    if (env.SESSION_GUARD) {
      // Use the key_id shard for agent B (different nonce, so no replay issue)
      // The DO shard for replay is keyed by key_id, not agent_id. Need a unique nonce.
    }
    const tsB = String(fixtureNowSec() + 1);
    const sigB = await buildHandshakeSig(TEST_KEY_ID, AGENT_B, tsB, NONCE_B, TEST_HMAC_SECRET);
    const resultB = await handlerB({
      key_id: TEST_KEY_ID,
      agent_id: AGENT_B,
      ts: tsB,
      client_nonce: NONCE_B,
      sig: sigB,
    });
    const bodyB = parseResult(resultB);
    expect(resultB.isError).toBeFalsy();
    const sessTokenB = bodyB.sess_token as string;

    // Both sessions are different
    expect(sessTokenA).not.toBe(sessTokenB);

    // Both per-agent indices exist
    const indexA = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${AGENT_A}`);
    const indexB = await env.SESSIONS.get(`key_sess:${TEST_KEY_ID}:${AGENT_B}`);
    expect(indexA).toBe(sessTokenA);
    expect(indexB).toBe(sessTokenB);

    // Agent A session data survived (not evicted by agent B)
    const sessionDataA = await env.SESSIONS.get(`sess:${sessTokenA}`);
    expect(sessionDataA).toBeTruthy();

    // Agent B session data exists
    const sessionDataB = await env.SESSIONS.get(`sess:${sessTokenB}`);
    expect(sessionDataB).toBeTruthy();
  });
});

// ─── Constant-time padding (ASVS L2 V2) ───────────────────────────────────────────────

describe('Constant-time padding (ASVS L2 V2) [@security]', () => {
  it('handshake path takes at least HANDSHAKE_CONSTANT_TIME_MS (400ms)', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake();
    const start = performance.now();
    const result = await handler(handshake);
    const elapsed = performance.now() - start;
    expect(result.isError).toBeFalsy();
    expect(elapsed).toBeGreaterThanOrEqual(400);
  });

  it('rejected handshake (wrong sig) also pads to HANDSHAKE_CONSTANT_TIME_MS', async () => {
    const handler = extractHandler();
    const ts = String(fixtureNowSec());
    const badSig = await buildHandshakeSig(
      TEST_KEY_ID,
      TEST_AGENT_ID,
      ts,
      TEST_CLIENT_NONCE,
      'wrongsecret00000wrongsecret00000wrongsecret00000wrongsecret00000',
    );
    const handshake = {
      key_id: TEST_KEY_ID,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig: badSig,
    };
    const start = performance.now();
    const result = await handler(handshake);
    const elapsed = performance.now() - start;
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
    expect(elapsed).toBeGreaterThanOrEqual(400);
  });
});

// ─── AUTH-08 handshake rejection cases ───────────────────────────────────────

describe('AUTH-08 handshake rejection [@security]', () => {
  it('rejects AUTH_FAILED when sig is wrong (bad signing_secret)', async () => {
    const handler = extractHandler();
    const ts = String(fixtureNowSec());
    const badSig = await buildHandshakeSig(
      TEST_KEY_ID,
      TEST_AGENT_ID,
      ts,
      TEST_CLIENT_NONCE,
      'wrongsecret00000wrongsecret00000wrongsecret00000wrongsecret00000',
    );
    const result = await handler({
      key_id: TEST_KEY_ID,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig: badSig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
  });

  it('rejects AUTH_FAILED when ts is outside ±300s skew window (not SIG_EXPIRED)', async () => {
    const handler = extractHandler();
    // ts = 400s in the past — outside ±300s window
    const oldTs = String(fixtureNowSec() - 400);
    const sig = await buildHandshakeSig(TEST_KEY_ID, TEST_AGENT_ID, oldTs, TEST_CLIENT_NONCE, TEST_HMAC_SECRET);
    const result = await handler({
      key_id: TEST_KEY_ID,
      agent_id: TEST_AGENT_ID,
      ts: oldTs,
      client_nonce: TEST_CLIENT_NONCE,
      sig,
    });
    const body = parseResult(result);
    // all rejections must use AUTH_FAILED, NOT SIG_EXPIRED
    expect(body.code).toBe('AUTH_FAILED');
    expect(body.code).not.toBe('SIG_EXPIRED');
  });

  it('rejects AUTH_FAILED when replay detected (same nonce used twice)', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake({ client_nonce: '00000000-cccc-4000-a000-000000000003' });

    // First call succeeds
    const result1 = await handler(handshake);
    const body1 = parseResult(result1);
    expect(result1.isError).toBeFalsy();
    expect(body1.code).toBeUndefined(); // success has no 'code'

    // Second call with identical nonce must fail — replay
    const result2 = await handler(handshake);
    const body2 = parseResult(result2);
    expect(body2.code).toBe('AUTH_FAILED');
  });

  it('rejects AUTH_FAILED when key_id does not exist in console_keys', async () => {
    const handler = extractHandler();
    const unknownKey = 'key_unknown_does_not_exist';
    const ts = String(fixtureNowSec());
    // getHmacSecret returns '0'.repeat(64) sentinel — verifyHmac still runs, always fails
    const sig = await buildHandshakeSig(unknownKey, TEST_AGENT_ID, ts, TEST_CLIENT_NONCE, TEST_HMAC_SECRET);
    const result = await handler({
      key_id: unknownKey,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
  });

  it('rejects KEY_PAUSED when the key is paused in D1', async () => {
    await pauseKey(
      env.DB as Parameters<typeof pauseKey>[0],
      env.SESSIONS,
      TEST_KEY_ID,
      TEST_USER_ID,
      'admin_test',
      'test',
    );
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(body.code).toBe('KEY_PAUSED');
  });

  it('rejects GLOBAL_PAUSE when system is globally paused', async () => {
    await setGlobalPause(env.DB as Parameters<typeof setGlobalPause>[0], env.SESSIONS, true, 'test_admin');
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(body.code).toBe('GLOBAL_PAUSE');
  });
});

// ─── AUTH-09: D1 user_id binding ─────────────────────────────────────────────

describe('D1 user_id binding [@security]', () => {
  it('stores correct user_id from D1 console_keys in session', async () => {
    const handler = extractHandler();
    const handshake = await buildValidHandshake();
    const result = await handler(handshake);
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    expect(rawSession).toBeTruthy();
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.user_id).toBe(TEST_USER_ID);
  });

  it('rejects AUTH_FAILED when key_id has revoked_at set', async () => {
    // Set revoked_at on the console_keys row
    await env.DB.prepare(`UPDATE console_keys SET revoked_at = ? WHERE key_id = ?`)
      .bind(fixtureNowMs(), TEST_KEY_ID)
      .run();
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
  });
});

// ─── SESSION_CREATE_FAILED remediation ────────────────────────────────────────

describe('SESSION_CREATE_FAILED error envelope', () => {
  it('returns SESSION_CREATE_FAILED with BACKOFF remediation when secondary KV index write fails', async () => {
    // Spy on env.SESSIONS.put — throw on key_sess:* writes
    const origPut = env.SESSIONS.put.bind(env.SESSIONS);
    const putSpy = vi.spyOn(env.SESSIONS, 'put').mockImplementation(async (key: string, ...args: unknown[]) => {
      if (key.startsWith('key_sess:')) {
        throw new Error('KV write failure simulated');
      }
      return origPut(key, ...(args as [string, KVNamespacePutOptions?]));
    });

    try {
      const handler = extractHandler();
      const result = await handler(await buildValidHandshake());
      const body = parseResult(result);
      expect(body.code).toBe('SESSION_CREATE_FAILED');
      const remediation = body.remediation as Record<string, unknown>;
      expect(remediation.action).toBe('BACKOFF');
      const params = remediation.parameters as Record<string, unknown>;
      expect(typeof params.retry_after_ms).toBe('number');
    } finally {
      putSpy.mockRestore();
    }
  });
});

// ─── SessionData flag conditionals ───────────────────────────────────────────

describe('SessionData flag conditionals [@security]', () => {
  it('omits dry_run/has_spend_limit when default flags are set', async () => {
    // seedKey() defaults: dry_run=0, spend_limit_credits=NULL
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    // dry_run=false → stored as undefined (omitted)
    expect(session.dry_run).toBeFalsy();
    // has_spend_limit: spend_limit_credits=NULL → false → omitted
    expect(session.has_spend_limit).toBeFalsy();
  });

  it('persists dry_run=true and has_spend_limit when flags are non-default', async () => {
    await seedKey({ dry_run: 1, spend_limit_credits: 5000, hourly_limit_credits: 1000 });
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.dry_run).toBe(true);
    expect(session.has_spend_limit).toBe(true);
    expect(session.has_hourly_limit).toBe(true);
  });

  it('omits the destination allowlist fields when the key has no allowlist', async () => {
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    expect(result.isError).toBeFalsy();
    const rawSession = await env.SESSIONS.get(`sess:${parseResult(result).sess_token as string}`);
    expect(rawSession).not.toBeNull();
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.key_id).toBe(TEST_KEY_ID); // the probe read a real session
    expect('destination_allowlist' in session).toBe(false);
    expect('destination_allowlist_mode' in session).toBe(false);
  });

  it('caches the destination allowlist and MONITOR mode from key_flags into the session', async () => {
    await seedKey();
    await env.DB.prepare(
      "UPDATE key_flags SET destination_allowlist = ?, destination_allowlist_mode = 'MONITOR' WHERE key_id = ?",
    )
      .bind('["api.example.com","*.example.org"]', TEST_KEY_ID)
      .run();

    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    expect(result.isError).toBeFalsy();
    const rawSession = await env.SESSIONS.get(`sess:${parseResult(result).sess_token as string}`);
    expect(rawSession).not.toBeNull();
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.destination_allowlist).toBe('["api.example.com","*.example.org"]');
    expect(session.destination_allowlist_mode).toBe('MONITOR');
  });

  it('caches an ENFORCE allowlist without a mode field, and never widens an unknown stored mode', async () => {
    await seedKey();
    // 'AUDIT' is not a mode the gateway knows. It must not be cached as MONITOR.
    await env.DB.prepare(
      "UPDATE key_flags SET destination_allowlist = '[]', destination_allowlist_mode = 'AUDIT' WHERE key_id = ?",
    )
      .bind(TEST_KEY_ID)
      .run();

    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    expect(result.isError).toBeFalsy();
    const rawSession = await env.SESSIONS.get(`sess:${parseResult(result).sess_token as string}`);
    expect(rawSession).not.toBeNull();
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.destination_allowlist).toBe('[]');
    expect('destination_allowlist_mode' in session).toBe(false);
  });

  it('persists non-BLOCK inbound_safety_mode and non-default products_enabled', async () => {
    await seedKey({ inbound_safety_mode: 'REPORT', products_enabled: 'gateway,reasoning' });
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.inbound_safety_mode).toBe('REPORT');
    expect(session.products_enabled).toBe('gateway,reasoning');
  });
});

// ─── tool_drift_mode round-trip ───────────────────────

describe('tool_drift_mode round-trip', () => {
  it("persists tool_drift_mode='BLOCK' in response body when seeded", async () => {
    await seedKey({ tool_drift_mode: 'BLOCK' });
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.tool_drift_mode).toBe('BLOCK');
  });

  it("omits tool_drift_mode from response body when value is default 'LOG'", async () => {
    // seedKey() defaults: tool_drift_mode='LOG'
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.tool_drift_mode).toBeUndefined();
  });
});

// ─── SessionData.agent_id population ────────────────────────────

describe('SessionData.agent_id population', () => {
  it('stores verified agent_id in SessionData', async () => {
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    const sessToken = body.sess_token as string;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    const session = JSON.parse(rawSession!) as Record<string, unknown>;
    expect(session.agent_id).toBe(TEST_AGENT_ID);
  });
});

// ─── audit_sess auth-boundary mutation-sweep gaps [@security] ─────────────────
// Closes untested-but-observable security decisions surfaced by the audit_sess
// auth-boundary sweep. Each test below is
// mutation-verified: green against real code, RED against the documented mutation.
// A4 (replay) and A10 (revoked-key) are already covered above (replay-detection and
// revoked_at tests) and intentionally not duplicated here.
describe('audit_sess auth-boundary mutation-sweep gaps [@security]', () => {
  // ── A2: ts skew window is ±300s, not wider ──────────────────────────────────
  // Existing coverage only tests ts=400s old. A 301s boundary test bites window
  // WIDENING mutations (e.g. `> 300` → `> 350`) that the 400s test misses.
  it('A2: rejects AUTH_FAILED at the +301s skew boundary (window must not widen)', async () => {
    const handler = extractHandler();
    const oldTs = String(fixtureNowSec() - 301);
    const sig = await buildHandshakeSig(TEST_KEY_ID, TEST_AGENT_ID, oldTs, TEST_CLIENT_NONCE, TEST_HMAC_SECRET);
    const result = await handler({
      key_id: TEST_KEY_ID,
      agent_id: TEST_AGENT_ID,
      ts: oldTs,
      client_nonce: TEST_CLIENT_NONCE,
      sig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
  });

  // ── A13: constant-time padding holds on the pause-rejection legs ────────────
  // The valid/bad-sig padding is tested above; the key_paused and global_pause
  // early-returns have their own pad lines (the timing oracle must close there too).
  it('A13: key-paused rejection still pads to HANDSHAKE_CONSTANT_TIME_MS (≥400ms)', async () => {
    await pauseKey(
      env.DB as Parameters<typeof pauseKey>[0],
      env.SESSIONS,
      TEST_KEY_ID,
      TEST_USER_ID,
      'admin_test',
      'test',
    );
    const handler = extractHandler();
    const start = performance.now();
    const result = await handler(await buildValidHandshake());
    const elapsed = performance.now() - start;
    const body = parseResult(result);
    expect(body.code).toBe('KEY_PAUSED');
    expect(elapsed).toBeGreaterThanOrEqual(400);
  });

  it('A13: global-pause rejection still pads to HANDSHAKE_CONSTANT_TIME_MS (≥400ms)', async () => {
    await setGlobalPause(env.DB as Parameters<typeof setGlobalPause>[0], env.SESSIONS, true, 'test_admin');
    const handler = extractHandler();
    const start = performance.now();
    const result = await handler(await buildValidHandshake());
    const elapsed = performance.now() - start;
    const body = parseResult(result);
    expect(body.code).toBe('GLOBAL_PAUSE');
    expect(elapsed).toBeGreaterThanOrEqual(400);
  });

  // ── A14: claim()/verifyHmac() throw → fail-closed, no session minted ────────
  // The Promise.all([claim, verifyHmac]) is wrapped in try/catch; a throw must
  // return SIG_PROCESSING_ERROR — never fall through to mint a session.
  it('A14: fails closed with SIG_PROCESSING_ERROR (no session) when sig verification throws', async () => {
    const spy = vi.spyOn(cryptoLib, 'verifyHmac').mockRejectedValueOnce(new Error('simulated crypto failure'));
    try {
      const handler = extractHandler();
      const result = await handler(await buildValidHandshake());
      const body = parseResult(result);
      expect(body.code).toBe('SIG_PROCESSING_ERROR');
      expect(body.sess_token).toBeUndefined();
    } finally {
      spy.mockRestore();
    }
  });

  // ── A7: undecryptable hmac_secret → '0'*64 sentinel → AUTH_FAILED (not 500) ──
  // getHmacSecret catches decrypt failure and returns the sentinel so verifyHmac
  // runs (and fails) on the same path as an unknown key — never a 500/throw.
  it('A7: fails AUTH_FAILED (graceful, not 500) when stored hmac_secret is enc-prefixed but undecryptable', async () => {
    const BAD_KEY = 'key_undecryptable_a7';
    // `enc:1:AAAA` passes the startsWith('enc:') guard but the 3-byte blob is shorter
    // than a 12-byte IV + 16-byte tag, so decryptHmacSecret throws → sentinel.
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'bad-enc', 'enc:1:AAAA', ?)`,
    )
      .bind(BAD_KEY, TEST_USER_ID, fixtureNowMs())
      .run();
    const handler = extractHandler();
    const ts = String(fixtureNowSec());
    const sig = await buildHandshakeSig(BAD_KEY, TEST_AGENT_ID, ts, TEST_CLIENT_NONCE, TEST_HMAC_SECRET);
    const result = await handler({
      key_id: BAD_KEY,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
  });

  // ── A7b: SEC-2026-0630-01 — undecryptable key is NOT forgeable with the old zero-key ──
  // The former sentinel was the public constant '0'.repeat(64), used directly as the
  // verify key — so an existing, non-revoked key whose secret can't be decrypted could be
  // authenticated by signing with HMAC key "0"*64. getHmacSecret now returns a random,
  // unguessable per-isolate dummy, so this forge must FAIL. Mutation check: revert
  // getHmacSecret to `return '0'.repeat(64)` and this test goes RED (a session is minted).
  it('A7b: rejects a forged signature made with the old zero-key constant against an undecryptable key [@security]', async () => {
    const BAD_KEY = 'key_forge_a7b';
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'bad-enc', 'enc:1:AAAA', ?)`,
    )
      .bind(BAD_KEY, TEST_USER_ID, fixtureNowMs())
      .run();
    const handler = extractHandler();
    const ts = String(fixtureNowSec());
    // Attacker signs with the publicly-knowable zero-key, expecting it to be the server's sentinel.
    const forgedSig = await buildHandshakeSig(BAD_KEY, TEST_AGENT_ID, ts, TEST_CLIENT_NONCE, '0'.repeat(64));
    const result = await handler({
      key_id: BAD_KEY,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig: forgedSig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
    expect(body.sess_token).toBeUndefined();
  });

  // ── A7c: SEC-2026-0630-01 — a key with an empty ('') secret is likewise not forgeable ──
  // '' is a CHECK-permitted non-'enc:' value (legacy/default rows) → getHmacSecret returns
  // the random dummy. The realistic forge is the publicly-knowable zero-key (an empty HMAC
  // key can't even be imported by WebCrypto, so it's not a constructible attacker signature).
  it('A7c: rejects a forged zero-key signature against a key whose stored secret is empty [@security]', async () => {
    const EMPTY_KEY = 'key_forge_a7c';
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'empty-secret', '', ?)`,
    )
      .bind(EMPTY_KEY, TEST_USER_ID, fixtureNowMs())
      .run();
    const handler = extractHandler();
    const ts = String(fixtureNowSec());
    const forgedSig = await buildHandshakeSig(EMPTY_KEY, TEST_AGENT_ID, ts, TEST_CLIENT_NONCE, '0'.repeat(64));
    const result = await handler({
      key_id: EMPTY_KEY,
      agent_id: TEST_AGENT_ID,
      ts,
      client_nonce: TEST_CLIENT_NONCE,
      sig: forgedSig,
    });
    const body = parseResult(result);
    expect(body.code).toBe('AUTH_FAILED');
    expect(body.sess_token).toBeUndefined();
  });

  // NOTE: getHmacSecret's other callers (sphyr_net via 02-hmac, tool-log, usage_summary)
  // are all post-session paths — and with this fix a session can no longer be minted for
  // an undecryptable/empty key (A7b/A7c above), so they inherit the fail-closed guarantee
  // from the same chokepoint. The dummy's unguessability is unit-asserted in crypto*.test.ts.

  // ── A19: old-session eviction failure is logged & swallowed (handshake wins) ─
  // Evicting the prior session is best-effort; a KV delete failure must NOT block
  // issuing the new session.
  it('A19: handshake still succeeds when old-session eviction (KV delete) throws', async () => {
    const handler = extractHandler();
    // First handshake establishes a session + per-agent index for this agent.
    const r1 = await handler(await buildValidHandshake({ client_nonce: '00000000-1111-4000-a000-000000000011' }));
    expect(r1.isError).toBeFalsy();

    // Force the eviction delete to fail on the next (second) handshake.
    const delSpy = vi.spyOn(env.SESSIONS, 'delete').mockImplementation(async (key: string) => {
      if (key.startsWith('sess:')) throw new Error('simulated KV delete failure');
      return undefined as unknown as void;
    });
    try {
      const r2 = await handler(await buildValidHandshake({ client_nonce: '00000000-2222-4000-a000-000000000022' }));
      const body2 = parseResult(r2);
      expect(r2.isError).toBeFalsy();
      expect(body2.code).toBeUndefined();
      expect(typeof body2.sess_token).toBe('string');
    } finally {
      delSpy.mockRestore();
    }
  });

  // ── A1: per-IP rate-limit is fail-CLOSED (DO unreachable → deny, never mint) ─
  // checkRateLimit is called with failClosed=true; a DO throw must return
  // RATE_LIMITED and never fall through to issue a session.
  it('A1: fails closed (RATE_LIMITED, no session) when the rate-limit DO is unreachable', async () => {
    // Mock only the FIRST SESSION_GUARD.get (the rate-limit shard) so the replay
    // claim later uses the real DO; the rate-limit get returns a throwing stub.
    const getSpy = vi
      .spyOn(env.SESSION_GUARD, 'get')
      .mockImplementationOnce(
        () =>
          ({ checkRateLimit: () => Promise.reject(new Error('DO unreachable')) }) as unknown as ReturnType<
            typeof env.SESSION_GUARD.get
          >,
      );
    try {
      const handler = extractHandler();
      const result = await handler(await buildValidHandshake());
      const body = parseResult(result);
      expect(body.code).toBe('RATE_LIMITED');
      expect(body.sess_token).toBeUndefined();
    } finally {
      getSpy.mockRestore();
    }
  });

  // ── B5: expires_in_sec reflects the resolved SESSION_TTL_SEC ────────────────
  // The api pool binds SESSION_TTL_SEC=1800 (wrangler.api.toml), which equals
  // DEFAULTS.SESSION_TTL_SEC, so the parse path and the `|| DEFAULTS` fallback both
  // resolve to the same value. Pin it so a changed TTL parse/derivation is observable.
  it('B5: expires_in_sec equals the resolved SESSION_TTL_SEC (1800)', async () => {
    const handler = extractHandler();
    const result = await handler(await buildValidHandshake());
    const body = parseResult(result);
    expect(result.isError).toBeFalsy();
    expect(body.expires_in_sec).toBe(DEFAULTS.SESSION_TTL_SEC);
  });
});
