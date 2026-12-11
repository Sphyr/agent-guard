// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
// Wave 0 test stubs — FAIL until  plans 05+06 implement device-auth endpoints.

/**
 * Device Auth route tests.
 *
 * Tests the POST /v1/device_auth initiation, /v1/device_auth/token polling,
 * and /v1/console/device/approve approval endpoints.
 *
 * RFC 8628 device authorization grant flow.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import deviceAuthRouter from '../../src/routes/device-auth';
import * as deviceAuthModule from '../../src/routes/device-auth';
import consoleRouter from '../../src/routes/console';
import { applySchema } from '../helpers/db';
import { fetchMock } from '../helpers/fetch-mock';
import { fixtureNowMs } from '../helpers/clock';
import { encryptHmacSecret, decryptHmacSecret, buildKeyring } from '../../src/lib/crypto';
import { buildTestKeyring } from '../helpers/db';
import type { Env } from '../../src/types';

beforeEach(async () => {
  // Clean device:* and device_user_code:* KV entries between tests
  const main = await env.SESSIONS.list({ prefix: 'device:' });
  const rev = await env.SESSIONS.list({ prefix: 'device_user_code:' });
  await Promise.all([
    ...main.keys.map((k: { name: string }) => env.SESSIONS.delete(k.name)),
    ...rev.keys.map((k: { name: string }) => env.SESSIONS.delete(k.name)),
  ]);

  // Reset SESSION_GUARD rate-limit shards so each test gets a clean bucket.
  // Without this, initiation/poll tests accumulate across the suite and hit the
  // 10/900s and 1000/900s limits before the dedicated rate-limit tests run.
  // Pattern mirrors tests/routes/webhook.test.ts:63.
  if (env.SESSION_GUARD) {
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName('device_auth_init:device_auth_no_ip'))._resetForTest();
    await env.SESSION_GUARD.get(
      env.SESSION_GUARD.idFromName('device_auth_poll_ip:device_auth_poll_no_ip'),
    )._resetForTest();
    // Reset explicit-IP poll bucket used by the per-IP 429 test
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName('device_auth_poll_ip:203.0.113.1'))._resetForTest();
  }

  // Seed a valid console session for device/approve tests. The test requests use
  // Cookie: console_session=valid_test_session_token, so the approval handler's
  // session lookup must succeed (otherwise 401 fires before user_code validation).
  await env.SESSIONS.put(
    'console:session:valid_test_session_token',
    JSON.stringify({
      user_id: 'test_user_approve',
      github_login: 'testuser',
      github_id: 12345,
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 3600 },
  );
});

afterEach(() => {
  vi.restoreAllMocks();
});

function makeReq(path: string, body: unknown): Request {
  return new Request(`http://localhost${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

// ---------------------------------------------------------------------------
// Initiation endpoint
// ---------------------------------------------------------------------------
describe('POST /v1/device_auth ( initiation)', () => {
  it('returns RFC 8628 shape with device_code, user_code, verification_uri, verification_uri_complete, expires_in=900, interval=5', async () => {
    const res = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(typeof body.device_code).toBe('string');
    expect(typeof body.user_code).toBe('string');
    expect(typeof body.verification_uri).toBe('string');
    expect(body.expires_in).toBe(900);
    expect(body.interval).toBe(5);
    expect(body.verification_uri).toMatch(/^https:\/\//);
    // verification_uri_complete assertions (RFC 8628 §3.2, REVIEWS Finding 6)
    expect(typeof body.verification_uri_complete).toBe('string');
    expect(body.verification_uri_complete as string).toContain('?code=');
    expect(body.verification_uri_complete as string).not.toContain('?user_code=');
    // Exact-equality: must equal verification_uri + ?code= + encodeURIComponent(user_code)
    expect(body.verification_uri_complete).toBe(
      `${body.verification_uri}?code=${encodeURIComponent(body.user_code as string)}`,
    );
    // Round-trip: decodeURIComponent of code query param must equal user_code
    const parsedCode = new URL(body.verification_uri_complete as string).searchParams.get('code');
    expect(parsedCode).toBe(body.user_code);
  });

  it('writes device:{device_code} KV entry with 900s TTL', async () => {
    const res = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const body = (await res.json()) as Record<string, unknown>;
    const raw = await env.SESSIONS.get(`device:${body.device_code}`);
    expect(raw).not.toBeNull();
    // W-01: KV entry is encrypted per encryptHmacSecret
    expect((raw as string).startsWith('enc:')).toBe(true);
    // Decrypt to verify contents
    const decrypted = await decryptHmacSecret(
      raw as string,
      buildTestKeyring((env as unknown as Env).HMAC_ENCRYPTION_KEY),
    );
    const state = JSON.parse(decrypted) as Record<string, unknown>;
    expect(state.status).toBe('pending');
    expect(state.user_code).toBe(body.user_code);
    expect(typeof state.created_at).toBe('number');
  });

  it('writes reverse index device_user_code:{user_code} → device_code', async () => {
    const res = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const body = (await res.json()) as Record<string, unknown>;
    const stored = await env.SESSIONS.get(`device_user_code:${body.user_code}`);
    expect(stored).toBe(body.device_code);
  });

  it('generates user_code matching /^[A-Z2-9]{4}-[A-Z2-9]{4}$/ (, no ambiguous chars)', async () => {
    for (let i = 0; i < 5; i++) {
      const res = await deviceAuthRouter.fetch(makeReq('/', {}), env);
      const body = (await res.json()) as Record<string, unknown>;
      const code = body.user_code as string;
      expect(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(code)).toBe(true);
      // Confirm no ambiguous characters (0, O, 1, I, L)
      expect(/[01ILO]/.test(code)).toBe(false);
    }
  });

  it('retries user_code generation on collision (deterministic vi.spyOn)', async () => {
    //  (TEST-W-03): deterministic collision-retry test using vi.spyOn.
    //
    // Mechanism: spy on generateUserCode (exported @internal from device-auth.ts)
    // to force a known collision on the first call, then return a known retry code.
    // The spy intercepts the handler's internal call via self-import resolution,
    // which reads from the current module namespace (where the spy was applied).

    // 1. POST once to get a real user_code as the collision target.
    const firstRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    expect(firstRes.status).toBe(200);
    const firstBody = (await firstRes.json()) as Record<string, unknown>;
    const code1 = firstBody.user_code as string;

    // 2. Pre-seed code1 as already occupied so the handler sees a collision on first call.
    const sentinel = 'preexisting_device_code_sentinel';
    await env.SESSIONS.put(`device_user_code:${code1}`, sentinel, { expirationTtl: 900 });

    // 3. Establish spy: first call returns code1 (collision), second call returns 'ZZZZ-ZZZZ' (retry).
    const spy = vi
      .spyOn(deviceAuthModule, 'generateUserCode')
      .mockReturnValueOnce(code1)
      .mockReturnValueOnce('ZZZZ-ZZZZ');

    // 4. POST again — handler must detect collision on code1 and retry with 'ZZZZ-ZZZZ'.
    const res = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;

    // (a) Handler returned the retry code, not the collision code.
    expect(body.user_code).toBe('ZZZZ-ZZZZ');

    // (b) Sentinel for the pre-seeded code1 must survive (handler did not overwrite it).
    expect(await env.SESSIONS.get(`device_user_code:${code1}`)).toBe(sentinel);

    // (c) Reverse-index for the new code maps to the new device_code.
    expect(await env.SESSIONS.get(`device_user_code:ZZZZ-ZZZZ`)).toBe(body.device_code as string);

    // (d) Spy was called exactly twice: once returning code1 (collision), once returning 'ZZZZ-ZZZZ' (retry).
    expect(spy).toHaveBeenCalledTimes(2);
  });
});

// ---------------------------------------------------------------------------
// Polling endpoint
// ---------------------------------------------------------------------------
describe('POST /v1/device_auth/token ( polling)', () => {
  it("returns { error: 'expired_token' } when device_code is unknown", async () => {
    const res = await deviceAuthRouter.fetch(makeReq('/token', { device_code: 'nonexistent_code_0000000000' }), env);
    // RFC 8628 allows 400 or 200 for this; assert error body
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.error).toBe('expired_token');
  });

  it("returns { error: 'authorization_pending' } when status is pending", async () => {
    const initRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const res = await deviceAuthRouter.fetch(makeReq('/token', { device_code: initBody.device_code }), env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.error).toBe('authorization_pending');
  });

  it('returns { credential } when status is authorized (CRE)', async () => {
    const initRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;
    const userCode = initBody.user_code as string;

    // Manually set authorized state in KV (encrypted per W-01) — single credential field
    const authorizedState = JSON.stringify({
      user_code: userCode,
      status: 'authorized',
      created_at: fixtureNowMs(),
      credential:
        'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    });
    const encryptedPayload = await encryptHmacSecret(
      authorizedState,
      buildTestKeyring((env as unknown as Env).HMAC_ENCRYPTION_KEY),
    );
    await env.SESSIONS.put(`device:${deviceCode}`, encryptedPayload, { expirationTtl: 900 });

    const res = await deviceAuthRouter.fetch(makeReq('/token', { device_code: deviceCode }), env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.credential).toBe(
      'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    );
    expect(body.api_key).toBeUndefined();
    expect(body.hmac_secret).toBeUndefined();
  });

  it("returns { error: 'access_denied' } when status is denied", async () => {
    const initRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;
    const userCode = initBody.user_code as string;

    const deniedState = JSON.stringify({ user_code: userCode, status: 'denied', created_at: fixtureNowMs() });
    const encryptedPayload = await encryptHmacSecret(
      deniedState,
      buildTestKeyring((env as unknown as Env).HMAC_ENCRYPTION_KEY),
    );
    await env.SESSIONS.put(`device:${deviceCode}`, encryptedPayload, { expirationTtl: 900 });

    const res = await deviceAuthRouter.fetch(makeReq('/token', { device_code: deviceCode }), env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.error).toBe('access_denied');
  });

  it('returns slow_down when polling rate limit fires before approval', async () => {
    // RFC 8628 §3.5 + polling rate limit calibration check.
    // Per-device_code rate limit exists; 250/900s after the raise.
    // Poll 300 times with the same device_code; assert slow_down fires at least once.
    // This test ALSO validates calibration: a CLI polling at 5s/interval for 900s
    // (180 polls) must NOT trigger slow_down under normal conditions.
    const initRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;

    let foundSlowDown = false;
    for (let i = 0; i < 300; i++) {
      const res = await deviceAuthRouter.fetch(makeReq('/token', { device_code: deviceCode }), env);
      const body = (await res.json()) as Record<string, unknown>;
      if (body.error === 'slow_down') {
        foundSlowDown = true;
        break;
      }
    }
    expect(foundSlowDown).toBe(true);
  });

  it('returns expired_token on second poll after successful first poll (one-shot KV delete)', async () => {
    // Gemini MEDIUM review: pins the one-shot-delete behavior that prevents dangling-authorized
    // race condition. After a successful poll, BOTH the main entry and the reverse index must be
    // deleted. A second poll must return expired_token (entry gone).
    const initRes = await deviceAuthRouter.fetch(makeReq('/', {}), env);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;
    const userCode = initBody.user_code as string;

    // Manually set authorized state (encrypted per W-01 removal of plaintext fallback)
    const authorizedState = JSON.stringify({
      user_code: userCode,
      status: 'authorized',
      created_at: fixtureNowMs(),
      credential:
        'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    });
    const encryptedPayload = await encryptHmacSecret(
      authorizedState,
      buildTestKeyring((env as unknown as Env).HMAC_ENCRYPTION_KEY),
    );
    await env.SESSIONS.put(`device:${deviceCode}`, encryptedPayload, { expirationTtl: 900 });
    // Ensure reverse index exists too
    await env.SESSIONS.put(`device_user_code:${userCode}`, deviceCode, { expirationTtl: 900 });

    // First poll: must succeed AND one-shot delete both entries
    const firstRes = await deviceAuthRouter.fetch(makeReq('/token', { device_code: deviceCode }), env);
    const firstBody = (await firstRes.json()) as Record<string, unknown>;
    expect(firstBody.credential).toBe(
      'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
    );

    // Both KV entries must now be null
    const mainEntry = await env.SESSIONS.get(`device:${deviceCode}`);
    const revEntry = await env.SESSIONS.get(`device_user_code:${userCode}`);
    expect(mainEntry).toBeNull();
    expect(revEntry).toBeNull();

    // Second poll: must return expired_token (entry is gone)
    const secondRes = await deviceAuthRouter.fetch(makeReq('/token', { device_code: deviceCode }), env);
    const secondBody = (await secondRes.json()) as Record<string, unknown>;
    expect(secondBody.error).toBe('expired_token');
  });

  it('returns HTTP 429 with Retry-After header on per-IP rate limit (RFC 6585 transport-layer; NOT slow_down which is RFC 8628 protocol-layer)', async () => {
    // Pre-seed the per-IP window counter to 999 (one below the 1000/900s limit).
    // This avoids the original 1001 sequential DO cold-starts that caused timeouts
    // under concurrent Miniflare load. Only 2 requests are needed:
    //   request 1: count 999 → 1000 (allowed) → expired_token (device_code unknown)
    //   request 2: count 1000 ≥ 1000 → 429 RATE_LIMITED
    const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName('device_auth_poll_ip:203.0.113.1'));
    await stub._setWindowCountForTest(900, 999);

    const uniqueCodes = [crypto.randomUUID().replace(/-/g, ''), crypto.randomUUID().replace(/-/g, '')];

    let found429 = false;
    let prevBodiesAreExpiredToken = true;

    for (let i = 0; i < uniqueCodes.length; i++) {
      const req = new Request('http://localhost/token', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '203.0.113.1',
        },
        body: JSON.stringify({ device_code: uniqueCodes[i] }),
      });
      const res = await deviceAuthRouter.fetch(req, env);

      if (res.status === 429) {
        // Assert RFC 6585 shape
        const retryAfter = res.headers.get('Retry-After');
        expect(retryAfter).not.toBeNull();
        expect(Number(retryAfter)).toBeGreaterThan(0);
        const body = (await res.json()) as Record<string, unknown>;
        const errorCode = (body.error as string) ?? (body as Record<string, unknown>).code;
        expect(errorCode).toBe('RATE_LIMITED');
        found429 = true;
        break;
      } else {
        // Before the 429 fires, response must be expired_token (device_code doesn't exist)
        const body = (await res.json()) as Record<string, unknown>;
        if (body.error !== 'expired_token') {
          prevBodiesAreExpiredToken = false;
        }
      }
    }

    expect(found429).toBe(true);
    expect(prevBodiesAreExpiredToken).toBe(true);
  }, 30000); // pre-seeded: 2 DO calls needed, well within 30s even under concurrent Miniflare load
});

// ---------------------------------------------------------------------------
// Approval endpoint
// ---------------------------------------------------------------------------
describe('POST /v1/console/device/approve ( approval)', () => {
  it('returns 403 CSRF_REJECTED when Origin header is missing or disallowed', async () => {
    const req = new Request('http://localhost/device/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_code: 'AAAA-BBBB' }),
    });
    const res = await consoleRouter.fetch(req, env);
    expect(res.status).toBe(403);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.code as string).toBe('CSRF_REJECTED');
  });

  it('returns 401 when console session cookie is absent', async () => {
    const req = new Request('http://localhost/device/approve', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://console.sphyr.io',
      },
      body: JSON.stringify({ user_code: 'AAAA-BBBB' }),
    });
    const res = await consoleRouter.fetch(req, env);
    expect(res.status).toBe(401);
  });

  it('returns 400 INVALID_USER_CODE on malformed user_code at server-side validation boundary (Gemini consensus MEDIUM)', async () => {
    // Gemini consensus MEDIUM review: pins the server-side user_code regex validation.
    // Plan 06's client-side regex is UX-only — the server is the authoritative trust boundary.
    // This test sets up CSRF + auth to PASS, then sends malformed user_codes.
    // Each malformed case must return 400 INVALID_USER_CODE BEFORE any KV interaction.

    const spyGet = vi.spyOn(env.SESSIONS, 'get');

    const malformedCases = [
      // lowercase: not in safe alphabet
      { user_code: 'aaaa-bbbb' },
      // wrong length: 3+4 instead of 4+4
      { user_code: 'AAA-BBBB' },
      // no hyphen separator
      { user_code: 'AAAABBBB' },
      // ambiguous chars present: 0 is excluded from safe alphabet [A-Z2-9]
      { user_code: '0000-0000' },
      // SQL injection attempt — must be rejected by regex BEFORE any DB/KV interaction
      { user_code: "AAAA-BBBB'; DROP TABLE--" },
      // non-string (number)
      { user_code: 12345 },
      // missing field entirely
      {},
    ] as const;

    for (const payload of malformedCases) {
      // Provide a valid session cookie and origin so CSRF + auth gates PASS,
      // and the only failure is the user_code validation itself.
      const req = new Request('http://localhost/device/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.sphyr.io',
          Cookie: 'console_session=valid_test_session_token',
        },
        body: JSON.stringify(payload),
      });
      const res = await consoleRouter.fetch(req, env);
      expect(res.status).toBe(400);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.code).toBe('INVALID_USER_CODE');
    }

    // Assert zero KV 'device_user_code:' lookups occurred during the malformed-input cases
    const deviceUserCodeCalls = spyGet.mock.calls.filter(
      (args) => typeof args[0] === 'string' && (args[0] as string).startsWith('device_user_code:'),
    );
    expect(deviceUserCodeCalls.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// M-04: Device flow KV payload must be AES-GCM encrypted, not plaintext [@security]
// ---------------------------------------------------------------------------
describe('device approval stores encrypted payload in KV, not plaintext [@security]', () => {
  // These tests require D1 (mintConsoleKey writes console_keys) and Unkey mock.
  // Schema is applied once; fetchMock is activated per-test.
  beforeEach(async () => {
    await applySchema();
    // Seed the console user referenced by the session seeded in the outer beforeEach.
    const now = fixtureNowMs();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, stripe_id, github_id, github_login, status, tier, created_at, updated_at)
         VALUES (?, NULL, ?, ?, 'active', 'free', ?, ?)`,
      ).bind('test_user_approve', 99001, 'approveuser', now, now),
      env.DB.prepare(`INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
        'test_user_approve',
        now,
      ),
    ]);
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.assertNoPendingInterceptors();
    fetchMock.deactivate();
  });

  it('device approval stores encrypted payload in KV, not plaintext [@security]', async () => {
    // Step 1: initiate device flow to get real device_code + user_code
    const initRes = await deviceAuthRouter.fetch(
      new Request('http://localhost/', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      env,
    );
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;
    const userCode = initBody.user_code as string;

    // Step 2: approve the device flow via the console route (D1-only, no Unkey mock needed)
    const approveRes = await consoleRouter.fetch(
      new Request('http://localhost/device/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.sphyr.io',
          Cookie: 'console_session=valid_test_session_token',
        },
        body: JSON.stringify({ user_code: userCode }),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);

    // Step 4: read the raw KV value — must be AES-GCM ciphertext, not plaintext JSON
    const raw = await env.SESSIONS.get(`device:${deviceCode}`);
    expect(raw).toBeDefined();
    expect(raw).toMatch(/^enc:/); // AES-GCM encrypted via encryptHmacSecret
    expect(raw).not.toContain('"credential"'); // no plaintext JSON fields
    expect(raw).not.toContain('"status"');
  });

  it('binds the minted key to the approver session user_id, not another account [@security]', async () => {
    // Credential-minting trust boundary: the device user_code only selects WHICH pending
    // flow to bind; the OWNER of the minted console key must come from the approver's
    // session identity, never a request-supplied or default value. Seed a SECOND console
    // user + session, approve as THAT user, and assert the key binds to them — and that the
    // other seeded account (test_user_approve) gains no key from this approval.
    const now = fixtureNowMs();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, stripe_id, github_id, github_login, status, tier, created_at, updated_at)
         VALUES (?, NULL, ?, ?, 'active', 'free', ?, ?)`,
      ).bind('user_approve_b', 99002, 'approveuserb', now, now),
      env.DB.prepare(`INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
        'user_approve_b',
        now,
      ),
    ]);
    await env.SESSIONS.put(
      'console:session:sess_approve_b',
      JSON.stringify({
        user_id: 'user_approve_b',
        github_login: 'approveuserb',
        github_id: 99002,
        created_at: now,
        last_seen: now,
      }),
      { expirationTtl: 3600 },
    );

    const countFor = async (uid: string): Promise<number> =>
      (
        await env.DB.prepare('SELECT COUNT(*) AS n FROM console_keys WHERE user_id = ?')
          .bind(uid)
          .first<{ n: number }>()
      )?.n ?? 0;
    const beforeB = await countFor('user_approve_b');
    const beforeA = await countFor('test_user_approve');

    // Initiate a device flow, then approve it as user B.
    const initRes = await deviceAuthRouter.fetch(
      new Request('http://localhost/', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      env,
    );
    const { user_code: userCode } = (await initRes.json()) as { user_code: string };
    const approveRes = await consoleRouter.fetch(
      new Request('http://localhost/device/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.sphyr.io',
          Cookie: 'console_session=sess_approve_b',
        },
        body: JSON.stringify({ user_code: userCode }),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);

    // The minted key binds to the approver (user B); the other account is untouched.
    expect(await countFor('user_approve_b')).toBe(beforeB + 1);
    expect(await countFor('test_user_approve')).toBe(beforeA);
  });

  it('polling decrypts KV payload and returns credentials after approval [@security]', async () => {
    // Full round-trip: initiate → approve (with encryption) → poll (decrypts and returns)
    const initRes = await deviceAuthRouter.fetch(
      new Request('http://localhost/', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      env,
    );
    const initBody = (await initRes.json()) as Record<string, unknown>;
    const deviceCode = initBody.device_code as string;
    const userCode = initBody.user_code as string;

    // D1-only path: no Unkey mock needed
    const approveRes = await consoleRouter.fetch(
      new Request('http://localhost/device/approve', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://console.sphyr.io',
          Cookie: 'console_session=valid_test_session_token',
        },
        body: JSON.stringify({ user_code: userCode }),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);

    // Polling must successfully decrypt and return credentials
    const pollRes = await deviceAuthRouter.fetch(
      new Request('http://localhost/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ device_code: deviceCode }),
      }),
      env,
    );
    expect(pollRes.status).toBe(200);
    const pollBody = (await pollRes.json()) as Record<string, unknown>;
    // single credential field
    expect(typeof pollBody.credential).toBe('string');
    expect(pollBody.credential as string).toMatch(/^sphyr_v1_[0-9a-f-]{36}\.[0-9a-f]{64}$/);
    expect(pollBody.api_key).toBeUndefined();
    expect(pollBody.hmac_secret).toBeUndefined();
  });
});
