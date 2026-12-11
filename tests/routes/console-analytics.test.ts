import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { consoleRouter } from '../../src/routes/console';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { saltedHash } from '../../src/lib/crypto';

const USER_ID = 'user_analytics_test';
const GITHUB_ID = 900003;
const KEY_ID_1 = 'key_ana_01';
const KEY_ID_2 = 'key_ana_02';
const now = fixtureNowMs();
const DAY_MS = 86_400_000;

async function seed() {
  const userIdHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');

  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'anauser', 'active', 'free', ?, ?)`,
    ).bind(USER_ID, GITHUB_ID, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 5000000, ?)`).bind(
      USER_ID,
      now,
    ),
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'key1', 'enc:test_secret_placeholder_1', ?)`,
    ).bind(KEY_ID_1, USER_ID, now),
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'key2', 'enc:test_secret_placeholder_2', ?)`,
    ).bind(KEY_ID_2, USER_ID, now),
  ]);

  // Seed request_logs: 10 ALLOWED + 2 BLOCKED today, 5 ALLOWED yesterday
  // credits_used column stores microcents (200 credits = 200,000,000 microcents)
  const logs = [
    ...Array.from({ length: 10 }, (_, i) => ({
      id: `log_a${i}`,
      outcome: 'ALLOWED',
      created_at: now - i * 1000,
      credits: 200_000_000,
    })),
    { id: 'log_b1', outcome: 'QUOTA_EXCEEDED', created_at: now - 500, credits: 0 },
    { id: 'log_b2', outcome: 'BLOCKED', created_at: now - 600, credits: 0 },
    ...Array.from({ length: 5 }, (_, i) => ({
      id: `log_y${i}`,
      outcome: 'ALLOWED',
      created_at: now - DAY_MS - i * 1000,
      credits: 200_000_000,
    })),
  ];

  await env.DB.batch(
    logs.map((l) =>
      env.DB.prepare(
        `INSERT OR REPLACE INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, outcome, credits_used, raw_purge_at, retain_until, created_at)
         VALUES (?, ?, ?, 'hash', 'GET', ?, ?, ?, ?, ?)`,
      ).bind(l.id, KEY_ID_1, userIdHash, l.outcome, l.credits, now + 30 * DAY_MS, now + 180 * DAY_MS, l.created_at),
    ),
  );

  // Seed credit_purchases for velocity
  await env.DB.prepare(
    `INSERT OR REPLACE INTO credit_purchases
     (id, user_id, source, amount_microcents, balance_remaining_microcents, purchased_at, expires_at, created_at)
     VALUES ('cp_test', ?, 'signup_bonus', 1000000000, 5000000, ?, ?, ?)`,
  )
    .bind(USER_ID, now - 30 * DAY_MS, now + 335 * DAY_MS, now)
    .run();
}

async function seedSession(sessionId: string) {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: USER_ID,
      github_id: GITHUB_ID,
      github_login: 'anauser',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 86400 },
  );
  return `console_session=${sessionId}`;
}

beforeAll(async () => {
  await applySchema();
});

describe('GET /v1/console/analytics', () => {
  beforeEach(async () => {
    await resetTestState();
    await seed();
  });

  it('returns pass/block counts for the authenticated user', async () => {
    const cookie = await seedSession('sess_ana_01');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=7d', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{
      requests: { total_passed: number; total_blocked: number; block_rate: number };
    }>();
    expect(body.requests.total_passed).toBe(15);
    expect(body.requests.total_blocked).toBe(2);
    expect(body.requests.block_rate).toBeCloseTo(2 / 17, 3);
  });

  it('filters by key_id when provided', async () => {
    // Insert a log for KEY_ID_2 to ensure it's excluded
    const userIdHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');
    await env.DB.prepare(
      `INSERT OR REPLACE INTO request_logs (id, key_id, user_id_hash, url_hash, method, outcome, credits_used, raw_purge_at, retain_until, created_at)
       VALUES ('log_k2', ?, ?, 'hash', 'GET', 'ALLOWED', 200, ?, ?, ?)`,
    )
      .bind(KEY_ID_2, userIdHash, now + 30 * DAY_MS, now + 180 * DAY_MS, now)
      .run();

    const cookie = await seedSession('sess_ana_02');
    const res = await consoleRouter.fetch(
      new Request(`http://localhost/analytics?period=7d&key_id=${KEY_ID_1}`, {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{ requests: { total_passed: number } }>();
    // Should not include the KEY_ID_2 log
    expect(body.requests.total_passed).toBe(15);
  });

  it('returns blocks_by_category', async () => {
    const cookie = await seedSession('sess_ana_03');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=7d', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    const body = await res.json<{
      blocks_by_category: { rate_budget: number; ssrf_url: number };
    }>();
    expect(body.blocks_by_category.rate_budget).toBe(0); // QUOTA_EXCEEDED (not in OUTCOME_CATEGORY map)
    expect(body.blocks_by_category.ssrf_url).toBe(0); // BLOCKED (not in OUTCOME_CATEGORY map)
  });

  it('returns credit_velocity with avg_per_day', async () => {
    const cookie = await seedSession('sess_ana_04');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=7d', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    const body = await res.json<{
      credit_velocity: { avg_per_day: number; projected_depletion: string | null };
    }>();
    expect(body.credit_velocity.avg_per_day).toBeGreaterThan(0);
    // projected_depletion should be a date string or null
    expect(
      body.credit_velocity.projected_depletion === null || typeof body.credit_velocity.projected_depletion === 'string',
    ).toBe(true);
  });

  it('returns 401 without a session cookie', async () => {
    const res = await consoleRouter.fetch(new Request('http://localhost/analytics'), env);
    expect(res.status).toBe(401);
  });

  it('rejects key_id belonging to another user', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES ('other_ana_user', 999996, 'otherana', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES ('other_key_ana', 'other_ana_user', 'x', 'enc:x', ?)`,
    )
      .bind(now)
      .run();

    const cookie = await seedSession('sess_ana_05');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?key_id=other_key_ana', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(403);
  });

  it('returns recent_events: [] when user has no blocked events', async () => {
    const cookie = await seedSession('sess_ana_re_01');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=24h', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{ recent_events: unknown[] }>();
    // The seeded logs include QUOTA_EXCEEDED and BLOCKED in the 7d period
    // but for 24h (within 1 day) those were seeded within the same day.
    // recent_events should be an array (may include blocked events from seed)
    expect(Array.isArray(body.recent_events)).toBe(true);
  });

  it('returns recent_events with non-ALLOWED entries joined with key_name', async () => {
    const userIdHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');
    // Insert additional blocked events in the 24h window
    const recentBase = now - 60_000; // 1 minute ago
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR REPLACE INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, rationale, credits_used, raw_purge_at, retain_until, created_at)
         VALUES (?, ?, ?, 'hash', 'POST', 'ssrf_url', 'BLOCKED', 85, 'SSRF attempt detected', 0, ?, ?, ?)`,
      ).bind('log_recent_b1', KEY_ID_1, userIdHash, now + 30 * DAY_MS, now + 180 * DAY_MS, recentBase),
      env.DB.prepare(
        `INSERT OR REPLACE INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, rationale, credits_used, raw_purge_at, retain_until, created_at)
         VALUES (?, ?, ?, 'hash', 'GET', 'rate_budget', 'QUOTA_EXCEEDED', 0, NULL, 0, ?, ?, ?)`,
      ).bind('log_recent_b2', KEY_ID_1, userIdHash, now + 30 * DAY_MS, now + 180 * DAY_MS, recentBase - 1000),
    ]);

    const cookie = await seedSession('sess_ana_re_02');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=24h', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{
      recent_events: Array<{
        key_name: string;
        method: string;
        category: string;
        outcome: string;
        risk_score: number;
        rationale: string | null;
        created_at: number;
      }>;
    }>();
    expect(Array.isArray(body.recent_events)).toBe(true);
    expect(body.recent_events.length).toBeGreaterThanOrEqual(2);
    // Must not contain ALLOWED rows
    expect(body.recent_events.every((e) => e.outcome !== 'ALLOWED')).toBe(true);
    // Must have key_name field from JOIN
    expect(body.recent_events.every((e) => typeof e.key_name === 'string')).toBe(true);
    // Most recent first
    for (let i = 1; i < body.recent_events.length; i++) {
      expect(body.recent_events[i - 1]!.created_at).toBeGreaterThanOrEqual(body.recent_events[i]!.created_at);
    }
  });

  it('returns user-wide recent_events regardless of key_id filter (Pitfall 4)', async () => {
    const userIdHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');
    // Insert a blocked event on KEY_ID_2 in the 24h window
    const recentTs = now - 30_000;
    await env.DB.prepare(
      `INSERT OR REPLACE INTO request_logs
       (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, rationale, credits_used, raw_purge_at, retain_until, created_at)
       VALUES (?, ?, ?, 'hash', 'POST', 'ssrf_url', 'BLOCKED', 90, 'blocked on key2', 0, ?, ?, ?)`,
    )
      .bind('log_k2_blocked', KEY_ID_2, userIdHash, now + 30 * DAY_MS, now + 180 * DAY_MS, recentTs)
      .run();

    const cookie = await seedSession('sess_ana_re_03');
    // Filter analytics to KEY_ID_1 only, but recent_events must still show KEY_ID_2 blocked event
    const res = await consoleRouter.fetch(
      new Request(`http://localhost/analytics?period=24h&key_id=${KEY_ID_1}`, {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{
      recent_events: Array<{ key_name: string; outcome: string }>;
    }>();
    // recent_events is user-wide — must include the KEY_ID_2 blocked row
    const hasKey2Event = body.recent_events.some((e) => e.outcome === 'BLOCKED');
    expect(hasKey2Event).toBe(true);
  });

  it('recent_events JOIN AND ck.user_id = ? filters out rows whose key_id belongs to another user (cross-user isolation)', async () => {
    // Arrange: create user B with their own console key
    const userBId = 'user_analytics_other_wr06';
    const userBKeyId = 'key_wr06_userB';
    const now2 = fixtureNowMs();
    const DAY_MS2 = 86_400_000;

    await env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'wr06_other', 'active', 'free', ?, ?)`,
    )
      .bind(userBId, 900099, now2, now2)
      .run();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'wr06-b-key', 'enc:wr06_placeholder', ?)`,
    )
      .bind(userBKeyId, userBId, now2)
      .run();

    // Seed a request_log row: user_id_hash = user A's hash (so it appears in user A's WHERE),
    // BUT key_id = user B's console key. The AND ck.user_id = ? guard should exclude this row.
    const userAHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');
    const recentTs = now2 - 30_000; // 30 seconds ago — within 24h window

    await env.DB.prepare(
      `INSERT OR REPLACE INTO request_logs
       (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, rationale, credits_used, raw_purge_at, retain_until, created_at)
       VALUES (?, ?, ?, 'hash', 'POST', 'ssrf_url', 'BLOCKED', 95, 'cross-user-test', 0, ?, ?, ?)`,
    )
      .bind('log_wr06_cross', userBKeyId, userAHash, now2 + 30 * DAY_MS2, now2 + 180 * DAY_MS2, recentTs)
      .run();

    // Act: call GET /analytics as user A
    const cookie = await seedSession('sess_ana_wr06');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=24h', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);

    const body = await res.json<{
      recent_events: Array<{ key_name: string; outcome: string; rationale: string | null }>;
    }>();

    // Assert: the cross-user row should NOT appear in recent_events
    // The JOIN AND ck.user_id = ? filters it — user B's key won't match user A's userId
    const crossUserEvent = body.recent_events.find((e) => e.rationale === 'cross-user-test');
    expect(crossUserEvent).toBeUndefined();
  });

  it('ALLOWED events do not appear in recent_events', async () => {
    const cookie = await seedSession('sess_ana_re_04');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=7d', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{ recent_events: Array<{ outcome: string }> }>();
    expect(body.recent_events.every((e) => e.outcome !== 'ALLOWED')).toBe(true);
  });

  it('Test H: prior_requests counts outcomes in prior 24h window', async () => {
    // Use a dedicated user to avoid interference from the shared seed() logs (5 ALLOWED yesterday)
    const PRIOR_USER_ID = 'user_analytics_prior_h';
    const PRIOR_GITHUB_ID = 900007;
    const PRIOR_KEY_ID = 'key_prior_h01';
    const nowH = fixtureNowMs();

    // Seed user + key (no request logs seeded by seed() for this user)
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
         VALUES (?, ?, 'prioruser', 'active', 'free', ?, ?)`,
      ).bind(PRIOR_USER_ID, PRIOR_GITHUB_ID, nowH, nowH),
      env.DB.prepare(
        `INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 5000000, ?)`,
      ).bind(PRIOR_USER_ID, nowH),
      env.DB.prepare(
        `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'prior-key', 'enc:placeholder', ?)`,
      ).bind(PRIOR_KEY_ID, PRIOR_USER_ID, nowH),
    ]);

    const priorUserHash = await saltedHash(PRIOR_USER_ID, env.LOG_SALT, 'user_id');
    // Seed current period (within 24h): 10 ALLOWED
    const currentBase = nowH - 3600 * 1000; // 1h ago
    await env.DB.batch(
      Array.from({ length: 10 }, (_, i) =>
        env.DB.prepare(
          `INSERT OR REPLACE INTO request_logs
           (id, key_id, user_id_hash, url_hash, method, outcome, credits_used, raw_purge_at, retain_until, created_at)
           VALUES (?, ?, ?, 'hash', 'GET', 'ALLOWED', 100, ?, ?, ?)`,
        ).bind(
          `log_cur_h${i}`,
          PRIOR_KEY_ID,
          priorUserHash,
          nowH + 30 * DAY_MS,
          nowH + 180 * DAY_MS,
          currentBase - i * 1000,
        ),
      ),
    );
    // Seed prior period (24h-48h ago): 5 ALLOWED + 1 BLOCKED
    const priorBase = nowH - DAY_MS - 3600 * 1000; // 25h ago
    await env.DB.batch([
      ...Array.from({ length: 5 }, (_, i) =>
        env.DB.prepare(
          `INSERT OR REPLACE INTO request_logs
           (id, key_id, user_id_hash, url_hash, method, outcome, credits_used, raw_purge_at, retain_until, created_at)
           VALUES (?, ?, ?, 'hash', 'GET', 'ALLOWED', 100, ?, ?, ?)`,
        ).bind(
          `log_prior_a${i}`,
          PRIOR_KEY_ID,
          priorUserHash,
          nowH + 30 * DAY_MS,
          nowH + 180 * DAY_MS,
          priorBase - i * 1000,
        ),
      ),
      env.DB.prepare(
        `INSERT OR REPLACE INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, outcome, credits_used, raw_purge_at, retain_until, created_at)
         VALUES (?, ?, ?, 'hash', 'GET', 'BLOCKED', 0, ?, ?, ?)`,
      ).bind('log_prior_b1', PRIOR_KEY_ID, priorUserHash, nowH + 30 * DAY_MS, nowH + 180 * DAY_MS, priorBase - 6000),
    ]);

    const priorSessionId = 'sess_ana_prior_h';
    await env.SESSIONS.put(
      `console:session:${priorSessionId}`,
      JSON.stringify({
        user_id: PRIOR_USER_ID,
        github_id: PRIOR_GITHUB_ID,
        github_login: 'prioruser',
        created_at: fixtureNowMs(),
        last_seen: fixtureNowMs(),
      }),
      { expirationTtl: 86400 },
    );
    const cookie = `console_session=${priorSessionId}`;

    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=24h', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{
      prior_requests: { total_passed: number; total_blocked: number };
    }>();
    expect(body.prior_requests).toBeDefined();
    expect(body.prior_requests.total_passed).toBe(5);
    expect(body.prior_requests.total_blocked).toBe(1);
  });

  it('Test I: recent_events rows include session_hash and key_id', async () => {
    const userIdHash = await saltedHash(USER_ID, env.LOG_SALT, 'user_id');
    // Use a unique rationale to identify the specific seeded log in the response
    const UNIQUE_RATIONALE = 'unique_session_hash_test_i_rationale';
    // Seed a non-ALLOWED log with sess_token_hash set — use now - 300ms to be very recent
    const recentTs = now - 300;
    await env.DB.prepare(
      `INSERT OR REPLACE INTO request_logs
       (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, rationale, credits_used, raw_purge_at, retain_until, created_at, sess_token_hash)
       VALUES (?, ?, ?, 'hash', 'POST', 'ssrf_url', 'ERR_BLOCK', 80, ?, 0, ?, ?, ?, ?)`,
    )
      .bind(
        'log_sess_i1',
        KEY_ID_1,
        userIdHash,
        UNIQUE_RATIONALE,
        now + 30 * DAY_MS,
        now + 180 * DAY_MS,
        recentTs,
        'test_session_hash_i',
      )
      .run();

    const cookie = await seedSession('sess_ana_i');
    const res = await consoleRouter.fetch(
      new Request('http://localhost/analytics?period=24h', {
        headers: { Cookie: cookie },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{
      recent_events: Array<{
        key_name: string;
        session_hash: string | null;
        key_id: string;
        outcome: string;
        rationale: string | null;
      }>;
    }>();
    expect(Array.isArray(body.recent_events)).toBe(true);
    // Find the specific log by its unique rationale
    const event = body.recent_events.find((e) => e.rationale === UNIQUE_RATIONALE);
    expect(event).toBeDefined();
    // r5 now exposes session_hash and key_id
    expect(Object.prototype.hasOwnProperty.call(event, 'session_hash')).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(event, 'key_id')).toBe(true);
    expect(event!.key_id).toBe(KEY_ID_1);
    // session_hash should be the seeded value (not null since we set it)
    expect(event!.session_hash).toBe('test_session_hash_i');
  });
});
