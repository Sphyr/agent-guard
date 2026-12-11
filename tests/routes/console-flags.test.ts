import { env } from 'cloudflare:test';
import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { consoleRouter } from '../../src/routes/console';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { TEST_AGENT_ID } from '../helpers/fixtures';

const USER_ID = 'user_flags_test';
const GITHUB_ID = 900001;
const KEY_ID = 'key_flags_test_01';
const now = fixtureNowMs();

async function seed() {
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'flagsuser', 'active', 'free', ?, ?)`,
    ).bind(USER_ID, GITHUB_ID, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      USER_ID,
      now,
    ),
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'test-key', 'enc:test_secret_placeholder', ?)`,
    ).bind(KEY_ID, USER_ID, now),
  ]);
}

async function seedSession(sessionId: string) {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: USER_ID,
      github_id: GITHUB_ID,
      github_login: 'flagsuser',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 86400 },
  );
  return `console_session=${sessionId}`;
}

function authedPatch(cookie: string, keyId: string, body: unknown) {
  return consoleRouter.fetch(
    new Request(`http://localhost/keys/${keyId}/flags`, {
      method: 'PATCH',
      headers: {
        Cookie: cookie,
        'Content-Type': 'application/json',
        Origin: 'https://console.sphyr.io',
      },
      body: JSON.stringify(body),
    }),
    env,
  );
}

beforeAll(async () => {
  await applySchema();
});

describe('PATCH /v1/console/keys/:id/flags', () => {
  beforeEach(async () => {
    await env.DB.prepare('DELETE FROM key_flags').run();
    await env.DB.prepare('DELETE FROM console_keys').run();
    await resetTestState();
    await seed();
  });

  it('sets spend cap on a key', async () => {
    const cookie = await seedSession('sess_flags_01');
    const res = await authedPatch(cookie, KEY_ID, { spend_cap_credits: 5 });
    expect(res.status).toBe(200);
    const body = await res.json<{ ok: boolean }>();
    expect(body.ok).toBe(true);

    const row = await env.DB.prepare('SELECT spend_limit_credits FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ spend_limit_credits: number }>();
    expect(row?.spend_limit_credits).toBe(1_000); // 5 credits × 200 microcents/credit = 1,000 microcents
  });

  it('removes spend cap when null is passed', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO key_flags (key_id, spend_limit_credits, updated_at, updated_by)
       VALUES (?, 5000000, ?, 'system')`,
    )
      .bind(KEY_ID, now)
      .run();

    const cookie = await seedSession('sess_flags_02');
    const res = await authedPatch(cookie, KEY_ID, { spend_cap_credits: null });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT spend_limit_credits FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ spend_limit_credits: number | null }>();
    expect(row?.spend_limit_credits).toBeNull();
  });

  it('enables audit mode', async () => {
    const cookie = await seedSession('sess_flags_03');
    const res = await authedPatch(cookie, KEY_ID, { dry_run: true });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT dry_run FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ dry_run: number }>();
    expect(row?.dry_run).toBe(1);
  });

  it('returns 404 for a key not owned by this user', async () => {
    // Must create the foreign-key parent row first
    await env.DB.prepare(
      `INSERT OR IGNORE INTO users (id, status, tier, created_at, updated_at) VALUES ('other_user', 'active', 'free', ?, ?)`,
    )
      .bind(now, now)
      .run();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES ('other_key', 'other_user', 'other', 'enc:x', ?)`,
    )
      .bind(now)
      .run();

    const cookie = await seedSession('sess_flags_04');
    const res = await authedPatch(cookie, 'other_key', { dry_run: true });
    expect(res.status).toBe(404);
  });

  it('returns 400 for an empty patch body', async () => {
    const cookie = await seedSession('sess_flags_05');
    const res = await authedPatch(cookie, KEY_ID, {});
    expect(res.status).toBe(400);
  });

  it('returns 403 for missing CSRF origin', async () => {
    const cookie = await seedSession('sess_flags_06');
    const res = await consoleRouter.fetch(
      new Request(`http://localhost/keys/${KEY_ID}/flags`, {
        method: 'PATCH',
        headers: { Cookie: cookie, 'Content-Type': 'application/json' },
        body: JSON.stringify({ dry_run: true }),
      }),
      env,
    );
    expect(res.status).toBe(403);
  });

  it('returns 401 without a session cookie', async () => {
    const res = await consoleRouter.fetch(
      new Request(`http://localhost/keys/${KEY_ID}/flags`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Origin: 'https://console.sphyr.io' },
        body: JSON.stringify({ dry_run: true }),
      }),
      env,
    );
    expect(res.status).toBe(401);
  });

  it('sets inbound safety mode', async () => {
    const cookie = await seedSession('sess_flags_08');
    const res = await authedPatch(cookie, KEY_ID, { inbound_safety_mode: 'BLOCK' });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT inbound_safety_mode FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ inbound_safety_mode: string }>();
    expect(row?.inbound_safety_mode).toBe('BLOCK');
  });

  it('returns 400 for invalid inbound_safety_mode value', async () => {
    const cookie = await seedSession('sess_flags_09');
    const res = await authedPatch(cookie, KEY_ID, { inbound_safety_mode: 'DENY' });
    expect(res.status).toBe(400);
  });

  it('sets tool_drift_mode to BLOCK', async () => {
    const cookie = await seedSession('sess_flags_10');
    const res = await authedPatch(cookie, KEY_ID, { tool_drift_mode: 'BLOCK' });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT tool_drift_mode FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ tool_drift_mode: string }>();
    expect(row?.tool_drift_mode).toBe('BLOCK');
  });

  it('returns 400 for invalid tool_drift_mode value', async () => {
    const cookie = await seedSession('sess_flags_11');
    const res = await authedPatch(cookie, KEY_ID, { tool_drift_mode: 'INVALID' });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_INPUT');
  });

  it('sets products_enabled to gateway,trace', async () => {
    const cookie = await seedSession('sess_flags_12');
    const res = await authedPatch(cookie, KEY_ID, { products_enabled: 'gateway,trace' });
    expect(res.status).toBe(200);

    const row = await env.DB.prepare('SELECT products_enabled FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ products_enabled: string }>();
    expect(row?.products_enabled).toBe('gateway,trace');
  });

  it('returns 400 for invalid products_enabled value (not in allowlist)', async () => {
    const cookie = await seedSession('sess_flags_13');
    const res = await authedPatch(cookie, KEY_ID, { products_enabled: 'malicious' });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('INVALID_INPUT');
  });

  it('returns 400 for empty patch body with updated error listing all 5 fields', async () => {
    const cookie = await seedSession('sess_flags_14');
    const res = await authedPatch(cookie, KEY_ID, {});
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_REQUEST');
    expect(body.message).toContain('tool_drift_mode');
    expect(body.message).toContain('products_enabled');
  });

  it('(HIGH-2) bustSession invalidates KV-cached agent session after successful PATCH', async () => {
    // Seed a KV agent session entry mimicking audit_sess cache shape
    const sessToken = 'test_sess_token_bust_01';
    const sessionData = {
      key_id: KEY_ID,
      user_id: USER_ID,
      risk_score: 0,
      created_at: fixtureNowMs() - 60_000,
      nonce: 'test-nonce-bust',
      dry_run: false,
      inbound_safety_mode: 'BLOCK',
      products_enabled: 'gateway',
      tool_drift_mode: 'LOG',
    };
    await env.SESSIONS.put(`key_sess:${KEY_ID}:${TEST_AGENT_ID}`, sessToken); // shape
    await env.SESSIONS.put(`key_sess:${KEY_ID}`, sessToken); // compat: current bustSession reads old format; removed when ships
    await env.SESSIONS.put(`sess:${sessToken}`, JSON.stringify(sessionData), { expirationTtl: 86400 });

    const cookie = await seedSession('sess_flags_15');
    const res = await authedPatch(cookie, KEY_ID, {
      dry_run: true,
      products_enabled: 'gateway,trace',
      tool_drift_mode: 'BLOCK',
    });
    expect(res.status).toBe(200);

    // Verify: KV session reflects updated flags OR is gone (busted)
    const updatedRaw = await env.SESSIONS.get(`sess:${sessToken}`);
    if (updatedRaw !== null) {
      // Session was patched in-place (normal bust path)
      const updated = JSON.parse(updatedRaw) as {
        dry_run: boolean;
        products_enabled: string;
        tool_drift_mode: string;
      };
      expect(updated.dry_run).toBe(true);
      expect(updated.products_enabled).toBe('gateway,trace');
      expect(updated.tool_drift_mode).toBe('BLOCK');
    } else {
      // Session was deleted/evicted — also acceptable (bust cleared it)
      expect(updatedRaw).toBeNull();
    }
  });
});

// ─── Destination allowlist (PATCH flags + GET /keys) ─────────────────────────

describe('PATCH /v1/console/keys/:id/flags — destination allowlist', () => {
  beforeEach(async () => {
    await env.DB.prepare('DELETE FROM key_flags').run();
    await env.DB.prepare('DELETE FROM console_keys').run();
    await resetTestState();
    await seed();
  });

  async function storedAllowlist(): Promise<{
    destination_allowlist: string | null;
    destination_allowlist_mode: string;
  } | null> {
    return env.DB.prepare('SELECT destination_allowlist, destination_allowlist_mode FROM key_flags WHERE key_id = ?')
      .bind(KEY_ID)
      .first<{ destination_allowlist: string | null; destination_allowlist_mode: string }>();
  }

  /** Seeds a live agent session for KEY_ID and returns a reader for its current KV state. */
  async function seedAgentSession(extra: Record<string, unknown>): Promise<() => Promise<Record<string, unknown>>> {
    const sessToken = 'test_sess_token_allowlist_01';
    await env.SESSIONS.put(`key_sess:${KEY_ID}:${TEST_AGENT_ID}`, sessToken);
    await env.SESSIONS.put(
      `sess:${sessToken}`,
      JSON.stringify({
        key_id: KEY_ID,
        user_id: USER_ID,
        risk_score: 0,
        created_at: fixtureNowMs() - 60_000,
        nonce: 'test-nonce-allowlist',
        ...extra,
      }),
      { expirationTtl: 86400 },
    );
    return async () => {
      const raw = await env.SESSIONS.get(`sess:${sessToken}`);
      expect(raw).not.toBeNull();
      return JSON.parse(raw!) as Record<string, unknown>;
    };
  }

  it('stores a canonicalized, de-duplicated list and defaults to ENFORCE', async () => {
    const cookie = await seedSession('sess_allow_01');
    const res = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['API.Example.com', '*.Example.org', 'api.example.com.'],
    });
    expect(res.status).toBe(200);

    expect(await storedAllowlist()).toEqual({
      destination_allowlist: '["api.example.com","*.example.org"]',
      destination_allowlist_mode: 'ENFORCE',
    });
  });

  it('stores an empty list as an empty list, not as "no allowlist"', async () => {
    const cookie = await seedSession('sess_allow_02');
    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist: [] });
    expect(res.status).toBe(200);

    expect((await storedAllowlist())?.destination_allowlist).toBe('[]');
  });

  it('removes the allowlist when null is passed', async () => {
    const cookie = await seedSession('sess_allow_03');
    expect((await authedPatch(cookie, KEY_ID, { destination_allowlist: ['api.example.com'] })).status).toBe(200);
    expect((await storedAllowlist())?.destination_allowlist).toBe('["api.example.com"]');

    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist: null });
    expect(res.status).toBe(200);

    const row = await storedAllowlist();
    expect(row).not.toBeNull();
    expect(row!.destination_allowlist).toBeNull();
  });

  it('sets MONITOR mode', async () => {
    const cookie = await seedSession('sess_allow_04');
    const res = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['api.example.com'],
      destination_allowlist_mode: 'MONITOR',
    });
    expect(res.status).toBe(200);

    expect((await storedAllowlist())?.destination_allowlist_mode).toBe('MONITOR');
  });

  it('rejects a list holding an invalid entry and writes nothing [@security]', async () => {
    const cookie = await seedSession('sess_allow_05');
    const res = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['api.example.com', 'https://evil.example.net/path'],
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_INPUT');
    expect(body.message).toBe(
      'Invalid destination_allowlist entry "https://evil.example.net/path": use a hostname such as api.example.com, or *.example.com for subdomains. No scheme, port, path or IP address.',
    );

    // All-or-nothing: the valid first entry must not have been stored either.
    expect(await storedAllowlist()).toBeNull();
  });

  it.each([
    ['a bare wildcard', ['*']],
    ['a TLD-wide wildcard', ['*.com']],
    ['an IP literal', ['93.184.216.34']],
  ])('rejects %s with 400 INVALID_INPUT [@security]', async (_label, list) => {
    const cookie = await seedSession('sess_allow_06');
    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist: list });
    expect(res.status).toBe(400);
    expect((await res.json<{ code: string }>()).code).toBe('INVALID_INPUT');
    expect(await storedAllowlist()).toBeNull();
  });

  it('rejects a non-array destination_allowlist', async () => {
    const cookie = await seedSession('sess_allow_07');
    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist: 'api.example.com' });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_INPUT');
    expect(body.message).toBe('destination_allowlist must be an array of hostnames');
  });

  it('rejects an unknown destination_allowlist_mode', async () => {
    const cookie = await seedSession('sess_allow_08');
    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist_mode: 'OFF' });
    expect(res.status).toBe(400);
    const body = await res.json<{ code: string; message: string }>();
    expect(body.code).toBe('INVALID_INPUT');
    expect(body.message).toBe('destination_allowlist_mode must be ENFORCE or MONITOR');
    expect(await storedAllowlist()).toBeNull();
  });

  it('pushes a new allowlist and mode into the live agent session [@security]', async () => {
    const readSession = await seedAgentSession({ destination_allowlist: '["old.example.com"]' });
    const cookie = await seedSession('sess_allow_09');

    const res = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['new.example.com'],
      destination_allowlist_mode: 'MONITOR',
    });
    expect(res.status).toBe(200);

    const session = await readSession();
    expect(session.destination_allowlist).toBe('["new.example.com"]');
    expect(session.destination_allowlist_mode).toBe('MONITOR');
  });

  it('returns a live session to ENFORCE when the mode is switched back [@security]', async () => {
    const readSession = await seedAgentSession({
      destination_allowlist: '["api.example.com"]',
      destination_allowlist_mode: 'MONITOR',
    });
    const cookie = await seedSession('sess_allow_10');

    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist_mode: 'ENFORCE' });
    expect(res.status).toBe(200);

    // ENFORCE is stored by omission; what matters is that MONITOR is gone.
    const session = await readSession();
    expect(session.destination_allowlist).toBe('["api.example.com"]');
    expect(session.destination_allowlist_mode).toBeUndefined();
  });

  it('drops the allowlist from the live agent session when it is removed', async () => {
    const readSession = await seedAgentSession({ destination_allowlist: '["old.example.com"]' });
    const cookie = await seedSession('sess_allow_11');

    const res = await authedPatch(cookie, KEY_ID, { destination_allowlist: null });
    expect(res.status).toBe(200);

    const session = await readSession();
    expect(session.key_id).toBe(KEY_ID); // the session itself survives
    expect('destination_allowlist' in session).toBe(false);
  });

  it('records the change in the audit log as a diff', async () => {
    const cookie = await seedSession('sess_allow_12');
    const res = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['api.example.com'],
      destination_allowlist_mode: 'MONITOR',
    });
    expect(res.status).toBe(200);

    const { results } = await env.DB.prepare(
      "SELECT payload FROM console_audit_log WHERE action_type = 'key.flags_patched' AND target_id = ?",
    )
      .bind(KEY_ID)
      .all<{ payload: string }>();
    expect(results).toHaveLength(1);
    expect(JSON.parse(results[0]!.payload)).toEqual({
      diff: [
        { field: 'destination_allowlist', old: null, new: ['api.example.com'] },
        { field: 'destination_allowlist_mode', old: 'ENFORCE', new: 'MONITOR' },
      ],
    });
  });
});

describe('GET /v1/console/keys — destination allowlist fields', () => {
  beforeEach(async () => {
    await env.DB.prepare('DELETE FROM key_flags').run();
    await env.DB.prepare('DELETE FROM console_keys').run();
    await resetTestState();
    await seed();
  });

  type KeyEntry = { key_id: string; destination_allowlist: string[] | null; destination_allowlist_mode: string };

  async function listedKey(cookie: string): Promise<KeyEntry> {
    const res = await consoleRouter.fetch(
      new Request('http://localhost/keys', {
        method: 'GET',
        headers: { Cookie: cookie, Origin: 'https://console.sphyr.io' },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const body = await res.json<{ keys: KeyEntry[] }>();
    const entry = body.keys.find((k) => k.key_id === KEY_ID);
    if (!entry) throw new Error(`key ${KEY_ID} missing from GET /keys`);
    return entry;
  }

  it('reports null and ENFORCE for a key with no allowlist', async () => {
    const cookie = await seedSession('sess_allow_get_01');
    const entry = await listedKey(cookie);
    expect(entry.destination_allowlist).toBeNull();
    expect(entry.destination_allowlist_mode).toBe('ENFORCE');
  });

  it('reports the stored list as an array, with its mode', async () => {
    const cookie = await seedSession('sess_allow_get_02');
    const patch = await authedPatch(cookie, KEY_ID, {
      destination_allowlist: ['api.example.com', '*.example.org'],
      destination_allowlist_mode: 'MONITOR',
    });
    expect(patch.status).toBe(200);

    const entry = await listedKey(cookie);
    expect(entry.destination_allowlist).toEqual(['api.example.com', '*.example.org']);
    expect(entry.destination_allowlist_mode).toBe('MONITOR');
  });

  it('reports an unreadable stored value as an empty list, which is how the gateway enforces it', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO key_flags (key_id, destination_allowlist, updated_at, updated_by)
       VALUES (?, 'not json', ?, 'test')`,
    )
      .bind(KEY_ID, now)
      .run();
    const cookie = await seedSession('sess_allow_get_03');

    const entry = await listedKey(cookie);
    expect(entry.destination_allowlist).toEqual([]);
  });
});

// ─── requireProduct middleware + trace endpoints ────────────────────────────

const TRACE_KEY_ID = 'key_trace_test_01';
const TRACE_USER_ID = 'user_trace_test';
const TRACE_GITHUB_ID = 900002;
const OTHER_USER_ID = 'user_trace_other';
const OTHER_GITHUB_ID = 900003;
const OTHER_KEY_ID = 'key_trace_other_01';

async function seedTraceUser(userId: string, githubId: number): Promise<void> {
  const ts = fixtureNowMs();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
       VALUES (?, ?, 'traceuser', 'active', 'free', ?, ?)`,
    ).bind(userId, githubId, ts, ts),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      userId,
      ts,
    ),
  ]);
}

async function seedConsoleKey(keyId: string, userId: string, productsEnabled: string): Promise<void> {
  const ts = fixtureNowMs();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'trace-key', 'enc:test_secret_placeholder', ?)`,
    ).bind(keyId, userId, ts),
    env.DB.prepare(
      `INSERT OR REPLACE INTO key_flags (key_id, products_enabled, updated_at, updated_by)
       VALUES (?, ?, ?, 'test')`,
    ).bind(keyId, productsEnabled, ts),
  ]);
}

async function seedTraceSession(sessionId: string, userId: string, githubId: number): Promise<string> {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: userId,
      github_id: githubId,
      github_login: 'traceuser',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 86400 },
  );
  return `console_session=${sessionId}`;
}

async function seedLogRow(
  keyId: string,
  sessTokenHash: string | null,
  product = 'trace',
  outcome = 'ALLOWED',
  riskScore = 0,
  createdAt?: number,
): Promise<void> {
  const ts = createdAt ?? fixtureNowMs();
  await env.DB.prepare(
    `INSERT OR REPLACE INTO request_logs
       (id, key_id, user_id_hash, url_hash, method, outcome, risk_score, domain_hash, product, sess_token_hash, raw_purge_at, retain_until, created_at)
     VALUES (?, ?, 'hash', 'urlhash', 'POST', ?, ?, '', ?, ?, ?, ?, ?)`,
  )
    .bind(
      crypto.randomUUID(),
      keyId,
      outcome,
      riskScore,
      product,
      sessTokenHash,
      ts + 30 * 86400 * 1000,
      ts + 180 * 86400 * 1000,
      ts,
    )
    .run();
}

function authedGet(cookie: string, path: string) {
  return consoleRouter.fetch(
    new Request(`http://localhost${path}`, {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://console.sphyr.io' },
    }),
    env,
  );
}

describe('requireProduct middleware', () => {
  beforeEach(async () => {
    await resetTestState();
    await seedTraceUser(TRACE_USER_ID, TRACE_GITHUB_ID);
  });

  it('returns 403 PRODUCT_NOT_ENABLED when product absent from key_flags', async () => {
    await seedConsoleKey(TRACE_KEY_ID, TRACE_USER_ID, 'gateway');
    const cookie = await seedTraceSession('sess_req_01', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions`);
    expect(res.status).toBe(403);
    const body = await res.json<{ code: string }>();
    expect(body.code).toBe('PRODUCT_NOT_ENABLED');
  });

  it('calls next() when product is present in products_enabled (+ NULL session hash exclusion)', async () => {
    await seedConsoleKey(TRACE_KEY_ID, TRACE_USER_ID, 'gateway,trace');
    // Seed 2 rows with sess_token_hash = NULL (must not appear in response)
    await seedLogRow(TRACE_KEY_ID, null, 'trace');
    await seedLogRow(TRACE_KEY_ID, null, 'trace');
    // Seed 3 rows with sess_token_hash = 'hash_a' (must appear as single session)
    await seedLogRow(TRACE_KEY_ID, 'hash_a', 'trace');
    await seedLogRow(TRACE_KEY_ID, 'hash_a', 'trace');
    await seedLogRow(TRACE_KEY_ID, 'hash_a', 'trace');

    const cookie = await seedTraceSession('sess_req_02', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions`);
    expect(res.status).toBe(200);
    const body = await res.json<{ sessions: Array<{ sess_token_hash: string; request_count: number }> }>();
    // NULL-exclusion: exactly 1 session (hash_a), NOT 2 (no phantom null-bucket row)
    expect(body.sessions.length).toBe(1);
    const firstSession = body.sessions[0]!;
    expect(firstSession.sess_token_hash).toBe('hash_a');
    expect(firstSession.request_count).toBe(3);
    expect(body.sessions.find((s) => s.sess_token_hash === null)).toBeUndefined();
  });
});

describe('GET /v1/console/keys/:keyId/trace/sessions and /sessions/:sessionHash', () => {
  beforeEach(async () => {
    await resetTestState();
    await seedTraceUser(TRACE_USER_ID, TRACE_GITHUB_ID);
    await seedTraceUser(OTHER_USER_ID, OTHER_GITHUB_ID);
  });

  it('returns 404 when key not owned by authenticated user', async () => {
    // Key owned by OTHER_USER_ID, authenticated as TRACE_USER_ID
    await seedConsoleKey(OTHER_KEY_ID, OTHER_USER_ID, 'gateway,trace');
    const cookie = await seedTraceSession('sess_trace_03', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res = await authedGet(cookie, `/keys/${OTHER_KEY_ID}/trace/sessions`);
    expect(res.status).toBe(404);
  });

  it('returns at most 50 session rows (LIMIT 50)', async () => {
    await seedConsoleKey(TRACE_KEY_ID, TRACE_USER_ID, 'gateway,trace');
    // Seed 60 rows each with a unique non-NULL sess_token_hash
    const now = fixtureNowMs();
    for (let i = 0; i < 60; i++) {
      await seedLogRow(TRACE_KEY_ID, `hash_limit_${i.toString().padStart(3, '0')}`, 'trace', 'ALLOWED', 0, now + i);
    }
    const cookie = await seedTraceSession('sess_trace_04', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions`);
    expect(res.status).toBe(200);
    const body = await res.json<{ sessions: unknown[] }>();
    expect(body.sessions.length).toBe(50);
  });

  it('returns 403 when key does not have trace product enabled', async () => {
    await seedConsoleKey(TRACE_KEY_ID, TRACE_USER_ID, 'gateway');
    // Seed NULL-hash rows to verify they don't leak past the 403 gate
    await seedLogRow(TRACE_KEY_ID, null, 'trace');
    const cookie = await seedTraceSession('sess_trace_05', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res1 = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions`);
    expect(res1.status).toBe(403);
    const res2 = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions/arbitrary-hash`);
    expect(res2.status).toBe(403);
  });

  it('session detail returns rows in created_at ASC order', async () => {
    await seedConsoleKey(TRACE_KEY_ID, TRACE_USER_ID, 'gateway,trace');
    const base = fixtureNowMs();
    // Insert out of order: 3000ms, 1000ms, 2000ms offsets
    await seedLogRow(TRACE_KEY_ID, 'detail_hash', 'trace', 'BLOCKED', 50, base + 3000);
    await seedLogRow(TRACE_KEY_ID, 'detail_hash', 'trace', 'ALLOWED', 10, base + 1000);
    await seedLogRow(TRACE_KEY_ID, 'detail_hash', 'trace', 'ALLOWED', 30, base + 2000);

    const cookie = await seedTraceSession('sess_trace_06', TRACE_USER_ID, TRACE_GITHUB_ID);
    const res = await authedGet(cookie, `/keys/${TRACE_KEY_ID}/trace/sessions/detail_hash`);
    expect(res.status).toBe(200);
    const body = await res.json<{ requests: Array<{ created_at: number; [key: string]: unknown }> }>();
    expect(body.requests.length).toBe(3);
    // Ascending order
    const [req0, req1, req2] = body.requests as Array<{ created_at: number; [key: string]: unknown }>;
    expect(req0!.created_at).toBe(base + 1000);
    expect(req1!.created_at).toBe(base + 2000);
    expect(req2!.created_at).toBe(base + 3000);
    // Hash columns excluded from response
    expect(Object.keys(req0!)).not.toContain('url_hash');
    expect(Object.keys(req0!)).not.toContain('domain_hash');
  });
});
