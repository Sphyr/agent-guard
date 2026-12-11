import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { getCreditBalance, adjustCredits, createUser, insertCreditLedger } from '../../src/lib/db/credits';
import {
  isKeyPaused,
  pauseKey,
  resumeKey,
  getKeyFlags,
  setKeyDryRun,
  insertRequestLog,
  checkAndDeductKeySpend,
  insertAuditLog,
  updateKeyFlags,
  listKnownKeyIds,
} from '../../src/lib/db/keys';
import { isGloballyPaused, setGlobalPause, getSystemConfigMulti } from '../../src/lib/db/config';
import { toMicro } from '../../src/lib/db/credits';
import { scrubUser } from '../../src/lib/db/scrub';
import { saltedHash } from '../../src/lib/crypto';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { fetchMock } from '../helpers/fetch-mock';
import { CREDIT_SCALE, SIGNUP_BONUS_CREDITS, CREDIT_BASE } from '../../src/lib/constants';

const UID = 'user_db_test_01';
const KID = 'key_db_test_01';

beforeAll(async () => {
  await applySchema();
});
beforeEach(async () => {
  await resetTestState();
  await seedUser(UID, 1.0);
});

// ─── getCreditBalance ─────────────────────────────────────────────────────────

describe('getCreditBalance', () => {
  it('returns the seeded balance', async () => {
    expect(await getCreditBalance(env.DB, UID)).toBe(1.0);
  });

  it('returns 0 for a non-existent user', async () => {
    expect(await getCreditBalance(env.DB, 'ghost_user')).toBe(0);
  });
});

// ─── adjustCredits ────────────────────────────────────────────────────────────

describe('adjustCredits', () => {
  it('deducts credits atomically', async () => {
    const result = await adjustCredits(env.DB, UID, -0.5, 'request_debit');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(0.5, 7);
  });

  it('credits (positive delta) atomically', async () => {
    const result = await adjustCredits(env.DB, UID, 2.0, 'stripe_topup');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(3.0, 7);
  });

  it('rejects a debit that would take balance below zero', async () => {
    const result = await adjustCredits(env.DB, UID, -5.0, 'request_debit');
    expect(result.success).toBe(false);
  });

  it('rejects when user has exactly zero balance', async () => {
    // Drain to zero first using request_debit (the floor-guarded path).
    // seedUser seeds 1.0 credit; deduct 1 credit to reach exactly 0.
    await adjustCredits(env.DB, UID, -1.0, 'request_debit');
    // Now balance is 0 — any further debit must be rejected.
    const result = await adjustCredits(env.DB, UID, -1.0, 'request_debit');
    expect(result.success).toBe(false);
  });

  it('allows a debit of exactly the remaining balance (boundary)', async () => {
    const result = await adjustCredits(env.DB, UID, -1.0, 'request_debit');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(0.0, 7);
  });

  it('never oversells under concurrent debits — at most floor(balance/cost) succeed, balance never negative [BILL-CONC @security]', async () => {
    // Backs the public "concurrent requests cannot drive balance negative" claim.
    // The load-bearing primitive is the floor-guarded atomic UPDATE
    // (… WHERE balance >= cost). Fire twice the affordable number of debits at once.
    //
    // CAVEAT: Miniflare serializes D1, so this cannot reproduce a true multi-isolate
    // race. What it DOES prove is that the debit path has no read-then-write window —
    // a refactor to read-then-decrement would oversell and fail this test even
    // single-threaded. True multi-isolate proof belongs in a real-D1 load test.
    await adjustCredits(env.DB, UID, 4.0, 'stripe_topup'); // 1.0 seed + 4.0 → 5.0
    const COST = 1.0;
    const ATTEMPTS = 10; // 2× capacity

    const results = await Promise.all(
      Array.from({ length: ATTEMPTS }, () => adjustCredits(env.DB, UID, -COST, 'request_debit')),
    );

    const successes = results.filter((r) => r.success).length;
    expect(successes).toBe(5); // exactly floor(5.0 / 1.0)

    const finalBalance = await getCreditBalance(env.DB, UID);
    expect(finalBalance).toBeGreaterThanOrEqual(0);
    expect(finalBalance).toBeCloseTo(5.0 - successes * COST, 7);
  });

  it('inserts a ledger row on success', async () => {
    const result = await adjustCredits(env.DB, UID, -0.1, 'request_debit');
    await insertCreditLedger(env.DB, UID, -0.1, result.balance_after, 'request_debit');
    const row = await env.DB.prepare('SELECT * FROM credit_ledger WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
      .bind(UID)
      .first<{ delta: number; reason: string }>();
    expect(row?.reason).toBe('request_debit');
    // D1 stores microcents: -0.1 credits × CREDIT_SCALE(200) = -20 microcents
    expect(row?.delta).toBe(Math.round(-0.1 * CREDIT_SCALE));
  });

  it('does not insert a ledger row on failure', async () => {
    // Use request_debit with amount exceeding balance (999 > 1.0) — returns success:false
    await adjustCredits(env.DB, UID, -999, 'request_debit');
    // No ledger row should have been written (adjustCredits does not write ledger rows directly)
    const row = await env.DB.prepare('SELECT 1 FROM credit_ledger WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
      .bind(UID)
      .first();
    expect(row).toBeNull();
  });

  it('returns false for a non-existent user', async () => {
    const result = await adjustCredits(env.DB, 'ghost_user', -1.0, 'request_debit');
    expect(result.success).toBe(false);
  });
});

// ─── createUser ───────────────────────────────────────────────────────────────

describe('createUser', () => {
  it('inserts a user and a credit_balances row with signup bonus', async () => {
    await createUser(env.DB, { id: 'user_new_01' });
    const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind('user_new_01').first();
    expect(row).not.toBeNull();
    const bal = await getCreditBalance(env.DB, 'user_new_01');
    // New users receive a signup bonus of SIGNUP_BONUS_CREDITS requests (1 credit = 1 request)
    expect(bal).toBe(SIGNUP_BONUS_CREDITS); // 1,000 free requests
  });

  it('is safe to call repeatedly (INSERT OR IGNORE)', async () => {
    await createUser(env.DB, { id: 'user_new_02' });
    await createUser(env.DB, { id: 'user_new_02' });
    const count = await env.DB.prepare('SELECT COUNT(*) as c FROM users WHERE id = ?')
      .bind('user_new_02')
      .first<{ c: number }>();
    expect(count?.c).toBe(1);
  });
});

// ─── isGloballyPaused / setGlobalPause ────────────────────────────────────────

describe('isGloballyPaused / setGlobalPause', () => {
  it('returns false by default (seed value in schema.sql)', async () => {
    expect(await isGloballyPaused(env.DB, env.SESSIONS)).toBe(false);
  });

  it('returns true after setGlobalPause(true)', async () => {
    await setGlobalPause(env.DB, env.SESSIONS, true, 'test-admin');
    expect(await isGloballyPaused(env.DB, env.SESSIONS)).toBe(true);
    // Restore
    await setGlobalPause(env.DB, env.SESSIONS, false, 'test-admin');
  });

  it('returns false after toggling back', async () => {
    await setGlobalPause(env.DB, env.SESSIONS, true, 'admin');
    await setGlobalPause(env.DB, env.SESSIONS, false, 'admin');
    expect(await isGloballyPaused(env.DB, env.SESSIONS)).toBe(false);
  });
});

// ─── isKeyPaused / pauseKey / resumeKey ──────────────────────────────────────

describe('isKeyPaused / pauseKey / resumeKey', () => {
  it('returns false for a key that has never been paused', async () => {
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(false);
  });

  it('returns true after pauseKey', async () => {
    await pauseKey(env.DB, env.SESSIONS, KID, UID, 'test_admin', 'test pause');
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(true);
  });

  it('returns false after resumeKey', async () => {
    await pauseKey(env.DB, env.SESSIONS, KID, UID, 'test_admin', 'test pause');
    await resumeKey(env.DB, env.SESSIONS, KID);
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(false);
  });

  it('does not block when paused_keys row has expired (expires_at in past)', async () => {
    const past = fixtureNowMs() - 10_000;
    await env.DB.prepare(
      `INSERT OR REPLACE INTO paused_keys (key_id, user_id, paused_by, reason, paused_at, expires_at)
       VALUES (?, ?, 'system', 'expired test', ?, ?)`,
    )
      .bind(KID, UID, fixtureNowMs(), past)
      .run();
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(false);
  });

  it('blocks when expires_at is null (indefinite)', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO paused_keys (key_id, user_id, paused_by, reason, paused_at, expires_at)
       VALUES (?, ?, 'system', 'indefinite', ?, NULL)`,
    )
      .bind(KID, UID, fixtureNowMs())
      .run();
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(true);
  });

  it('does not block when status = cleared', async () => {
    await env.DB.prepare(
      `INSERT OR REPLACE INTO paused_keys (key_id, user_id, paused_by, reason, paused_at, status)
       VALUES (?, ?, 'system', 'cleared', ?, 'cleared')`,
    )
      .bind(KID, UID, fixtureNowMs())
      .run();
    expect(await isKeyPaused(env.DB, KID, env.SESSIONS)).toBe(false);
  });
});

// ─── getKeyFlags / setKeyDryRun ─────────────────────────────────────────────

describe('getKeyFlags / setKeyDryRun', () => {
  it('returns false for a key with no key_flags row', async () => {
    expect((await getKeyFlags(env.DB, KID)).dry_run).toBe(false);
  });

  it('returns true after setKeyDryRun(enabled=true)', async () => {
    await setKeyDryRun(env.DB, KID, true, 'admin');
    expect((await getKeyFlags(env.DB, KID)).dry_run).toBe(true);
  });

  it('returns false after toggling back to false', async () => {
    await setKeyDryRun(env.DB, KID, true, 'admin');
    await setKeyDryRun(env.DB, KID, false, 'admin');
    expect((await getKeyFlags(env.DB, KID)).dry_run).toBe(false);
  });

  it('upserts safely (no duplicate key error on second call)', async () => {
    await setKeyDryRun(env.DB, KID, true, 'admin');
    await setKeyDryRun(env.DB, KID, true, 'admin'); // idempotent
    const row = await env.DB.prepare('SELECT COUNT(*) as c FROM key_flags WHERE key_id = ?')
      .bind(KID)
      .first<{ c: number }>();
    expect(row?.c).toBe(1);
  });
});

// ─── updateKeyFlags: destination allowlist ────────────────────────────────────

describe('updateKeyFlags — destination_allowlist / destination_allowlist_mode', () => {
  const LIST_JSON = '["api.example.com","*.example.org"]';

  it('defaults to no allowlist and ENFORCE when the key has no flags row', async () => {
    const flags = await getKeyFlags(env.DB, KID);
    expect(flags.destination_allowlist).toBeNull();
    expect(flags.destination_allowlist_mode).toBe('ENFORCE');
  });

  it('writes the allowlist and mode and round-trips through getKeyFlags', async () => {
    const stmt = await updateKeyFlags(
      env.DB,
      KID,
      { destination_allowlist: LIST_JSON, destination_allowlist_mode: 'MONITOR' },
      'admin',
    );
    expect(stmt).not.toBeNull();
    await stmt!.run();
    const flags = await getKeyFlags(env.DB, KID);
    expect(flags.destination_allowlist).toBe(LIST_JSON);
    expect(flags.destination_allowlist_mode).toBe('MONITOR');
  });

  it('clears the allowlist with null and leaves the mode alone', async () => {
    await (await updateKeyFlags(
      env.DB,
      KID,
      { destination_allowlist: LIST_JSON, destination_allowlist_mode: 'MONITOR' },
      'admin',
    ))!.run();
    await (await updateKeyFlags(env.DB, KID, { destination_allowlist: null }, 'admin'))!.run();
    const flags = await getKeyFlags(env.DB, KID);
    expect(flags.destination_allowlist).toBeNull();
    expect(flags.destination_allowlist_mode).toBe('MONITOR');
  });

  it('rejects an unknown mode before touching the database', async () => {
    await expect(
      updateKeyFlags(env.DB, KID, { destination_allowlist_mode: 'OFF' as 'ENFORCE' }, 'admin'),
    ).rejects.toThrow('INVALID_OPERATION');
    expect((await getKeyFlags(env.DB, KID)).destination_allowlist_mode).toBe('ENFORCE');
  });

  it('reads any stored mode other than MONITOR as ENFORCE [@security]', async () => {
    await (await updateKeyFlags(env.DB, KID, { destination_allowlist: LIST_JSON }, 'admin'))!.run();
    await env.DB.prepare("UPDATE key_flags SET destination_allowlist_mode = 'AUDIT' WHERE key_id = ?").bind(KID).run();
    expect((await getKeyFlags(env.DB, KID)).destination_allowlist_mode).toBe('ENFORCE');
  });

  it('preserves untouched flags (patch semantics)', async () => {
    await setKeyDryRun(env.DB, KID, true, 'admin');
    await (await updateKeyFlags(env.DB, KID, { destination_allowlist: LIST_JSON }, 'admin'))!.run();
    const flags = await getKeyFlags(env.DB, KID);
    expect(flags.dry_run).toBe(true);
    expect(flags.destination_allowlist).toBe(LIST_JSON);
  });
});

// ─── updateKeyFlags: entropy allow rules ──────────────────────────────────────

describe('updateKeyFlags — entropy_allow_rules / entropy_builtin_rules_enabled', () => {
  const RULES_JSON = JSON.stringify([{ hostSuffix: 'cdn.example.com', name: 'token' }]);

  it('writes entropy_allow_rules and round-trips through getKeyFlags', async () => {
    const stmt = await updateKeyFlags(env.DB, KID, { entropy_allow_rules: RULES_JSON }, 'admin');
    expect(stmt).not.toBeNull();
    await stmt!.run();
    expect((await getKeyFlags(env.DB, KID)).entropy_allow_rules).toBe(RULES_JSON);
  });

  it('clears entropy_allow_rules with null', async () => {
    await (await updateKeyFlags(env.DB, KID, { entropy_allow_rules: RULES_JSON }, 'admin'))!.run();
    await (await updateKeyFlags(env.DB, KID, { entropy_allow_rules: null }, 'admin'))!.run();
    expect((await getKeyFlags(env.DB, KID)).entropy_allow_rules).toBeNull();
  });

  it('writes entropy_builtin_rules_enabled=false and back to true', async () => {
    await (await updateKeyFlags(env.DB, KID, { entropy_builtin_rules_enabled: false }, 'admin'))!.run();
    expect((await getKeyFlags(env.DB, KID)).entropy_builtin_rules_enabled).toBe(false);
    await (await updateKeyFlags(env.DB, KID, { entropy_builtin_rules_enabled: true }, 'admin'))!.run();
    expect((await getKeyFlags(env.DB, KID)).entropy_builtin_rules_enabled).toBe(true);
  });

  it('preserves untouched flags (patch semantics)', async () => {
    await setKeyDryRun(env.DB, KID, true, 'admin');
    await (await updateKeyFlags(
      env.DB,
      KID,
      { entropy_allow_rules: RULES_JSON, entropy_builtin_rules_enabled: false },
      'admin',
    ))!.run();
    const flags = await getKeyFlags(env.DB, KID);
    expect(flags.dry_run).toBe(true);
    expect(flags.entropy_allow_rules).toBe(RULES_JSON);
    expect(flags.entropy_builtin_rules_enabled).toBe(false);
  });
});

// ─── listKnownKeyIds ──────────────────────────────────────────────────────────

describe('listKnownKeyIds', () => {
  it('returns the union of active console_keys and key_flags rows, deduped, excluding revoked', async () => {
    const now = fixtureNowMs();
    // Console-created keys: one active, one revoked.
    await env.DB.prepare(
      "INSERT INTO console_keys (key_id, user_id, name, created_at) VALUES ('key_console_a', ?, 'a', ?)",
    )
      .bind(UID, now)
      .run();
    await env.DB.prepare(
      "INSERT INTO console_keys (key_id, user_id, name, created_at, revoked_at) VALUES ('key_console_revoked', ?, 'r', ?, ?)",
    )
      .bind(UID, now, now)
      .run();
    // A key known only via key_flags (e.g. provisioned outside the console).
    await setKeyDryRun(env.DB, 'key_flags_only', true, 'admin');
    // Overlap: active console key that ALSO has a flags row — must appear once.
    await setKeyDryRun(env.DB, 'key_console_a', false, 'admin');

    const ids = await listKnownKeyIds(env.DB);
    expect(ids).toContain('key_console_a');
    expect(ids).toContain('key_flags_only');
    expect(ids).not.toContain('key_console_revoked');
    expect(ids.filter((k) => k === 'key_console_a')).toHaveLength(1);
  });

  it('returns [] when no keys exist', async () => {
    expect(await listKnownKeyIds(env.DB)).toEqual([]);
  });
});

// ─── scrubUser ────────────────────────────────────────────────────────────────

describe('scrubUser', () => {
  it('nulls stripe_id, github identity fields, and sets status=scrubbed', async () => {
    // Set stripe_id and github profile fields before scrub
    await env.DB.prepare(
      "UPDATE users SET stripe_id = 'cus_test', github_id = 12345, github_login = 'testuser', github_name = 'Test User', github_email = 'test@example.com' WHERE id = ?",
    )
      .bind(UID)
      .run();
    await scrubUser(env.DB, UID, env.LOG_SALT);
    const row = await env.DB.prepare(
      'SELECT stripe_id, github_id, github_login, github_name, github_email, status FROM users WHERE id = ?',
    )
      .bind(UID)
      .first<{
        stripe_id: string | null;
        github_id: number | null;
        github_login: string | null;
        github_name: string | null;
        github_email: string | null;
        status: string;
      }>();
    expect(row?.stripe_id).toBeNull();
    expect(row?.github_id).toBeNull();
    expect(row?.github_login).toBeNull();
    expect(row?.github_name).toBeNull();
    expect(row?.github_email).toBeNull();
    expect(row?.status).toBe('scrubbed');
  });

  it('nulls rationale on all request_logs for the user', async () => {
    const uidHash = await saltedHash(UID, env.LOG_SALT, 'user_id');
    await insertRequestLog(env.DB, {
      id: 'log_scrub_01',
      key_id: KID,
      user_id_hash: uidHash,
      url_hash: 'abc',
      domain_hash: 'def',
      method: 'GET',
      category: 'test',
      outcome: 'ALLOWED',
      risk_score: 0,
      credits_used: 0,
      rationale: 'some pii data here',
      caller_ip: null,
      trace_id: null,
      sess_token_hash: null,
      product: 'gateway',
      raw_purge_at: fixtureNowMs() + 86400000,
      retain_until: fixtureNowMs() + 86400000,
      created_at: fixtureNowMs(),
    });
    await scrubUser(env.DB, UID, env.LOG_SALT);
    const row = await env.DB.prepare('SELECT rationale FROM request_logs WHERE id = ?')
      .bind('log_scrub_01')
      .first<{ rationale: string | null }>();
    expect(row?.rationale).toBeNull();
  });

  it('returns correct scrub counts', async () => {
    const uidHash = await saltedHash(UID, env.LOG_SALT, 'user_id');
    await insertRequestLog(env.DB, {
      id: 'log_scrub_02',
      key_id: KID,
      user_id_hash: uidHash,
      url_hash: 'abc',
      domain_hash: 'def',
      method: 'POST',
      category: null,
      outcome: 'BLOCKED',
      risk_score: 80,
      credits_used: 0,
      rationale: 'blocked reason',
      caller_ip: null,
      trace_id: null,
      sess_token_hash: null,
      product: 'gateway',
      raw_purge_at: fixtureNowMs() + 86400000,
      retain_until: fixtureNowMs() + 86400000,
      created_at: fixtureNowMs(),
    });
    const result = await scrubUser(env.DB, UID, env.LOG_SALT);
    expect(result.user_id).toBe(UID);
    expect(result.logs_scrubbed).toBeGreaterThanOrEqual(1);
    expect(result.logs_preserved).toBeGreaterThanOrEqual(1);
  });
});


// ─── adjustCredits 4-path ─────────────────────────────────────────────────────

describe('adjustCredits 4-path', () => {
  it('Test 1: request_debit succeeds when balance >= cost', async () => {
    const result = await adjustCredits(env.DB, UID, -0.5, 'request_debit');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(0.5, 7);
  });

  it('Test 2: request_debit fails when balance < cost, balance unchanged', async () => {
    const result = await adjustCredits(env.DB, UID, 5.0, 'request_debit');
    expect(result.success).toBe(false);
    // Balance should be unchanged at 1.0
    expect(await getCreditBalance(env.DB, UID)).toBeCloseTo(1.0, 7);
  });

  it('Test 3: stripe_topup increments balance', async () => {
    const result = await adjustCredits(env.DB, UID, 2.0, 'stripe_topup');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(3.0, 7);
  });

  it('Test 4: refund decrements balance without floor guard — allows negative result', async () => {
    // User has 1.0 credits; refund of 5.0 should still succeed (no floor guard)
    const result = await adjustCredits(env.DB, UID, 5.0, 'refund');
    expect(result.success).toBe(true);
    // balance_after = 1.0 - 5.0 = -4.0 (negative is allowed for refunds)
    expect(result.balance_after).toBeCloseTo(-4.0, 7);
  });

  it('Test 5: request_debit_refund increments balance (optimistic reversal)', async () => {
    const result = await adjustCredits(env.DB, UID, 0.5, 'request_debit_refund');
    expect(result.success).toBe(true);
    expect(result.balance_after).toBeCloseTo(1.5, 7);
  });

  it('Test 6: unknown operation throws SphyrError with INVALID_OPERATION code', async () => {
    await expect(adjustCredits(env.DB, UID, 0.1, 'unknown_op' as any)).rejects.toThrow('INVALID_OPERATION');
  });
  it('Test 7: BILL-01 — second sequential request_debit fails when balance is exactly 1× cost', async () => {
    // Concurrent deduction race tested via sequential interleaved ordering.
    // Set balance to exactly 10.0 credits = 10 * CREDIT_SCALE microcents.
    await env.DB.prepare('UPDATE credit_balances SET balance = ? WHERE user_id = ?')
      .bind(Math.round(10.0 * CREDIT_SCALE), UID)
      .run();

    // First call: should succeed, balance → 0
    const first = await adjustCredits(env.DB, UID, 10.0, 'request_debit');
    expect(first.success).toBe(true);
    expect(first.balance_after).toBeCloseTo(0.0, 7);

    // Second call: floor guard `WHERE balance >= cost` rejects because 0 < 10
    const second = await adjustCredits(env.DB, UID, 10.0, 'request_debit');
    expect(second.success).toBe(false);

    // Balance must be unchanged at 0 after the rejected second call
    expect(await getCreditBalance(env.DB, UID)).toBeCloseTo(0.0, 7);
  });
});

// ─── createUser signup bonus ──────────────────────────────────────────────────

describe('createUser signup bonus', () => {
  it('Test 7: createUser inserts credit_purchases row with source signup_bonus', async () => {
    const newId = 'user_signup_bonus_test_01';
    await createUser(env.DB, { id: newId });

    const purchaseRow = await env.DB.prepare(
      "SELECT source, amount_microcents, balance_remaining_microcents FROM credit_purchases WHERE user_id = ? AND source = 'signup_bonus'",
    )
      .bind(newId)
      .first<{ source: string; amount_microcents: number; balance_remaining_microcents: number }>();

    expect(purchaseRow).not.toBeNull();
    expect(purchaseRow?.source).toBe('signup_bonus');
    // SIGNUP_BONUS_CREDITS(1000) requests × CREDIT_SCALE(200) microcents/request = 200_000
    expect(purchaseRow?.amount_microcents).toBe(200_000);
    expect(purchaseRow?.balance_remaining_microcents).toBe(200_000);
  });

  it('Test 8: createUser credit_purchases row has expires_at ~12 months from now', async () => {
    const newId = 'user_signup_bonus_test_02';
    const beforeCreate = fixtureNowMs();
    await createUser(env.DB, { id: newId });
    const afterCreate = fixtureNowMs();

    const purchaseRow = await env.DB.prepare(
      "SELECT expires_at FROM credit_purchases WHERE user_id = ? AND source = 'signup_bonus'",
    )
      .bind(newId)
      .first<{ expires_at: number }>();

    expect(purchaseRow).not.toBeNull();
    const twelveMonthsMs = 365 * 24 * 60 * 60 * 1000;
    // expires_at should be ~12 months from creation time
    expect(purchaseRow!.expires_at).toBeGreaterThanOrEqual(beforeCreate + twelveMonthsMs);
    expect(purchaseRow!.expires_at).toBeLessThanOrEqual(afterCreate + twelveMonthsMs + 1000);
  });

  it('Test 9: createUser balance equals signup bonus amount after creation', async () => {
    const newId = 'user_signup_bonus_test_03';
    await createUser(env.DB, { id: newId });

    const balanceRow = await env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
      .bind(newId)
      .first<{ balance: number }>();

    // 200_000 microcents = SIGNUP_BONUS_CREDITS(1000) requests × CREDIT_SCALE(200) microcents/request
    expect(balanceRow?.balance).toBe(200_000);
  });
});


// ─── getSystemConfigMulti ─────────────────────────────────────────────────────

describe('getSystemConfigMulti', () => {
  const TEST_KEYS = ['key_a', 'key_b', 'key_missing'];

  beforeEach(async () => {
    // Clear test keys from D1 system_config
    await env.DB.prepare('DELETE FROM system_config WHERE key IN (?, ?, ?)')
      .bind('key_a', 'key_b', 'key_missing')
      .run();
    // Clear test keys from KV
    await env.SESSIONS.delete('config:key_a');
    await env.SESSIONS.delete('config:key_b');
    await env.SESSIONS.delete('config:key_missing');
    await env.SESSIONS.delete('config:key_x');
  });

  it('returns values from KV on full cache hit (no D1 call)', async () => {
    await env.SESSIONS.put('config:key_a', 'value_a');
    await env.SESSIONS.put('config:key_b', 'value_b');

    const batchSpy = vi.spyOn(env.DB, 'batch');
    const prepareSpy = vi.spyOn(env.DB, 'prepare');

    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, ['key_a', 'key_b']);
    expect(result).toEqual({ key_a: 'value_a', key_b: 'value_b' });

    // D1 should NOT be called — all values were in KV
    expect(batchSpy).not.toHaveBeenCalled();
    expect(prepareSpy).not.toHaveBeenCalled();

    batchSpy.mockRestore();
    prepareSpy.mockRestore();
  });

  it('batches D1 SELECT for full cache miss', async () => {
    // Seed D1
    await env.DB.prepare(
      "INSERT INTO system_config (key, value, updated_by, updated_at) VALUES (?, ?, 'test', unixepoch() * 1000)",
    )
      .bind('key_a', 'value_a')
      .run();
    await env.DB.prepare(
      "INSERT INTO system_config (key, value, updated_by, updated_at) VALUES (?, ?, 'test', unixepoch() * 1000)",
    )
      .bind('key_b', 'value_b')
      .run();

    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, ['key_a', 'key_b']);
    expect(result).toEqual({ key_a: 'value_a', key_b: 'value_b' });

    // Verify KV writeback occurred for both keys
    expect(await env.SESSIONS.get('config:key_a')).toBe('value_a');
    expect(await env.SESSIONS.get('config:key_b')).toBe('value_b');
  });

  it('handles mixed KV hit + D1 miss correctly', async () => {
    // KV has key_a, D1 has key_b
    await env.SESSIONS.put('config:key_a', 'cached_a');
    await env.DB.prepare(
      "INSERT INTO system_config (key, value, updated_by, updated_at) VALUES (?, ?, 'test', unixepoch() * 1000)",
    )
      .bind('key_b', 'from_d1_b')
      .run();

    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, ['key_a', 'key_b']);
    expect(result).toEqual({ key_a: 'cached_a', key_b: 'from_d1_b' });

    // key_b should have been written back to KV
    expect(await env.SESSIONS.get('config:key_b')).toBe('from_d1_b');
    // key_a was already in KV — no change needed (but shouldn't be overwritten)
    expect(await env.SESSIONS.get('config:key_a')).toBe('cached_a');
  });

  it('caches null D1 result with __NULL__ sentinel and 60s TTL', async () => {
    // KV empty, D1 has no row for key_missing
    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, ['key_missing']);
    expect(result).toEqual({ key_missing: null });

    // __NULL__ sentinel should be in KV
    expect(await env.SESSIONS.get('config:key_missing')).toBe('__NULL__');
  });

  it('treats cached __NULL__ sentinel as null in output', async () => {
    await env.SESSIONS.put('config:key_x', '__NULL__');

    const batchSpy = vi.spyOn(env.DB, 'batch');
    const prepareSpy = vi.spyOn(env.DB, 'prepare');

    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, ['key_x']);
    expect(result).toEqual({ key_x: null });

    // D1 should NOT be called — __NULL__ is a legitimate KV hit
    expect(batchSpy).not.toHaveBeenCalled();
    expect(prepareSpy).not.toHaveBeenCalled();

    batchSpy.mockRestore();
    prepareSpy.mockRestore();
  });

  it('handles empty keys array', async () => {
    const batchSpy = vi.spyOn(env.DB, 'batch');
    const prepareSpy = vi.spyOn(env.DB, 'prepare');

    const result = await getSystemConfigMulti(env.DB, env.SESSIONS, []);
    expect(result).toEqual({});

    expect(batchSpy).not.toHaveBeenCalled();
    expect(prepareSpy).not.toHaveBeenCalled();

    batchSpy.mockRestore();
    prepareSpy.mockRestore();
  });
});

// ─── insertRequestLog — structured entropy columns ───────────────────────────

describe('insertRequestLog — structured entropy columns', () => {
  it('persists entropy_param, entropy_field, entropy_bits when provided', async () => {
    await applySchema();
    const now = fixtureNowMs();
    await insertRequestLog(env.DB, {
      id: `ent-cols-${now}`,
      key_id: 'key_test',
      user_id_hash: 'uhash',
      url_hash: 'urlhash',
      domain_hash: 'd'.repeat(64),
      method: 'GET',
      category: null,
      outcome: 'BLOCKED',
      risk_score: 90,
      credits_used: 0,
      rationale: 'entropy_violation:field=url,bits=4.92,prefix=abc,param=sig',
      caller_ip: null,
      trace_id: null,
      sess_token_hash: null,
      product: 'gateway',
      raw_purge_at: now + 1000,
      retain_until: now + 2000,
      created_at: now,
      entropy_param: 'sig',
      entropy_field: 'url',
      entropy_bits: 4.92,
    });
    const row = await env.DB.prepare('SELECT entropy_param, entropy_field, entropy_bits FROM request_logs WHERE id = ?')
      .bind(`ent-cols-${now}`)
      .first<{ entropy_param: string; entropy_field: string; entropy_bits: number }>();
    expect(row!.entropy_param).toBe('sig');
    expect(row!.entropy_field).toBe('url');
    expect(row!.entropy_bits).toBeCloseTo(4.92, 5);
  });

  it('binds NULL for entropy columns when omitted (non-entropy rows)', async () => {
    await applySchema();
    const now = fixtureNowMs();
    await insertRequestLog(env.DB, {
      id: `ent-null-${now}`,
      key_id: 'key_test',
      user_id_hash: 'uhash',
      url_hash: 'urlhash',
      domain_hash: 'd'.repeat(64),
      method: 'GET',
      category: null,
      outcome: 'ALLOWED',
      risk_score: 0,
      credits_used: 0,
      rationale: null,
      caller_ip: null,
      trace_id: null,
      sess_token_hash: null,
      product: 'gateway',
      raw_purge_at: now + 1000,
      retain_until: now + 2000,
      created_at: now,
    });
    const row = await env.DB.prepare('SELECT entropy_param FROM request_logs WHERE id = ?')
      .bind(`ent-null-${now}`)
      .first<{ entropy_param: string | null }>();
    expect(row!.entropy_param).toBeNull();
  });
});

// ─── insertAuditLog serialization (M-08) ─────────────────────────────────────

describe('insertAuditLog serialization', () => {
  it('sequential inserts via insertAuditLog produce a linear chain [@security]', async () => {
    // Note: the DO input gate (which serializes concurrent requests in production)
    // cannot be tested via Promise.all in Miniflare — concurrent JS-level calls to
    // the same stub bypass the gate. We test the chain-linking logic here instead;
    // input-gate serialization is a Cloudflare Workers platform guarantee.
    await insertAuditLog(env, {
      action_type: 'ban_domain',
      target_id: 'a.com',
      actor: 'admin1',
      ip: null,
      payload: null,
    });
    await insertAuditLog(env, {
      action_type: 'dismiss_ban',
      target_id: 'b.com',
      actor: 'admin2',
      ip: null,
      payload: null,
    });

    const rows = await env.DB.prepare('SELECT prev_hash FROM admin_audit_log ORDER BY created_at ASC, rowid ASC').all<{
      prev_hash: string | null;
    }>();

    expect(rows.results).toHaveLength(2);
    expect(rows.results[0]!.prev_hash).toBeNull();
    expect(rows.results[1]!.prev_hash).toMatch(/^[0-9a-f]{64}$/);
  });
});
