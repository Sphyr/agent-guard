import { describe, it, expect, beforeAll } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser } from './helpers/db';
import { fixtureNowMs } from './helpers/clock';

beforeAll(applySchema);

// ─── credit_purchases table ───────────────────────────────────────────────────

describe('credit_purchases table schema', () => {
  it('has all required columns', async () => {
    const result = await env.DB.prepare('PRAGMA table_info(credit_purchases)').all();
    const columns = (result.results as Array<{ name: string }>).map((r) => r.name);

    expect(columns).toContain('id');
    expect(columns).toContain('user_id');
    expect(columns).toContain('source');
    expect(columns).toContain('amount_microcents');
    expect(columns).toContain('balance_remaining_microcents');
    expect(columns).toContain('purchased_at');
    expect(columns).toContain('expires_at');
    expect(columns).toContain('warning_sent_at');
    expect(columns).toContain('stripe_payment_intent_id');
    expect(columns).toContain('created_at');
  });

  it('enforces UNIQUE constraint on stripe_payment_intent_id via duplicate insert rejection', async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const userId = 'schema_test_user_01';
    await env.DB.prepare(
      `INSERT INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    )
      .bind(userId, now, now)
      .run();

    const piId = 'pi_test_unique_constraint';

    await env.DB.prepare(
      `INSERT INTO credit_purchases
         (id, user_id, source, amount_microcents, balance_remaining_microcents,
          purchased_at, expires_at, stripe_payment_intent_id, created_at)
       VALUES (?, ?, 'stripe_topup', 1000000, 1000000, ?, ?, ?, ?)`,
    )
      .bind(crypto.randomUUID(), userId, now, now + 31536000000, piId, now)
      .run();

    await expect(
      env.DB.prepare(
        `INSERT INTO credit_purchases
           (id, user_id, source, amount_microcents, balance_remaining_microcents,
            purchased_at, expires_at, stripe_payment_intent_id, created_at)
         VALUES (?, ?, 'stripe_topup', 1000000, 1000000, ?, ?, ?, ?)`,
      )
        .bind(crypto.randomUUID(), userId, now, now + 31536000000, piId, now)
        .run(),
    ).rejects.toThrow();
  });
});

// ─── reconciler_runs table ────────────────────────────────────────────────────

describe('reconciler_runs table schema', () => {
  it('has all required columns', async () => {
    const result = await env.DB.prepare('PRAGMA table_info(reconciler_runs)').all();
    const columns = (result.results as Array<{ name: string }>).map((r) => r.name);

    expect(columns).toContain('id');
    expect(columns).toContain('run_date');
    expect(columns).toContain('started_at');
    expect(columns).toContain('completed_at');
    expect(columns).toContain('customers_processed');
    expect(columns).toContain('breakage_total_microcents');
    expect(columns).toContain('drift_violations');
  });
});

// ─── console_keys table ───────────────────────────────────────────────────────

describe('console_keys table schema (R2-L-01)', () => {
  it('enforces CHECK constraint — rejects hmac_secret shorter than 64 chars', async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const userId = 'schema_ck_constraint_user';
    await env.DB.prepare(
      `INSERT INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    )
      .bind(userId, now, now)
      .run();

    // 'x' violates CHECK (hmac_secret = '' OR hmac_secret LIKE 'enc:%' OR LENGTH(hmac_secret) >= 64)
    await expect(
      env.DB.prepare(
        `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
         VALUES (?, ?, 'test-key', 'x', ?)`,
      )
        .bind('key_schema_ck_test', userId, now)
        .run(),
    ).rejects.toThrow();
  });

  it('accepts hmac_secret = empty string (legacy pre-Phase-79 sentinel)', async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const userId = 'schema_ck_empty_user';
    await env.DB.prepare(
      `INSERT INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    )
      .bind(userId, now, now)
      .run();

    // If the insert throws, the test fails naturally — no assertion wrapper needed.
    await env.DB.prepare(
      `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'test-key', '', ?)`,
    )
      .bind('key_schema_ck_empty', userId, now)
      .run();
  });

  it("accepts hmac_secret starting with 'enc:' (encrypted format)", async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const userId = 'schema_ck_enc_user';
    await env.DB.prepare(
      `INSERT INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    )
      .bind(userId, now, now)
      .run();

    // If the insert throws, the test fails naturally — no assertion wrapper needed.
    await env.DB.prepare(
      `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'test-key', 'enc:someciphertext', ?)`,
    )
      .bind('key_schema_ck_enc', userId, now)
      .run();
  });

  it('new rows use 64-zero DEFAULT when hmac_secret omitted', async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const userId = 'schema_ck_default_user';
    await env.DB.prepare(
      `INSERT INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    )
      .bind(userId, now, now)
      .run();

    await env.DB.prepare(
      `INSERT INTO console_keys (key_id, user_id, name, created_at)
       VALUES (?, ?, 'test-key', ?)`,
    )
      .bind('key_schema_ck_default', userId, now)
      .run();

    const row = await env.DB.prepare('SELECT hmac_secret FROM console_keys WHERE key_id = ?')
      .bind('key_schema_ck_default')
      .first<{ hmac_secret: string }>();

    expect(row).not.toBeNull();
    expect(row!.hmac_secret).toBe('0'.repeat(64));
  });
});

// ─── console_audit_log table ──────────────────────────────────────────────────

// console_audit_log table — migration 0033 applied, schema.sql synchronized.
describe('console_audit_log table schema', () => {
  it('has all required columns', async () => {
    const result = await env.DB.prepare('PRAGMA table_info(console_audit_log)').all();
    const columns = (result.results as Array<{ name: string }>).map((r) => r.name);

    expect(columns).toContain('id');
    expect(columns).toContain('user_id');
    expect(columns).toContain('action_type');
    expect(columns).toContain('target_type');
    expect(columns).toContain('target_id');
    expect(columns).toContain('target_label');
    expect(columns).toContain('ip');
    expect(columns).toContain('payload');
    expect(columns).toContain('created_at');
  });

  it('enforces CHECK constraint — rejects invalid action_type', async () => {
    const now = fixtureNowMs();
    await expect(
      env.DB.prepare(
        `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
         VALUES ('cal_chk_01', 'user_chk_01', 'invalid.action', 'key', null, null, null, '{}', ?)`,
      )
        .bind(now)
        .run(),
    ).rejects.toThrow();
  });

  it('enforces CHECK constraint — rejects invalid target_type', async () => {
    const now = fixtureNowMs();
    await expect(
      env.DB.prepare(
        `INSERT INTO console_audit_log (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
         VALUES ('cal_chk_02', 'user_chk_02', 'key.created', 'invalid_target', null, null, null, '{}', ?)`,
      )
        .bind(now)
        .run(),
    ).rejects.toThrow();
  });

  it('has the (user_id, target_id, created_at) covering index per REVIEWS MEDIUM', async () => {
    const row = await env.DB.prepare(
      `SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_cal_user_target_id_created'`,
    ).first<{ sql: string }>();

    expect(row).not.toBeNull();
    expect(row!.sql).toContain('user_id');
    expect(row!.sql).toContain('target_id');
    expect(row!.sql).toContain('created_at DESC');
  });
});

// ─── users table: GitHub identity (migration 0009) ───────────────────────────
// schema.sql and the baseline migration once omitted these columns, and every
// console test added them by hand. A database built from schema.sql alone must
// carry them, or console sign-in fails on a fresh install.

describe('users table: GitHub identity columns come from schema.sql alone', () => {
  it('has github_id and github_login', async () => {
    const result = await env.DB.prepare('PRAGMA table_info(users)').all();
    const columns = (result.results as Array<{ name: string; type: string }>).map((r) => `${r.name}:${r.type}`);

    expect(columns).toContain('github_id:INTEGER');
    expect(columns).toContain('github_login:TEXT');
  });

  it('rejects a second user with the same github_id', async () => {
    await resetTestState();
    const now = fixtureNowMs();
    const insert = (id: string) =>
      env.DB.prepare(
        `INSERT INTO users (id, github_id, github_login, status, tier, created_at, updated_at)
         VALUES (?, 424242, 'octocat', 'active', 'free', ?, ?)`,
      )
        .bind(id, now, now)
        .run();

    await insert('schema_test_gh_user_01');
    await expect(insert('schema_test_gh_user_02')).rejects.toThrow(/UNIQUE constraint failed: users\.github_id/);
  });
});
