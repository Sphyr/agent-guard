import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedKey } from './db';
import { updateKeyFlags } from '../../src/lib/db/keys';
import { TEST_KEY_ID } from './fixtures';

// Apply schema once — all DDL is IF NOT EXISTS (idempotent).
beforeAll(async () => {
  await applySchema();
});

// Clean data before each test so rows from prior tests don't interfere.
beforeEach(async () => {
  await resetTestState();
});

describe('seedKey()', () => {
  it('inserts a key_flags row with predictable defaults when called with no arguments', async () => {
    await seedKey();

    const result = await env.DB.prepare(
      'SELECT * FROM key_flags WHERE key_id = ?'
    ).bind(TEST_KEY_ID).first<Record<string, unknown>>();

    expect(result).not.toBeNull();
    expect(result!['key_id']).toBe(TEST_KEY_ID);
    expect(result!['dry_run']).toBe(0);
    expect(result!['spend_limit_credits']).toBeNull();
    expect(result!['spend_used_credits']).toBe(0);
    expect(result!['hourly_limit_credits']).toBeNull();
    expect(result!['hourly_used_credits']).toBe(0);
    expect(result!['current_hour_bucket']).toBe(0);
    expect(result!['inbound_safety_mode']).toBe('BLOCK');
    expect(result!['max_response_bytes']).toBeNull();
    expect(result!['products_enabled']).toBe('gateway,trace');
    expect(typeof result!['updated_at']).toBe('number');
    expect(result!['updated_by']).toBe('test');
  });

  it('accepts Partial<KeyFlagsRecord> overrides that replace defaults', async () => {
    await seedKey({
      dry_run: 1,
      inbound_safety_mode: 'REPORT',
      products_enabled: 'gateway,llm',
      spend_limit_credits: 5_000_000,
    });

    const result = await env.DB.prepare(
      'SELECT * FROM key_flags WHERE key_id = ?'
    ).bind(TEST_KEY_ID).first<Record<string, unknown>>();

    expect(result).not.toBeNull();
    // Overridden fields
    expect(result!['dry_run']).toBe(1);
    expect(result!['inbound_safety_mode']).toBe('REPORT');
    expect(result!['products_enabled']).toBe('gateway,llm');
    expect(result!['spend_limit_credits']).toBe(5_000_000);
    // Non-overridden defaults remain
    expect(result!['spend_used_credits']).toBe(0);
    expect(result!['hourly_limit_credits']).toBeNull();
  });

  it('overwrites an existing key_flags row when called again with new overrides (INSERT OR REPLACE)', async () => {
    await seedKey({ dry_run: 0 });
    await seedKey({ dry_run: 1 });

    const result = await env.DB.prepare(
      'SELECT * FROM key_flags WHERE key_id = ?'
    ).bind(TEST_KEY_ID).first<Record<string, unknown>>();

    expect(result).not.toBeNull();
    expect(result!['dry_run']).toBe(1);
  });

  it('accepts a custom key_id override', async () => {
    const customId = 'key_custom_override_test';
    await seedKey({ key_id: customId });

    const result = await env.DB.prepare(
      'SELECT * FROM key_flags WHERE key_id = ?'
    ).bind(customId).first<Record<string, unknown>>();

    expect(result).not.toBeNull();
    expect(result!['key_id']).toBe(customId);
    expect(result!['inbound_safety_mode']).toBe('BLOCK');
  });
});

describe('updateKeyFlags()', () => {
  it('returns a D1PreparedStatement without executing the write — caller must .run() or batch', async () => {
    await seedKey({ products_enabled: '' });

    const stmt = await updateKeyFlags(env.DB, TEST_KEY_ID, { products_enabled: 'gateway' }, 'test-actor');

    // Write must NOT have happened yet
    const before = await env.DB.prepare('SELECT products_enabled FROM key_flags WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ products_enabled: string }>();
    expect(before?.products_enabled).toBe('');

    // Caller executes the statement
    await stmt!.run();

    const after = await env.DB.prepare('SELECT products_enabled FROM key_flags WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ products_enabled: string }>();
    expect(after?.products_enabled).toBe('gateway');
  });

  it('returns null for an empty patch without a DB round-trip', async () => {
    await seedKey({ products_enabled: 'gateway,trace' });

    const stmt = await updateKeyFlags(env.DB, TEST_KEY_ID, {}, 'test-actor');

    expect(stmt).toBeNull();

    // Sentinel value unchanged — no write happened
    const row = await env.DB.prepare('SELECT products_enabled FROM key_flags WHERE key_id = ?')
      .bind(TEST_KEY_ID)
      .first<{ products_enabled: string }>();
    expect(row?.products_enabled).toBe('gateway,trace');
  });

  it('writes products_enabled column via UPSERT when .run() is called', async () => {
    await seedKey();

    const stmt = await updateKeyFlags(env.DB, TEST_KEY_ID, { products_enabled: 'gateway,trace' }, 'test-actor');
    await stmt!.run();

    const row = await env.DB.prepare(
      'SELECT products_enabled FROM key_flags WHERE key_id = ?',
    ).bind(TEST_KEY_ID).first<{ products_enabled: string }>();

    expect(row?.products_enabled).toBe('gateway,trace');
  });

  it('overwrites products_enabled on second call (UPSERT semantics)', async () => {
    await seedKey({ products_enabled: 'gateway,trace' });

    const stmt = await updateKeyFlags(env.DB, TEST_KEY_ID, { products_enabled: 'gateway' }, 'test-actor');
    await stmt!.run();

    const row = await env.DB.prepare(
      'SELECT products_enabled FROM key_flags WHERE key_id = ?',
    ).bind(TEST_KEY_ID).first<{ products_enabled: string }>();

    expect(row?.products_enabled).toBe('gateway');
  });

  it('empty patch is a no-op and does not alter existing products_enabled value', async () => {
    await seedKey({ products_enabled: 'gateway,trace' });

    await updateKeyFlags(env.DB, TEST_KEY_ID, {}, 'test-actor');

    const row = await env.DB.prepare(
      'SELECT products_enabled FROM key_flags WHERE key_id = ?',
    ).bind(TEST_KEY_ID).first<{ products_enabled: string }>();

    // Sentinel value unchanged
    expect(row?.products_enabled).toBe('gateway,trace');
  });
});
