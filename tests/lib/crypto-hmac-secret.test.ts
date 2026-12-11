// Workers-pool integration tests for getHmacSecret() against a real Miniflare D1.
//
// These tests deliberately import `cloudflare:test` for `env.DB`, so they run ONLY
// under the api/Workers pool (vitest.config.mts) — NOT under the Node/forks pool or
// Stryker. Keeping them OUT of vitest.config.node.mts is what lets the sibling
// tests/lib/crypto.test.ts stay clean of `cloudflare:test` and remain Stryker-eligible
// (TEST-STRATEGY.md "Workers-Pool Gold Standard" — crypto.test.ts must stay clean).
//
// getHmacSecret's branch logic is mutation-covered by the fake-D1 unit suite in
// crypto.test.ts. The value these integration tests add is verifying the real SQL
// (`SELECT hmac_secret FROM console_keys WHERE key_id = ?`) executes against the live
// schema and that seedConsoleKeyWithHmac's AES-256-GCM round-trip is decryptable.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser, seedConsoleKeyWithHmac, buildTestKeyring } from '../helpers/db';
import { TEST_USER_ID } from '../helpers/fixtures';
import { fixtureNowMs } from '../helpers/clock';
import { getHmacSecret, getUnresolvableSecret, _resetHmacSecretCacheForTesting } from '../../src/lib/crypto';

describe('getHmacSecret — real D1 integration [@security]', () => {
  // buildTestKeyring() wraps TEST_ENC_KEY in a keyring; used throughout this suite.
  const KEY_ID = 'key_hmac_cache_test';
  const SECRET = 'deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234';
  // SEC-2026-0630-01: the former forgeable constant. The unresolvable-secret path must
  // now return the random getUnresolvableSecret() dummy — NEVER this guessable value.
  const OLD_FORGEABLE_CONSTANT = '0'.repeat(64);

  beforeEach(async () => {
    _resetHmacSecretCacheForTesting();
    await applySchema();
    await resetTestState();
    await seedUser(TEST_USER_ID);
  });

  afterEach(() => {
    _resetHmacSecretCacheForTesting();
  });

  it('returns decrypted secret on D1 hit', async () => {
    await seedConsoleKeyWithHmac(KEY_ID, TEST_USER_ID, SECRET);
    const result = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring());
    expect(result).toBe(SECRET);
  });

  it('returns cached value on second call without hitting D1', async () => {
    await seedConsoleKeyWithHmac(KEY_ID, TEST_USER_ID, SECRET);
    await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring()); // warms cache
    // Delete from D1 to prove the second call uses cache, not D1
    await (env.DB as any).prepare('DELETE FROM console_keys WHERE key_id = ?').bind(KEY_ID).run();
    const result = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring());
    expect(result).toBe(SECRET);
  });

  it('returns the random dummy (not the forgeable constant) and does NOT cache when row is missing — allows retry', async () => {
    const result = await getHmacSecret('no_such_key', env.DB as unknown as D1Database, buildTestKeyring());
    expect(result).toBe(getUnresolvableSecret());
    expect(result).not.toBe(OLD_FORGEABLE_CONSTANT); // SEC-2026-0630-01: never the guessable zero-key
    // Insert the row — if the dummy were cached, this retry would still return the dummy
    await seedConsoleKeyWithHmac('no_such_key', TEST_USER_ID, SECRET);
    const retry = await getHmacSecret('no_such_key', env.DB as unknown as D1Database, buildTestKeyring());
    expect(retry).toBe(SECRET);
  });

  it('returns the random dummy and does NOT cache when stored value has no enc: prefix', async () => {
    // Schema CHECK allows LENGTH >= 64 without 'enc:' prefix — use a 64-char hex string.
    // This simulates a legacy/plaintext row that was written before the enc: convention.
    await (env.DB as any)
      .prepare(
        'INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .bind(KEY_ID, TEST_USER_ID, 'test', 'a'.repeat(64), fixtureNowMs())
      .run();
    const result = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring());
    expect(result).toBe(getUnresolvableSecret());
    expect(result).not.toBe(OLD_FORGEABLE_CONSTANT);
  });

  it('returns the random dummy and does NOT cache when decryption fails — allows retry with correct key', async () => {
    // seedConsoleKeyWithHmac encrypts SECRET with buildTestKeyring() internally.
    // wrongKeyring uses a valid 32-byte AES-256 key but wrong material → decrypt throws.
    await seedConsoleKeyWithHmac(KEY_ID, TEST_USER_ID, SECRET);
    const wrongKey = 'YWx0ZXJuYXRlX2htYWNfZW5jcnlwdGlvbl9rZXlfMzI='; // 32-byte alternate
    const badResult = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring(wrongKey));
    expect(badResult).toBe(getUnresolvableSecret());
    expect(badResult).not.toBe(OLD_FORGEABLE_CONSTANT);
    // Retry with the correct keyring — if sentinel were cached, this would also be sentinel
    const goodResult = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, buildTestKeyring());
    expect(goodResult).toBe(SECRET);
  });
});
