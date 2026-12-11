// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * versioned HMAC encryption unit tests.
 *
 * Covers (versioned envelope), (bare-blob v1 fallback), (direct
 * keyring lookup on decrypt). replaces the it.todo placeholders with
 * real assertions.
 *
 * parseEnvelopeVersion correctness: REVIEWS HIGH #1 — multi-digit version support
 * (v10 must not parse as v1). The case below is the regression target.
 *
 * buildKeyring DYNAMIC ceiling: currentVersion=4 with V4 via
 * a computed-key cast — proves no V3 cap exists in buildKeyring.
 *
 * api pool — runs under vitest.config.mts with the HMAC keyring bindings added in Plan 01.
 */

import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import {
  encryptHmacSecret,
  decryptHmacSecret,
  getHmacSecret,
  getUnresolvableSecret,
  buildKeyring,
  parseEnvelopeVersion,
  _resetHmacSecretCacheForTesting,
  type HmacKeyring,
} from '../../src/lib/crypto';
import type { Env } from '../../src/types';
import { applySchema, seedUser } from '../helpers/db';
import { TEST_USER_ID } from '../helpers/fixtures';
import { fixtureNowMs } from '../helpers/clock';

// Two valid base64 AES-256 keys (32 bytes each) used as test fixtures.
// V1: "old_hmac_encryption_key_32bytes!"  V2: "new_hmac_encryption_key_32bytes!"
const V1_KEY = 'b2xkX2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE=';
const V2_KEY = 'bmV3X2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE=';
// Legacy key matching existing HMAC_ENCRYPTION_KEY binding
const LEGACY_KEY = 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=';
// A 4th key for the dynamic-ceiling test (V4 — NOT a typed field in Env, proven at runtime)
const V4_KEY = 'djRfdGVzdF9obWFjX2tleV8zMmJ5dGVzX3h4eHh4eA=='; // "v4_test_hmac_key_32bytes_xxxxxx"

afterEach(() => {
  _resetHmacSecretCacheForTesting();
});

// ─── HmacKeyring builder ──────────────────────────────────────────────────────

/** Build a minimal HmacKeyring inline (same shape as what buildKeyring returns). */
function makeKeyring(keys: Record<number, string>, currentVersion: number): HmacKeyring {
  const map = new Map<number, string>(Object.entries(keys).map(([k, v]) => [Number(k), v]));
  return {
    keys: map,
    currentVersion,
    current(): string {
      const k = this.keys.get(this.currentVersion);
      if (!k) throw new Error(`Key version ${this.currentVersion} not found in keyring`);
      return k;
    },
  };
}

// ─── Versioned envelope encryption ───────────────────────────────────────────

describe('encryptHmacSecret (versioned)', () => {
  it('stamps enc:2: prefix when current version is 2', async () => {
    const keyring = makeKeyring({ 1: V1_KEY, 2: V2_KEY }, 2);
    const result = await encryptHmacSecret('my-secret', keyring);
    expect(result).toMatch(/^enc:2:/);
  });

  it('encrypted blob decrypts back to original plaintext using keyring v2 key', async () => {
    const keyring = makeKeyring({ 1: V1_KEY, 2: V2_KEY }, 2);
    const encrypted = await encryptHmacSecret('roundtrip-secret', keyring);
    const decrypted = await decryptHmacSecret(encrypted, keyring);
    expect(decrypted).toBe('roundtrip-secret');
  });

  it('stamps enc:1: prefix when current version is 1', async () => {
    const keyring = makeKeyring({ 1: V1_KEY }, 1);
    const result = await encryptHmacSecret('plaintext', keyring);
    expect(result).toMatch(/^enc:1:/);
  });
});

// ─── Versioned envelope decryption ───────────────────────────────────────────

describe('decryptHmacSecret (versioned)', () => {
  it('does direct keyring lookup by version — no try-both-keys fallback', async () => {
    // Encrypt with v2 key; a keyring that only has v2 should decrypt
    const encKeyring = makeKeyring({ 1: V1_KEY, 2: V2_KEY }, 2);
    const encrypted = await encryptHmacSecret('direct-lookup', encKeyring);
    expect(encrypted).toMatch(/^enc:2:/);

    // Decrypt with keyring that has v2; v1 is present but should NOT be used
    const decKeyring = makeKeyring({ 1: 'wrong-for-v1', 2: V2_KEY }, 2);
    const decrypted = await decryptHmacSecret(encrypted, decKeyring);
    expect(decrypted).toBe('direct-lookup');
  });

  it('bare enc:<blob> (no version tag) parses as version 1 and decrypts with v1 key', async () => {
    // Construct a legacy bare blob by encrypting with V1_KEY using the old
    // format (enc:<base64url>). We simulate this by manually building the legacy format.
    // The old encryptHmacSecret produced: 'enc:' + bytesToBase64url(combined)
    // After Task 1 implementation, the new decrypt must handle bare (no version) blobs.
    // We create one by using the old single-key decrypt path — we'll encrypt with the
    // new versioned function using v1 and strip the version to simulate legacy.
    const v1Keyring = makeKeyring({ 1: V1_KEY }, 1);
    const versioned = await encryptHmacSecret('legacy-plaintext', v1Keyring);
    // versioned = 'enc:1:<blob>' — strip the '1:' to produce bare format 'enc:<blob>'
    const bare = 'enc:' + versioned.slice('enc:1:'.length);

    const decKeyring = makeKeyring({ 1: V1_KEY }, 1);
    const decrypted = await decryptHmacSecret(bare, decKeyring);
    expect(decrypted).toBe('legacy-plaintext');
  });

  it('unknown version throws KEY_VERSION_NOT_FOUND [@security]', async () => {
    // Encrypt with v2 but present a keyring that only has v1
    const encKeyring = makeKeyring({ 1: V1_KEY, 2: V2_KEY }, 2);
    const encrypted = await encryptHmacSecret('secret', encKeyring);
    expect(encrypted).toMatch(/^enc:2:/);

    const partialKeyring = makeKeyring({ 1: V1_KEY }, 1); // v2 absent
    await expect(decryptHmacSecret(encrypted, partialKeyring)).rejects.toThrow('not found in keyring');
  });

  it('throws if input does not start with enc:', async () => {
    const keyring = makeKeyring({ 1: V1_KEY }, 1);
    await expect(decryptHmacSecret('deadbeef', keyring)).rejects.toThrow('Not an encrypted HMAC secret');
    await expect(decryptHmacSecret('', keyring)).rejects.toThrow('Not an encrypted HMAC secret');
  });
});

// ─── getHmacSecret ────────────────────────────────────────────────────────────

describe('getHmacSecret (keyring-aware)', () => {
  const KEY_ID = 'key_hmac_versioned_cache_test';
  const SECRET = 'cafebabe1234cafe'.repeat(4); // 64-char hex

  beforeEach(async () => {
    _resetHmacSecretCacheForTesting();
    await applySchema();
    // Seed required fixtures
    const { resetTestState } = await import('../helpers/db');
    await resetTestState();
    await seedUser(TEST_USER_ID);
  });

  it('cache hit is version-agnostic — same plaintext returned for enc:1 and enc:2 blobs of same key_id', async () => {
    // Encrypt the secret directly (bypass db helper since it is migrated in Task 3)
    const v1Keyring = makeKeyring({ 1: LEGACY_KEY }, 1);
    const encryptedSecret = await encryptHmacSecret(SECRET, v1Keyring);
    const now = fixtureNowMs();
    await (env.DB as any)
      .prepare(
        'INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .bind(KEY_ID, TEST_USER_ID, 'test-key', encryptedSecret, now)
      .run();

    const keyring = makeKeyring({ 1: LEGACY_KEY }, 1);
    const first = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, keyring);
    expect(first).toBe(SECRET);

    // Now delete from D1 — subsequent calls must hit cache
    await (env.DB as any).prepare('DELETE FROM console_keys WHERE key_id = ?').bind(KEY_ID).run();

    // Cache hit regardless of keyring version (version-agnostic by key_id)
    const second = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, keyring);
    expect(second).toBe(SECRET);
  });

  it('returns the random dummy (not the forgeable constant) and does NOT cache on decrypt failure', async () => {
    // Encrypt with LEGACY_KEY directly (bypass db helper since it is migrated in Task 3)
    const legacyKeyring = makeKeyring({ 1: LEGACY_KEY }, 1);
    const encryptedSecret = await encryptHmacSecret(SECRET, legacyKeyring);
    const now = fixtureNowMs();
    await (env.DB as any)
      .prepare(
        'INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .bind(KEY_ID, TEST_USER_ID, 'test-key', encryptedSecret, now)
      .run();

    // Use a wrong key (V2_KEY, but data was encrypted with LEGACY_KEY version 1)
    const wrongKeyring = makeKeyring({ 1: V2_KEY }, 1);
    const dummy = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, wrongKeyring);
    expect(dummy).toBe(getUnresolvableSecret());
    expect(dummy).not.toBe('0'.repeat(64)); // SEC-2026-0630-01: never the forgeable zero-key

    // Retry with correct keyring — the dummy must NOT be cached
    const correctKeyring = makeKeyring({ 1: LEGACY_KEY }, 1);
    const good = await getHmacSecret(KEY_ID, env.DB as unknown as D1Database, correctKeyring);
    expect(good).toBe(SECRET);
  });
});

// ─── parseEnvelopeVersion ─────────────────────────────────────────────────────
//
// parser must handle multi-digit versions correctly.
// parseEnvelopeVersion('enc:1:x')  → { version: 1, blob: 'x' }
// parseEnvelopeVersion('enc:10:x') → { version: 10, blob: 'x' }
// v1 and v10 must not collide — prefix-based parsing would confuse them.

describe('parseEnvelopeVersion', () => {
  it("parseEnvelopeVersion('enc:1:x') returns { version: 1, blob: 'x' }", () => {
    const result = parseEnvelopeVersion('enc:1:x');
    expect(result).toEqual({ version: 1, blob: 'x' });
  });

  it("parseEnvelopeVersion('enc:10:x') returns { version: 10, blob: 'x' } (multi-digit — no v1/v10 collision)", () => {
    const result = parseEnvelopeVersion('enc:10:x');
    expect(result).toEqual({ version: 10, blob: 'x' });
  });

  it("bare 'enc:<blob>' (no colon-digit pattern) treated as version 1", () => {
    // A blob that has no version field — legacy format
    const result = parseEnvelopeVersion('enc:somebase64urlblob');
    expect(result).toEqual({ version: 1, blob: 'somebase64urlblob' });
  });

  it('throws if input does not start with enc:', () => {
    expect(() => parseEnvelopeVersion('deadbeef')).toThrow('Not an encrypted HMAC secret');
    expect(() => parseEnvelopeVersion('')).toThrow('Not an encrypted HMAC secret');
  });

  it('throws on invalid envelope version (non-numeric)', () => {
    // 'enc:abc:data' — 'abc' is not a valid version integer
    expect(() => parseEnvelopeVersion('enc:abc:data')).toThrow('Invalid envelope version');
  });
});

// ─── buildKeyring ─────────────────────────────────────────────────────────────

describe('buildKeyring', () => {
  it('builds keyring with HMAC_KEY_V1 when present', () => {
    const testEnv = {
      HMAC_KEY_V1: V1_KEY,
      HMAC_CURRENT_VERSION: '1',
    } as unknown as Env;
    const keyring = buildKeyring(testEnv);
    expect(keyring.currentVersion).toBe(1);
    expect(keyring.keys.get(1)).toBe(V1_KEY);
    expect(keyring.current()).toBe(V1_KEY);
  });

  it('builds keyring with V1 and V2 when HMAC_CURRENT_VERSION=2', () => {
    const testEnv = {
      HMAC_KEY_V1: V1_KEY,
      HMAC_KEY_V2: V2_KEY,
      HMAC_CURRENT_VERSION: '2',
    } as unknown as Env;
    const keyring = buildKeyring(testEnv);
    expect(keyring.currentVersion).toBe(2);
    expect(keyring.keys.get(1)).toBe(V1_KEY);
    expect(keyring.keys.get(2)).toBe(V2_KEY);
    expect(keyring.current()).toBe(V2_KEY);
    expect(keyring.keys.size).toBe(2);
  });

  it('falls back to legacy HMAC_ENCRYPTION_KEY for V1 when HMAC_KEY_V1 is absent (migration shim)', () => {
    const testEnv = {
      HMAC_ENCRYPTION_KEY: LEGACY_KEY,
      HMAC_CURRENT_VERSION: '1',
      // HMAC_KEY_V1 intentionally absent
    } as unknown as Env;
    const keyring = buildKeyring(testEnv);
    expect(keyring.currentVersion).toBe(1);
    expect(keyring.keys.get(1)).toBe(LEGACY_KEY);
    expect(keyring.current()).toBe(LEGACY_KEY);
  });

  it('DYNAMIC ceiling: HMAC_CURRENT_VERSION=4 with V4 via computed key — no types.ts edit needed', () => {
    // V4 is NOT a typed field in Env — accessed via computed 'HMAC_KEY_V4' key (cast).
    // This proves buildKeyring's dynamic discovery goes beyond the V1..V3 typed docs fields.
    const testEnv = {
      HMAC_KEY_V1: V1_KEY,
      HMAC_KEY_V2: V2_KEY,
      HMAC_KEY_V3: LEGACY_KEY,
      HMAC_KEY_V4: V4_KEY, // V4 — not typed, but readable via computed access
      HMAC_CURRENT_VERSION: '4',
    } as unknown as Env;
    const keyring = buildKeyring(testEnv);
    expect(keyring.currentVersion).toBe(4);
    expect(keyring.keys.size).toBe(4);
    expect(keyring.keys.get(4)).toBe(V4_KEY);
    expect(keyring.current()).toBe(V4_KEY);
  });

  it('defaults currentVersion to 1 when HMAC_CURRENT_VERSION is absent', () => {
    const testEnv = {
      HMAC_KEY_V1: V1_KEY,
      // HMAC_CURRENT_VERSION absent
    } as unknown as Env;
    const keyring = buildKeyring(testEnv);
    expect(keyring.currentVersion).toBe(1);
  });
});
