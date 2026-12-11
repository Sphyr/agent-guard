// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { rekeyHmacEncryption } from '../../src/jobs/rekey-hmac';
import { encryptHmacSecret, decryptHmacSecret, type HmacKeyring } from '../../src/lib/crypto';
import { applySchema, resetTestState, seedUser, buildTestKeyring } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

// Two distinct valid AES-256 keys (base64, 32 bytes).
const OLD_KEY = 'b2xkX2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE='; // "old_hmac_encryption_key_32bytes!"
const NEW_KEY = 'bmV3X2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE='; // "new_hmac_encryption_key_32bytes!"
const UID = 'user_rekey_test';

// Keyring helpers: OLD_KEY at version 1, NEW_KEY becomes version 2 (the current).
// Used to migrate the original 3 tests off the raw (db, oldKey, newKey) signature.
function makeV1Keyring(): HmacKeyring {
  return {
    keys: new Map([[1, OLD_KEY]]),
    currentVersion: 1,
    current() {
      return this.keys.get(1)!;
    },
  };
}

function makeRotationKeyring(): HmacKeyring {
  return {
    keys: new Map([
      [1, OLD_KEY],
      [2, NEW_KEY],
    ]),
    currentVersion: 2,
    current() {
      return this.keys.get(2)!;
    },
  };
}

function makeV2Keyring(): HmacKeyring {
  return {
    keys: new Map([[2, NEW_KEY]]),
    currentVersion: 2,
    current() {
      return this.keys.get(2)!;
    },
  };
}

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  await seedUser(UID);
});

// Seeds a console_keys row encrypted under the given keyring (currentVersion).
async function seedKeyRow(keyId: string, plaintext: string, keyring: HmacKeyring): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, 'k', ?, ?)`,
  )
    .bind(keyId, UID, await encryptHmacSecret(plaintext, keyring), fixtureNowMs())
    .run();
}

// Seeds a console_webhooks row encrypted under the given keyring (currentVersion).
async function seedWebhookRow(id: string, secret: string, keyring: HmacKeyring): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO console_webhooks (id, user_id, url, secret, created_at, updated_at) VALUES (?, ?, 'https://example.com/hook', ?, ?, ?)`,
  )
    .bind(id, UID, await encryptHmacSecret(secret, keyring), fixtureNowMs(), fixtureNowMs())
    .run();
}

describe('rekeyHmacEncryption', () => {
  // ─── Original 3 tests migrated to the keyring signature ─

  it('re-encrypts console_keys + console_webhooks from old to new key with plaintext preserved', async () => {
    // Seed rows on v1 (OLD_KEY)
    await seedKeyRow('key_rk_1', 'secret-one-0123456789abcdef0123456789abcdef', makeV1Keyring());
    await seedKeyRow('key_rk_2', 'secret-two-0123456789abcdef0123456789abcdef', makeV1Keyring());
    await seedWebhookRow('wh_1', 'webhook-secret-0123456789abcdef', makeV1Keyring());

    // Run re-key with rotation keyring (v1=OLD, v2=NEW, current=2)
    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);
    expect(report.console_keys).toEqual({ rekeyed: 2, skipped: 0, failed: 0 });
    expect(report.console_webhooks).toEqual({ rekeyed: 1, skipped: 0, failed: 0 });

    // Version transition reporting
    expect(report.from_versions).toEqual([1]);
    expect(report.to_version).toBe(2);

    // Every row decrypts with the v2 keyring to the original plaintext.
    const v2kr = makeV2Keyring();
    const row = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_rk_1'").first<{
      hmac_secret: string;
    }>();
    expect(await decryptHmacSecret(row!.hmac_secret, v2kr)).toBe('secret-one-0123456789abcdef0123456789abcdef');
    const wh = await env.DB.prepare("SELECT secret FROM console_webhooks WHERE id = 'wh_1'").first<{
      secret: string;
    }>();
    expect(await decryptHmacSecret(wh!.secret, v2kr)).toBe('webhook-secret-0123456789abcdef');
  });

  it('is idempotent — a second run skips already-rekeyed rows', async () => {
    // Seed on v1, run rotation to v2
    await seedKeyRow('key_rk_3', 'secret-three-0123456789abcdef0123456789abcd', makeV1Keyring());
    const kr = makeRotationKeyring();
    await rekeyHmacEncryption(env.DB, kr);

    // Second run: all rows are now on v2 (currentVersion), must be skipped
    const second = await rekeyHmacEncryption(env.DB, kr);
    expect(second.console_keys).toEqual({ rekeyed: 0, skipped: 1, failed: 0 });
    expect(second.from_versions).toEqual([]); // nothing rekeyed → empty
  });

  it('leaves rows encrypted with an unknown key untouched and counts them failed', async () => {
    const OTHER_KEY = 'b3RoZXJfaG1hY19lbmNyeXB0aW9uX2tleV8zMmJ5dGU='; // 32 bytes, neither old nor new
    const otherKeyring: HmacKeyring = {
      keys: new Map([[1, OTHER_KEY]]),
      currentVersion: 1,
      current() {
        return this.keys.get(1)!;
      },
    };
    await seedKeyRow('key_rk_4', 'secret-four-0123456789abcdef0123456789abcde', otherKeyring);
    const before = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_rk_4'").first<{
      hmac_secret: string;
    }>();

    // Rotation keyring only knows about OLD (v1) and NEW (v2) — the OTHER key is not in it.
    // But the row was seeded with a raw enc:1:... blob using OTHER_KEY material; version is 1,
    // and while v1 IS in the rotation keyring, the AES-GCM tag will fail decryption.
    // The job must count this as failed and leave the row untouched.
    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);
    expect(report.console_keys).toEqual({ rekeyed: 0, skipped: 0, failed: 1 });

    const after = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_rk_4'").first<{
      hmac_secret: string;
    }>();
    expect(after!.hmac_secret).toBe(before!.hmac_secret); // untouched
  });

  // ─── New keyring-driven behavior cases (it.todo scaffolds filled) ────

  it('keyring-driven rekey re-encrypts v1-versioned rows to v2 and skips already-v2 rows', async () => {
    // Seed 3 rows on v1, 2 rows already on v2
    await seedKeyRow('key_v1_a', 'pt-a-0123456789abcdef0123456789abcdef', makeV1Keyring());
    await seedKeyRow('key_v1_b', 'pt-b-0123456789abcdef0123456789abcdef', makeV1Keyring());
    await seedKeyRow('key_v1_c', 'pt-c-0123456789abcdef0123456789abcdef', makeV1Keyring());
    await seedKeyRow('key_v2_a', 'pt-v2a-0123456789abcdef0123456789abcde', makeV2Keyring());
    await seedKeyRow('key_v2_b', 'pt-v2b-0123456789abcdef0123456789abcde', makeV2Keyring());

    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);
    expect(report.console_keys).toEqual({ rekeyed: 3, skipped: 2, failed: 0 });
    expect(report.from_versions).toEqual([1]);
    expect(report.to_version).toBe(2);

    // All previously-v1 rows now decrypt with v2 key
    const v2kr = makeV2Keyring();
    for (const [keyId, pt] of [
      ['key_v1_a', 'pt-a-0123456789abcdef0123456789abcdef'],
      ['key_v1_b', 'pt-b-0123456789abcdef0123456789abcdef'],
      ['key_v1_c', 'pt-c-0123456789abcdef0123456789abcdef'],
    ] as const) {
      const row = await env.DB.prepare(`SELECT hmac_secret FROM console_keys WHERE key_id = '${keyId}'`).first<{
        hmac_secret: string;
      }>();
      expect(row!.hmac_secret).toMatch(/^enc:2:/);
      expect(await decryptHmacSecret(row!.hmac_secret, v2kr)).toBe(pt);
    }
  });

  it('mixed v1/v2/unknown-version rows: v1 gets rekeyed, v2 skipped, unknown counted as failed', async () => {
    // v1 row (will be rekeyed)
    await seedKeyRow('key_mixed_v1', 'pt-v1-0123456789abcdef0123456789abcdef', makeV1Keyring());
    // v2 row (already current — skipped)
    await seedKeyRow('key_mixed_v2', 'pt-v2-0123456789abcdef0123456789abcdef', makeV2Keyring());
    // Row encrypted with a version the keyring does NOT contain (v3)
    const v3Keyring: HmacKeyring = {
      keys: new Map([[3, OLD_KEY]]),
      currentVersion: 3,
      current() {
        return this.keys.get(3)!;
      },
    };
    await seedKeyRow('key_mixed_v3', 'pt-v3-0123456789abcdef0123456789abcdef', v3Keyring);

    // Rotation keyring only has v1 and v2 — v3 is unknown
    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);
    expect(report.console_keys).toEqual({ rekeyed: 1, skipped: 1, failed: 1 });
    // from_versions should only include versions actually rekeyed (v1), not v2 (skipped) or v3 (unknown/failed)
    expect(report.from_versions).toEqual([1]);
    expect(report.to_version).toBe(2);

    // v3 row left untouched
    const v3Row = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_mixed_v3'").first<{
      hmac_secret: string;
    }>();
    expect(v3Row!.hmac_secret).toMatch(/^enc:3:/);
  });

  it('batch path used for >50 rows (chunked update loop, not single-statement)', async () => {
    // Seed 55 rows on v1 to exercise the REKEY_BATCH_SIZE=50 chunked-batch path
    const N = 55;
    const plaintexts: string[] = [];
    for (let i = 0; i < N; i++) {
      const pt = `pt-batch-${String(i).padStart(3, '0')}-0123456789abcdef0123456789abcdef`;
      plaintexts.push(pt);
      await seedKeyRow(`key_batch_${i}`, pt, makeV1Keyring());
    }

    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);
    expect(report.console_keys).toEqual({ rekeyed: N, skipped: 0, failed: 0 });
    expect(report.from_versions).toEqual([1]);

    // Spot-check: first and last rows are correctly re-encrypted to v2
    const v2kr = makeV2Keyring();
    const first = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_batch_0'").first<{
      hmac_secret: string;
    }>();
    expect(first!.hmac_secret).toMatch(/^enc:2:/);
    expect(await decryptHmacSecret(first!.hmac_secret, v2kr)).toBe(plaintexts[0]);

    const last = await env.DB.prepare(
      `SELECT hmac_secret FROM console_keys WHERE key_id = 'key_batch_${N - 1}'`,
    ).first<{ hmac_secret: string }>();
    expect(last!.hmac_secret).toMatch(/^enc:2:/);
    expect(await decryptHmacSecret(last!.hmac_secret, v2kr)).toBe(plaintexts[N - 1]);
  });

  it('round-trip verify rejects tampered re-encrypted blob (AES-GCM tag mismatch)', async () => {
    // Seed a v1 row
    await seedKeyRow('key_tamper', 'pt-tamper-0123456789abcdef0123456789abcdef', makeV1Keyring());

    // Spy on encryptHmacSecret to return a corrupted blob for this row
    const cryptoMod = await import('../../src/lib/crypto');
    const origEncrypt = cryptoMod.encryptHmacSecret;

    let callCount = 0;
    const encryptSpy = vi.spyOn(cryptoMod, 'encryptHmacSecret').mockImplementation(async (pt, kr) => {
      callCount++;
      const real = await origEncrypt(pt, kr);
      // Corrupt the blob by flipping the last few chars — AES-GCM tag will fail
      // Only corrupt the first encrypt call (the re-encrypt for this row)
      if (callCount === 1) {
        return real.slice(0, -4) + 'XXXX';
      }
      return real;
    });

    const kr = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, kr);

    encryptSpy.mockRestore();

    // The tampered blob fails round-trip verify → counted as failed, row NOT updated
    expect(report.console_keys).toEqual({ rekeyed: 0, skipped: 0, failed: 1 });

    // Row still has the original v1 blob
    const row = await env.DB.prepare("SELECT hmac_secret FROM console_keys WHERE key_id = 'key_tamper'").first<{
      hmac_secret: string;
    }>();
    expect(row!.hmac_secret).toMatch(/^enc:1:/);
  });
});
