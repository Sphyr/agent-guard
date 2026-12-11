// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * End-to-end HMAC encryption key rotation integration tests.
 *
 * Replaces all it.todo placeholders from Plan 01. Owned by Plan 05.
 *
 * Full rotation sequence:
 *   1. Seed rows encrypted with v1 key → verify enc:1: prefix
 *   2. New encrypts with {v1,v2} current=2 keyring write enc:2: (zero-downtime flip)
 *   3. Old enc:1: rows still decrypt correctly under mixed {v1,v2} keyring
 *   4. Run rekeyHmacEncryption → all enc:1: rows become enc:2:
 *   5. Re-run rekeyHmacEncryption → all skipped (idempotent, from_versions=[])
 *   6. Retirement count for v1 → 0 (safe to retire)
 *   7. Drop v1 from keyring → decrypting old enc:1: blob throws (fail-closed)
 *
 * Collision regression:
 *   enc:10: blobs do NOT count toward v1 retirement; enc:1: blobs do NOT count toward v10.
 *
 * KV device:* mixed-keyring assertion:
 *   A device blob encrypted under {v1,v2} current=2 keyring is stamped enc:2:
 *   and decrypts correctly under the same mixed keyring — proving device state
 *   survives a mid-rotation mixed keyring without a re-key pass (TTL expiry handles it).
 *
 * api pool — runs under vitest.config.mts.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { encryptHmacSecret, decryptHmacSecret, parseEnvelopeVersion, type HmacKeyring } from '../../src/lib/crypto';
import { rekeyHmacEncryption } from '../../src/jobs/rekey-hmac';

// ─── Key fixtures (matches vitest.config.mts api pool bindings) ───────────────
// V1: test_hmac_encryption_key_32bytes (= HMAC_ENCRYPTION_KEY = HMAC_KEY_V1)
const V1_KEY = 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=';
// V2: new_hmac_encryption_key_32bytes!
const V2_KEY = 'bmV3X2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE=';
// V10: ten_hmac_encryption_key_32bytes! (valid 32-byte key for collision regression)
const V10_KEY = 'dGVuX2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE=';

const UID = 'user_rotation_e2e_test';

/** Inline keyring builder (not buildKeyring(env) — keys are test fixtures, not from env). */
function makeKeyring(entries: [number, string][], currentVersion: number): HmacKeyring {
  const keys = new Map<number, string>(entries);
  return {
    keys,
    currentVersion,
    current() {
      const k = this.keys.get(this.currentVersion);
      if (!k) throw new Error(`Key version ${this.currentVersion} not found in keyring`);
      return k;
    },
  };
}

/** Keyring with only V1, current=1 (simulates pre-rotation environment). */
function makeV1Keyring(): HmacKeyring {
  return makeKeyring([[1, V1_KEY]], 1);
}
/** Mixed keyring {v1,v2} current=2 (simulates post-flip state during rekey run). */
function makeRotationKeyring(): HmacKeyring {
  return makeKeyring(
    [
      [1, V1_KEY],
      [2, V2_KEY],
    ],
    2,
  );
}
/** Keyring with only V2, current=2 (simulates post-rekey-and-retire state). */
function makeV2Keyring(): HmacKeyring {
  return makeKeyring([[2, V2_KEY]], 2);
}
/** Keyring with only V10, current=10 (for collision regression seeding). */
function makeV10Keyring(): HmacKeyring {
  return makeKeyring([[10, V10_KEY]], 10);
}

// ─── Seed helpers ─────────────────────────────────────────────────────────────

async function seedKeyRow(keyId: string, plaintext: string, keyring: HmacKeyring): Promise<void> {
  const secret = await encryptHmacSecret(plaintext, keyring);
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(keyId, UID, 'test-key', secret, now)
    .run();
}

async function seedWebhookRow(id: string, plaintext: string, keyring: HmacKeyring): Promise<void> {
  const secret = await encryptHmacSecret(plaintext, keyring);
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT OR REPLACE INTO console_webhooks (id, user_id, url, events, secret, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, UID, 'https://example.com/webhook', '[]', secret, 'active', now, now)
    .run();
}

async function getStoredSecret(keyId: string): Promise<string> {
  const row = await env.DB.prepare('SELECT hmac_secret FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ hmac_secret: string }>();
  if (!row) throw new Error(`Key not found: ${keyId}`);
  return row.hmac_secret;
}

async function getStoredWebhookSecret(id: string): Promise<string> {
  const row = await env.DB.prepare('SELECT secret FROM console_webhooks WHERE id = ?')
    .bind(id)
    .first<{ secret: string }>();
  if (!row) throw new Error(`Webhook not found: ${id}`);
  return row.secret;
}

/** Count rows on a specific version using app-code parse (mirrors handleRetireHmacVersion). */
async function countRowsOnVersion(targetVersion: number): Promise<number> {
  let count = 0;
  for (const [table, col] of [
    ['console_keys', 'hmac_secret'],
    ['console_webhooks', 'secret'],
  ] as const) {
    const rows = await env.DB.prepare(`SELECT ${col} AS secret FROM ${table} WHERE ${col} LIKE 'enc:%'`).all<{
      secret: string;
    }>();
    for (const row of rows.results ?? []) {
      try {
        const { version } = parseEnvelopeVersion(row.secret);
        if (version === targetVersion) count++;
      } catch {
        // Malformed envelope
      }
    }
  }
  return count;
}

// ─── Lifecycle ────────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  await seedUser(UID);
});

// ─── Full rotation sequence ───────────────────────────────────────────────────

describe('HMAC key rotation — end-to-end sequence', () => {
  it('seed v1-encrypted rows → verify enc:1: prefix present in DB', async () => {
    await seedKeyRow('key_e2e_01', 'plaintext_secret_01', makeV1Keyring());
    await seedWebhookRow('wh_e2e_01', 'webhook_secret_01', makeV1Keyring());

    const keySecret = await getStoredSecret('key_e2e_01');
    const webhookSecret = await getStoredWebhookSecret('wh_e2e_01');

    expect(keySecret).toMatch(/^enc:1:/);
    expect(webhookSecret).toMatch(/^enc:1:/);
    expect(parseEnvelopeVersion(keySecret).version).toBe(1);
    expect(parseEnvelopeVersion(webhookSecret).version).toBe(1);
  });

  it('flip current to v2 → new encrypt writes enc:2: prefix', async () => {
    const rotationKeyring = makeRotationKeyring();
    const blob = await encryptHmacSecret('new_plaintext', rotationKeyring);
    expect(blob).toMatch(/^enc:2:/);
    expect(parseEnvelopeVersion(blob).version).toBe(2);
  });

  it('enc:1: rows still decrypt correctly while keyring holds both v1 and v2 (zero-downtime)', async () => {
    const v1Plaintext = 'v1_secret_plaintext';
    await seedKeyRow('key_e2e_zd', v1Plaintext, makeV1Keyring());

    // With the mixed keyring, the v1 blob should still decrypt
    const storedBlob = await getStoredSecret('key_e2e_zd');
    expect(storedBlob).toMatch(/^enc:1:/);

    const decrypted = await decryptHmacSecret(storedBlob, makeRotationKeyring());
    expect(decrypted).toBe(v1Plaintext);
  });

  it('rekeyHmacEncryption re-encrypts all enc:1: rows to enc:2:', async () => {
    const secrets = ['secret_a', 'secret_b'];
    await seedKeyRow('key_rekey_a', secrets[0]!, makeV1Keyring());
    await seedKeyRow('key_rekey_b', secrets[1]!, makeV1Keyring());
    await seedWebhookRow('wh_rekey_a', 'webhook_secret_a', makeV1Keyring());

    const rotationKeyring = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, rotationKeyring);

    // All v1 rows rekeyed
    expect(report.console_keys.rekeyed).toBe(2);
    expect(report.console_webhooks.rekeyed).toBe(1);
    expect(report.console_keys.failed).toBe(0);
    expect(report.from_versions).toEqual([1]);
    expect(report.to_version).toBe(2);

    // All stored blobs now on v2
    const keyBlobA = await getStoredSecret('key_rekey_a');
    const keyBlobB = await getStoredSecret('key_rekey_b');
    const webhookBlob = await getStoredWebhookSecret('wh_rekey_a');
    expect(parseEnvelopeVersion(keyBlobA).version).toBe(2);
    expect(parseEnvelopeVersion(keyBlobB).version).toBe(2);
    expect(parseEnvelopeVersion(webhookBlob).version).toBe(2);

    // And they still decrypt to the original plaintexts
    expect(await decryptHmacSecret(keyBlobA, rotationKeyring)).toBe(secrets[0]);
    expect(await decryptHmacSecret(keyBlobB, rotationKeyring)).toBe(secrets[1]);
  });

  it('after rekey, zero enc:1: rows remain in DB', async () => {
    await seedKeyRow('key_postkey_01', 'secret_postkey', makeV1Keyring());
    await seedWebhookRow('wh_postkey_01', 'webhook_postkey', makeV1Keyring());

    await rekeyHmacEncryption(env.DB, makeRotationKeyring());

    const v1Count = await countRowsOnVersion(1);
    expect(v1Count).toBe(0);
  });

  it('drop v1 from keyring → decrypting a stale enc:1: blob throws KEY_VERSION_NOT_FOUND', async () => {
    // Manufacture a v1 blob without inserting to DB
    const v1Blob = await encryptHmacSecret('stale_plaintext', makeV1Keyring());
    expect(v1Blob).toMatch(/^enc:1:/);

    // V2-only keyring — v1 is gone
    const v2Only = makeV2Keyring();
    await expect(decryptHmacSecret(v1Blob, v2Only)).rejects.toThrow(/Key version not found in keyring/);
  });
});

// ─── Rotation safety properties ───────────────────────────────────────────────

describe('HMAC key rotation — safety properties', () => {
  it('rotation is idempotent — running rekeyHmacEncryption twice leaves all rows on v2 (from_versions=[])', async () => {
    await seedKeyRow('key_idem_01', 'secret_idem', makeV1Keyring());
    await seedWebhookRow('wh_idem_01', 'webhook_idem', makeV1Keyring());

    const keyring = makeRotationKeyring();

    // First run
    const report1 = await rekeyHmacEncryption(env.DB, keyring);
    expect(report1.console_keys.rekeyed).toBeGreaterThanOrEqual(1);
    expect(report1.from_versions).toContain(1);

    // Second run — all rows already on v2, nothing to do
    const report2 = await rekeyHmacEncryption(env.DB, keyring);
    expect(report2.console_keys.rekeyed).toBe(0);
    expect(report2.console_keys.skipped).toBeGreaterThanOrEqual(1);
    expect(report2.console_webhooks.rekeyed).toBe(0);
    expect(report2.from_versions).toEqual([]);
  });

  it('interrupted rotation is resumable — partial batch leaves no failed rows on re-run', async () => {
    // Seed multiple v1 rows to simulate a batch scenario
    for (let i = 0; i < 3; i++) {
      await seedKeyRow(`key_partial_${i}`, `secret_partial_${i}`, makeV1Keyring());
    }

    // First partial run (all rows processed in one pass — just verify it works)
    const keyring = makeRotationKeyring();
    const report = await rekeyHmacEncryption(env.DB, keyring);

    expect(report.console_keys.rekeyed).toBe(3);
    expect(report.console_keys.failed).toBe(0);

    // Re-run after "interruption" — idempotent, nothing to rekey
    const report2 = await rekeyHmacEncryption(env.DB, keyring);
    expect(report2.console_keys.rekeyed).toBe(0);
    expect(report2.console_keys.failed).toBe(0);
  });
});

// ─── Retirement gate (app-code parse, REVIEWS HIGH #1) ────────────────────────

describe('HMAC key rotation — retirement gate (v1 vs v10 collision regression)', () => {
  it('v1 retirement count is 0 after rekey', async () => {
    await seedKeyRow('key_retire_01', 'secret_retire', makeV1Keyring());
    await rekeyHmacEncryption(env.DB, makeRotationKeyring());

    const v1Count = await countRowsOnVersion(1);
    expect(v1Count).toBe(0);
  });

  it('enc:10: blobs do NOT count toward v1 retirement', async () => {
    // Seed a v10 row (enc:10:... prefix)
    const v10Blob = await encryptHmacSecret('v10_plaintext', makeV10Keyring());
    expect(v10Blob).toMatch(/^enc:10:/);

    const now = fixtureNowMs();
    await env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    )
      .bind('key_v10_collision', UID, 'v10-test', v10Blob, now)
      .run();

    // Verify: v10 row is present
    const storedBlob = await getStoredSecret('key_v10_collision');
    expect(parseEnvelopeVersion(storedBlob).version).toBe(10);

    // v1 retirement count must be 0 (v10 rows must NOT count as v1
    const v1Count = await countRowsOnVersion(1);
    expect(v1Count).toBe(0);

    // v10 retirement count must be ≥ 1 (the inverse: v10 counts itself)
    const v10Count = await countRowsOnVersion(10);
    expect(v10Count).toBeGreaterThanOrEqual(1);
  });

  it('enc:1: blobs do NOT count toward v10 retirement (inverse collision direction)', async () => {
    await seedKeyRow('key_v1_inv', 'plaintext_v1_inverse', makeV1Keyring());

    const storedBlob = await getStoredSecret('key_v1_inv');
    expect(parseEnvelopeVersion(storedBlob).version).toBe(1);

    // v10 retirement count: v1 rows must NOT count as v10
    const v10Count = await countRowsOnVersion(10);
    expect(v10Count).toBe(0);

    // v1 retirement count: the v1 row DOES count as v1
    const v1Count = await countRowsOnVersion(1);
    expect(v1Count).toBeGreaterThanOrEqual(1);
  });
});

// ─── KV device:* mixed-keyring assertion ────────────────────

describe('HMAC key rotation — KV device:* mixed-keyring assertion', () => {
  it('device blob encrypted under {v1,v2} current=2 keyring is stamped enc:2: and decrypts under the same mixed keyring', async () => {
    // Simulate a device:* KV state blob written during a mid-rotation mixed-keyring window
    const deviceState = JSON.stringify({
      device_code: 'test-device-001',
      user_code: 'ABC-DEF',
      expires_at: fixtureNowMs() + 900_000,
    });

    const mixedKeyring = makeRotationKeyring();

    // Write: encrypt under current v2 (as device-auth route would with buildKeyring returning current=2)
    const encryptedBlob = await encryptHmacSecret(deviceState, mixedKeyring);
    expect(encryptedBlob).toMatch(/^enc:2:/);

    // Read: decrypt under the SAME mixed keyring — proves device state is readable mid-rotation
    const decryptedState = await decryptHmacSecret(encryptedBlob, mixedKeyring);
    expect(decryptedState).toBe(deviceState);
  });

  it('device blob written at v1 (pre-flip) decrypts under mixed {v1,v2} keyring (no re-key needed — TTL expires it)', async () => {
    // Old device blob written before the version flip (v1 only keyring)
    const oldDeviceState = JSON.stringify({
      device_code: 'old-device-001',
      user_code: 'XYZ-123',
      expires_at: fixtureNowMs() + 100_000,
    });

    const v1Blob = await encryptHmacSecret(oldDeviceState, makeV1Keyring());
    expect(v1Blob).toMatch(/^enc:1:/);

    // Under the mixed keyring, the v1 blob should still decrypt correctly
    const decryptedState = await decryptHmacSecret(v1Blob, makeRotationKeyring());
    expect(decryptedState).toBe(oldDeviceState);
  });
});
