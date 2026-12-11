// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { parseEnvelopeVersion, encryptHmacSecret, decryptHmacSecret, type HmacKeyring } from '../lib/crypto';

// Batch size for D1 writes — accumulate PreparedStatements and flush via db.batch().
// Keeping chunks at 50 respects D1's per-batch limits and keeps atomic chunk size bounded.
const REKEY_BATCH_SIZE = 50;

export interface RekeyTableReport {
  rekeyed: number;
  skipped: number; // already on currentVersion — idempotent re-runs
  failed: number; // unknown version or round-trip verify failure — left untouched
}

export interface RekeyReport {
  console_keys: RekeyTableReport;
  console_webhooks: RekeyTableReport;
  // Sorted unique set of pre-rotation key versions actually rekeyed this run.
  // Excludes already-current (skipped) and unknown-version (failed) rows.
  // Empty when nothing was rekeyed (all rows already current or all failed).
  // Lets emit a from→to version transition payload in the audit row.
  from_versions: number[];
  // The keyring.currentVersion — the version all rekeyed rows were written to.
  to_version: number;
}

async function rekeyRows(
  db: D1Database,
  table: 'console_keys' | 'console_webhooks',
  idCol: 'key_id' | 'id',
  secretCol: 'hmac_secret' | 'secret',
  keyring: HmacKeyring,
  fromVersionsSet: Set<number>,
): Promise<RekeyTableReport> {
  const rows = await db
    .prepare(`SELECT ${idCol} AS id, ${secretCol} AS secret FROM ${table} WHERE ${secretCol} LIKE 'enc:%'`)
    .all<{ id: string; secret: string }>();

  const report: RekeyTableReport = { rekeyed: 0, skipped: 0, failed: 0 };
  const batch: D1PreparedStatement[] = [];

  for (const row of rows.results ?? []) {
    let version: number;
    try {
      ({ version } = parseEnvelopeVersion(row.secret));
    } catch {
      // Malformed envelope — leave untouched
      report.failed++;
      continue;
    }

    // Already on the current version — skip (makes re-runs idempotent)
    if (version === keyring.currentVersion) {
      report.skipped++;
      continue;
    }

    // Version not in the keyring — unknown, leave untouched
    if (!keyring.keys.has(version)) {
      report.failed++;
      continue;
    }

    // Decrypt with the version's key (direct lookup, no trial decryption)
    let plaintext: string;
    try {
      plaintext = await decryptHmacSecret(row.secret, keyring);
    } catch {
      // AES-GCM tag failure (e.g. corrupted ciphertext, wrong key material for this version)
      report.failed++;
      continue;
    }

    // Re-encrypt with the current key (stamps currentVersion into the envelope)
    const reEncrypted = await encryptHmacSecret(plaintext, keyring);

    // Round-trip verify BEFORE adding to the batch — never persist an unreadable secret
    let verified: string;
    try {
      verified = await decryptHmacSecret(reEncrypted, keyring);
    } catch {
      report.failed++;
      continue;
    }
    if (verified !== plaintext) {
      report.failed++;
      continue;
    }

    // Record the pre-rotation version (only versions successfully rekeyed)
    fromVersionsSet.add(version);

    // Accumulate as a PreparedStatement (not .run() — Pitfall 2: batch takes stmts not Promises)
    batch.push(db.prepare(`UPDATE ${table} SET ${secretCol} = ? WHERE ${idCol} = ?`).bind(reEncrypted, row.id));
    report.rekeyed++;

    // Flush in chunks of REKEY_BATCH_SIZE (D1 batch atomicity per chunk)
    if (batch.length >= REKEY_BATCH_SIZE) {
      await db.batch([...batch]);
      batch.length = 0;
    }
  }

  // Flush remainder
  if (batch.length > 0) {
    await db.batch([...batch]);
  }

  return report;
}

/**
 * Re-encrypts every `enc:`-prefixed secret not already on the current version across the
 * two tables that store HMAC_ENCRYPTION_KEY-encrypted values.
 *
 * Semantics (idempotent, re-runnable):
 *   - Rows whose envelope version equals keyring.currentVersion are SKIPPED.
 *   - Rows whose version is absent from the keyring are counted FAILED and left untouched.
 *   - Each re-encrypt is round-trip-verified BEFORE being pushed to the batch.
 *   - Writes are flushed in db.batch() chunks of REKEY_BATCH_SIZE (50) statements.
 *
 * Scale note: the job runs synchronously per-row with no
 * pagination cursor. Pre-launch, small-table disposition — acceptable until real-user launch.
 * Operator guidance: re-run until report.rekeyed === 0; see runbook.
 * (A residual report.failed > 0 is permanent — unknown/retired key version — not a
 * reason to keep looping; investigate those rows per the runbook.)
 *
 * @returns RekeyReport including from_versions (sorted unique pre-rotation versions that were
 *   rekeyed) and to_version (keyring.currentVersion) for audit payload.
 */
export async function rekeyHmacEncryption(db: D1Database, keyring: HmacKeyring): Promise<RekeyReport> {
  const fromVersionsSet = new Set<number>();

  const console_keys = await rekeyRows(db, 'console_keys', 'key_id', 'hmac_secret', keyring, fromVersionsSet);
  const console_webhooks = await rekeyRows(db, 'console_webhooks', 'id', 'secret', keyring, fromVersionsSet);

  return {
    console_keys,
    console_webhooks,
    from_versions: [...fromVersionsSet].sort((a, b) => a - b),
    to_version: keyring.currentVersion,
  };
}
