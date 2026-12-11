// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { sha256 } from '../crypto';
import { SphyrError } from '../server-error';

// ─── LOG_SALT integrity ──────────────────────────────────────────────────────

const SALT_CHECK_DOMAIN = 'agent-guard-salt-integrity-check';

/**
 * Verifies that LOG_SALT has not changed since initial deployment.
 * On first run, seeds a fingerprint into system_config. On subsequent runs,
 * compares the current fingerprint against the stored one.
 *
 * Throws if the salt has changed — all existing hashed logs would be orphaned.
 * Call once per isolate cold start (guard behind a module-level flag).
 */
export async function verifySaltIntegrity(db: D1Database, kv: KVNamespace, logSalt: string): Promise<void> {
  const currentFingerprint = await sha256(logSalt + SALT_CHECK_DOMAIN);

  // Fast path: check KV cache first to avoid D1 round-trip on warm starts
  const cached = await kv.get('config:salt_fingerprint');
  if (cached === currentFingerprint) return;

  const row = await db
    .prepare('SELECT value FROM system_config WHERE key = ?')
    .bind('salt_fingerprint')
    .first<{ value: string }>();

  if (!row) {
    // First deployment — seed the fingerprint
    await db
      .prepare(
        `INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at)
         VALUES (?, ?, 'system', ?)`,
      )
      .bind('salt_fingerprint', currentFingerprint, Date.now())
      .run();
    await kv.put('config:salt_fingerprint', currentFingerprint, { expirationTtl: 86400 });
    return;
  }

  if (row.value !== currentFingerprint) {
    throw new SphyrError('LOG_SALT_CHANGED', { critical: true });
  }

  // Cache the validated fingerprint in KV to skip D1 on subsequent requests
  await kv.put('config:salt_fingerprint', currentFingerprint, { expirationTtl: 86400 });
}

// ─── Pause / block checks ─────────────────────────────────────────────────────

/**
 * Fetches system configuration with KV read-through cache (300s TTL).
 * @param db D1 Database binding
 * @param kv KV Namespace binding
 * @param key Configuration key name
 */
export async function getSystemConfig(db: D1Database, kv: KVNamespace, key: string): Promise<string | null> {
  const cached = await kv.get(`config:${key}`);
  if (cached !== null) return cached === '__NULL__' ? null : cached;

  const row = await db.prepare('SELECT value FROM system_config WHERE key = ?').bind(key).first<{ value: string }>();

  const value = row?.value ?? null;
  if (value !== null) {
    await kv.put(`config:${key}`, value, { expirationTtl: 300 });
  } else {
    // Cache null results with a short TTL to prevent negative lookup stampedes
    await kv.put(`config:${key}`, '__NULL__', { expirationTtl: 60 });
  }
  return value;
}

/**
 * Batch variant of getSystemConfig — fetches multiple system_config keys with
 * a single KV parallel read and a single D1 batch() round-trip on cold miss.
 *
 * Replicates getSystemConfig's cache-aside semantics for each key:
 *   - KV key format: `config:${key}`
 *   - '__NULL__' sentinel for null values
 *   - 300s TTL for real values, 60s TTL for null sentinels
 *
 * @param db D1 Database binding
 * @param kv KV Namespace binding
 * @param keys Array of system_config keys to fetch
 * @returns Record mapping each input key to its value (null if not found)
 */
export async function getSystemConfigMulti(
  db: D1Database,
  kv: KVNamespace,
  keys: string[],
): Promise<Record<string, string | null>> {
  if (keys.length === 0) return {};

  // Step 1: Parallel KV reads for all requested keys
  const kvResults = await Promise.all(keys.map((k) => kv.get(`config:${k}`)));

  // Step 2: Identify true cache misses (null return from kv.get)
  //         — '__NULL__' sentinel is a legitimate hit, NOT a miss.
  const missIndices: number[] = [];
  for (let i = 0; i < kvResults.length; i++) {
    if (kvResults[i] === null) missIndices.push(i);
  }

  // Step 3: Single D1 batch SELECT for all misses
  const missValues: (string | null)[] = new Array(missIndices.length).fill(null);
  if (missIndices.length > 0) {
    const stmt = db.prepare('SELECT value FROM system_config WHERE key = ?');
    const batchResults = await db.batch<{ value: string }>(missIndices.map((idx) => stmt.bind(keys[idx])));

    // Step 4: Write fetched values back to KV in parallel, populate missValues
    await Promise.all(
      missIndices.map(async (idx, bi) => {
        const row = batchResults[bi]?.results?.[0];
        const value = row?.value ?? null;
        missValues[bi] = value;
        if (value !== null) {
          await kv.put(`config:${keys[idx]}`, value, { expirationTtl: 300 });
        } else {
          await kv.put(`config:${keys[idx]}`, '__NULL__', { expirationTtl: 60 });
        }
      }),
    );
  }

  // Step 5: Assemble final result mapping
  const result: Record<string, string | null> = {};
  let missPtr = 0;
  for (const [i, key] of keys.entries()) {
    const cached = kvResults[i] ?? null; // undefined → null (noUncheckedIndexedAccess)
    if (cached !== null) {
      // KV hit — convert '__NULL__' sentinel back to null for caller
      result[key] = cached === '__NULL__' ? null : cached;
    } else {
      // KV miss — take from D1 batch result
      result[key] = missValues[missPtr++] ?? null;
    }
  }
  return result;
}

/**
 * Returns true if system_config 'global_pause' is true.
 * @param db D1 Database binding
 * @param kv KV Namespace binding
 */
export async function isGloballyPaused(db: D1Database, kv: KVNamespace): Promise<boolean> {
  const value = await getSystemConfig(db, kv, 'global_pause');
  return value === 'true';
}

/**
 * Toggles global system pause in D1 and propagates sync to KV instantly.
 * @param db D1 Database binding
 * @param kv KV Namespace binding
 * @param paused Next toggle state
 * @param updatedBy Author triggering the change
 */
export async function setGlobalPause(
  db: D1Database,
  kv: KVNamespace,
  paused: boolean,
  updatedBy: string,
): Promise<void> {
  await Promise.all([
    db
      .prepare(
        `UPDATE system_config SET value = ?, updated_by = ?, updated_at = ?
         WHERE key = 'global_pause'`,
      )
      .bind(String(paused), updatedBy, Date.now())
      .run(),
    kv.put('config:global_pause', String(paused)),
  ]);
}
