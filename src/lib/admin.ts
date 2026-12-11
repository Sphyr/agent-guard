// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── Admin Orchestration ──────────────────────────────────────────────────────
// Shared service-layer functions used by both the admin HTTP routes
// (src/routes/admin.ts) and the admin MCP tools (src/mcp/tools/admin_suite.ts).
//
// Centralizing here ensures that adding a new KV counter prefix in the future
// only requires one edit — not two — eliminating the "ghost block" failure mode
// where a key appears resumed in D1 but is still held by a stale KV counter.

import { resumeKey } from './db/keys';
import type { Env } from '../types';
import log from './log';
import { SphyrError } from './server-error';

export interface ResumeResult {
  status: 'KEY_RESUMED';
  rl_keys_cleared: number;
  resumed_at: string; // ISO 8601
}

/**
 * Executes the key resume sequence (AUTH-04: D1-only):
 *   1. Delete the D1 pause record
 *   2. Clear all DO rate-limit shards
 *
 * Returns a structured result instead of throwing so each caller (HTTP route
 * and MCP tool) can format the response in its own shape.
 *
 * ── Adding a new DO shard ────────────────────────────────────────────────────
 * Update shardsToClean below. Both callers pick it up automatically.
 */
export async function orchestrateKeyResume(
  env: Pick<Env, 'DB' | 'SESSIONS' | 'SESSION_GUARD'>,
  keyId: string,
  request_id?: string,
): Promise<ResumeResult> {
  await resumeKey(env.DB, env.SESSIONS, keyId);

  // Clear rate-limit DO instances for this key via SESSION_GUARD.
  // clearRateLimits() deletes only w:* keys — preserves sig:* replay entries
  // (security boundary: admin resume must not open a replay window).
  //
  // Shards addressed via SESSION_GUARD (bare shard name — no rl: prefix):
  //   keyId          → standard hot-path DO (replay + RPS rate limit via claim/checkRateLimit)
  //   ent:{keyId}    → entropy auto-pause counter
  //   hmac:{keyId}   → HMAC failure auto-pause counter
  //
  // NOTE: The old RateLimiterDO used idFromName(`rl:${shard}`). SessionGuardDO uses
  // bare shard names because checkRateLimit() no longer adds the rl: prefix.
  // admin.ts must match the write path exactly or clearRateLimits() is a silent no-op.
  const shardsToClean = [
    keyId, // → idFromName(keyId)           (hot-path DO — standard RPS limiter + replay)
    `ent:${keyId}`, // → idFromName('ent:${keyId}')  (entropy auto-pause counter shard)
    `hmac:${keyId}`, // → idFromName('hmac:${keyId}') (HMAC failure auto-pause counter shard)
  ];

  let rlKeysCleared = 0;
  for (const shard of shardsToClean) {
    try {
      const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(shard));
      await stub.clearRateLimits();
      rlKeysCleared++;
    } catch (e) {
      log.warn('admin.do_shard_clear_failed', {
        request_id,
        shard,
        error:
          e instanceof SphyrError
            ? e
            : new SphyrError('ADMIN_DO_SHARD_CLEAR_FAILED', {
                caught: true,
                errName: e?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
  }

  return {
    status: 'KEY_RESUMED',
    rl_keys_cleared: rlKeysCleared,
    resumed_at: new Date().toISOString(),
  };
}

/**
 * Throws a structured error if the key is flagged as compromised (honeytoken).
 * Call this before orchestrateKeyResume in any MCP tool that resumes a key.
 * The /admin dashboard /clear route is the only legitimate path to clear a
 * compromised key — it does NOT call this helper.
 */
export async function verifyKeyNotCompromised(db: D1Database, keyId: string): Promise<void> {
  const row = await db
    .prepare("SELECT 1 FROM compromised_keys WHERE key_id = ? AND status = 'flagged'")
    .bind(keyId)
    .first();
  if (row) {
    throw new SphyrError('COMPROMISED_KEY_BLOCKED');
  }
}
