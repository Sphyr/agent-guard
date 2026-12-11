// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { SessionGuardDO } from '../durable-objects/session-guard';
import { checkWindowRateLimit } from './rate-limit';
import { cancelKey, type CancellationEnv } from './cancellation';
import log from './log';
import { SphyrError } from './server-error';

/**
 * Shared auto-pause logic: if a key exceeds the rate-limit window, pause it automatically.
 *
 * `threshold` is the number of violations *allowed* before pausing — the pause
 * fires on violation threshold+1 (i.e. with threshold=2, counts 1 and 2 pass,
 * count 3 triggers the pause).
 *
 * Uses the DO-backed `checkRateLimit` counter under the shard key
 * `{prefix}:{keyId}` (bare — no rl: prefix). The admin resume tool
 * clears these shards (see admin.ts — orchestrateKeyResume), so new prefixes
 * added here must also be added to `shardsToClean` in admin.ts.
 *
 * Note: `kv` is still required because `pauseKey(db, kv, ...)` (via cancelKey) writes
 * `key_paused:{keyId}` to KV — that is NOT a rate-limit key and does NOT
 * migrate to DO.
 *
 * `signing` carries the signing key: when set, the pause also gets its signed
 * cancellation record (lib/cancellation.ts). Without it the key is still paused.
 *
 * @returns `{ paused: true }` if the key was paused, `{ paused: false }` otherwise.
 */
export async function autoPauseOnRepeatedViolation(
  rateLimiter: DurableObjectNamespace<SessionGuardDO>,
  kv: KVNamespace,
  db: D1Database,
  keyId: string,
  userId: string | null,
  prefix: string,
  reason: string,
  threshold = 2,
  signing?: Pick<CancellationEnv, 'DENIAL_SIGNING_KEY' | 'DENIAL_PUBLIC_KEY_SPKI' | 'DENIAL_KEY_URL'>,
): Promise<{ paused: boolean }> {
  const rl = await checkWindowRateLimit(rateLimiter, `${prefix}:${keyId}`, 60, threshold, undefined, true);
  if (rl.allowed) return { paused: false };

  try {
    await cancelKey(
      {
        DB: db,
        SESSIONS: kv,
        DENIAL_SIGNING_KEY: signing?.DENIAL_SIGNING_KEY,
        DENIAL_PUBLIC_KEY_SPKI: signing?.DENIAL_PUBLIC_KEY_SPKI,
        DENIAL_KEY_URL: signing?.DENIAL_KEY_URL,
      },
      { keyId, userId, pausedBy: `${prefix}_auto_pause`, reason, action: 'pause' },
    );
    return { paused: true };
  } catch (e) {
    log.warn('auto-pause.pause_failed', {
      prefix,
      error:
        e instanceof SphyrError
          ? e
          : new SphyrError('AUTO_PAUSE_FAILED', {
              caught: true,
              errName: e?.constructor?.name ?? 'UnknownError',
            }),
    });
    return { paused: false };
  }
}
