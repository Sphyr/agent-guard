// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── DO-backed fixed-window rate limiter ─────────────────────────────────────
//
// The Durable Object input gate serializes all calls to the same instance,
// making check() atomic. No two concurrent requests to the same shard can
// interleave, closing the TOCTOU race present in the prior KV sliding-window
// implementation.
//
// Shard addressing: idFromName(keyId) — bare key ID, no prefix.
// Both the hot-path replay check (phaseHmac) and the per-key RPS check
// (phaseRateLimit) use idFromName(keyId) so they hit the same warm SESSION_GUARD
// instance per key.

import type { SessionGuardDO } from '../durable-objects/session-guard';
import log from './log';
import { SphyrError } from './server-error';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number; // credits left in this window (0 if blocked)
  current: number; // request count in the current fixed window
  resetInMs: number; // ms until the current window ends
}

/**
 * Checks and increments the rate limit counter for a given keyId.
 * Uses a 1-second fixed window backed by a Durable Object.
 *
 * Fail behavior on DO unreachable:
 *   - `failClosed: true`  → returns `{ allowed: false }` and emits log.error.
 *     Use on security-critical paths (auth, key minting, billing) where letting
 *     requests through when the DO is down violates OWASP ASVS V4.1.5.
 *   - `failClosed: false` (default) → returns `{ allowed: true }` and emits log.warn.
 *     Use on non-critical paths where availability matters more than strict limiting.
 *
 * Shard addressing: SESSION_GUARD uses bare keyId (no rl: prefix).
 * For the hot path, keyId is the raw API key ID — same shard as phaseHmac's
 * claim() call, so both hit the same warm DO instance.
 * For auto-pause counters, keyId is '{prefix}:{actualKeyId}' (e.g., 'ent:key_123')
 * — still bare (no rl: prefix), matching admin.ts shardsToClean addressing.
 */
export async function checkRateLimit(
  sessionGuard: DurableObjectNamespace<SessionGuardDO>,
  keyId: string,
  maxRps: number,
  request_id?: string,
  failClosed?: boolean,
): Promise<RateLimitResult> {
  try {
    const stub = sessionGuard.get(sessionGuard.idFromName(keyId));
    return await stub.checkRateLimit(maxRps);
  } catch (e) {
    if (failClosed) {
      log.error('rate-limit.do_fail_closed', {
        request_id,
        key_id: keyId,
        error:
          e instanceof SphyrError
            ? e
            : new SphyrError('RATE_LIMIT_DO_FAIL_CLOSED', {
                caught: true,
                errName: e?.constructor?.name ?? 'UnknownError',
              }),
      });
      return { allowed: false, remaining: 0, current: maxRps, resetInMs: 5_000 };
    }
    log.warn('rate-limit.do_fail_open', {
      request_id,
      key_id: keyId,
      error:
        e instanceof SphyrError
          ? e
          : new SphyrError('RATE_LIMIT_DO_FAIL_OPEN', {
              caught: true,
              errName: e?.constructor?.name ?? 'UnknownError',
            }),
    });
    const resetInMs = 1000 - (Date.now() % 1000);
    return { allowed: true, remaining: maxRps, current: 0, resetInMs };
  }
}

/**
 * Pure helper: ms until the next 1-second window boundary.
 *
 * Computes `1000 - (nowMs % 1000)`, which is the formula used by
 * `checkRateLimit`'s fail-open path when the SessionGuardDO call throws
 * (line 51 inline). Exported so tests can import it directly instead of
 * reimplementing the formula — a regression that flips the direction or
 * drops the modulo bound is then surfaced by the rate-limit test.
 *
 * Domain: `nowMs >= 0`. Range: `(0, 1000]`.
 *
 * @param nowMs - Wall-clock instant in milliseconds (e.g., `Date.now()`).
 * @returns Milliseconds until the next 1-second window boundary.
 */
export function computeResetMs(nowMs: number): number {
  return 1000 - (nowMs % 1000);
}

/**
 * Checks and increments a rate-limit counter with a configurable window size.
 * Uses SessionGuardDO.checkWindow() for hourly (or arbitrary) windows.
 *
 * Fail behavior on DO unreachable:
 *   - `failClosed: true`  → returns `{ allowed: false }` and emits log.error.
 *     Use on security-critical paths (auth, key minting, billing) where letting
 *     requests through when the DO is down violates OWASP ASVS V4.1.5.
 *   - `failClosed: false` (default) → returns `{ allowed: true }` and emits log.warn.
 *     Use on non-critical paths where availability matters more than strict limiting.
 *
 * @param sessionGuard - Bound SESSION_GUARD DO namespace.
 * @param bucketName   - Full namespaced shard key (e.g., 'console:keys:{user_id}').
 *                       Caller provides the complete name — no prefix added here.
 * @param windowSec    - Window duration in seconds (e.g., 3600 for hourly).
 * @param max          - Maximum requests allowed per window.
 * @param request_id   - Optional request ID for log correlation.
 * @param failClosed   - When true, returns `{ allowed: false }` if the DO is unreachable.
 */
export async function checkWindowRateLimit(
  sessionGuard: DurableObjectNamespace<SessionGuardDO>,
  bucketName: string,
  windowSec: number,
  max: number,
  request_id?: string,
  failClosed?: boolean,
): Promise<RateLimitResult> {
  try {
    const stub = sessionGuard.get(sessionGuard.idFromName(bucketName));
    return await stub.checkWindow(windowSec, max);
  } catch (e) {
    if (failClosed) {
      log.error('rate-limit.do_window_fail_closed', {
        request_id,
        bucket: bucketName,
        error:
          e instanceof SphyrError
            ? e
            : new SphyrError('RATE_LIMIT_DO_WINDOW_FAIL_CLOSED', {
                caught: true,
                errName: e?.constructor?.name ?? 'UnknownError',
              }),
      });
      return { allowed: false, remaining: 0, current: max, resetInMs: 5_000 };
    }
    log.warn('rate-limit.do_window_fail_open', {
      request_id,
      bucket: bucketName,
      error:
        e instanceof SphyrError
          ? e
          : new SphyrError('RATE_LIMIT_DO_WINDOW_FAIL_OPEN', {
              caught: true,
              errName: e?.constructor?.name ?? 'UnknownError',
            }),
    });
    const resetInMs = windowSec * 1000;
    return { allowed: true, remaining: max, current: 0, resetInMs };
  }
}
