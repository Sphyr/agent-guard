// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../types';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';

interface CountEntry {
  count: number;
  expiresAt: number;
}

export class AdminGuardDO extends DurableObject<Env> {
  /**
   * Atomically checks per-IP and global brute-force counters. Increments both
   * on auth failure (NOT on already-blocked). Returns blocked: true if either
   * counter is at or above its max. DO input gate serializes concurrent calls.
   *
   * @param ipKey     - Storage key for per-IP counter (e.g. "admin_fail:1.2.3.4")
   * @param globalKey - Storage key for global counter (e.g. "admin_fail:__global_dashboard__")
   * @param maxIp     - Per-IP failure threshold (RL_MAX = 5)
   * @param maxGlobal - Global failure threshold (RL_GLOBAL_MAX = 10)
   * @param ttlSec    - TTL for counter entries in seconds (RL_TTL_SEC = 900)
   */
  async checkAndIncrement(
    ipKey: string,
    globalKey: string,
    maxIp: number,
    maxGlobal: number,
    ttlSec: number,
    request_id?: string,
  ): Promise<{ blocked: boolean }> {
    const now = Date.now();
    const expiresAt = now + ttlSec * 1000;

    const [ipEntry, globalEntry] = await Promise.all([
      this.ctx.storage.get<CountEntry>(ipKey),
      this.ctx.storage.get<CountEntry>(globalKey),
    ]);

    const ipCount = ipEntry !== undefined && ipEntry.expiresAt > now ? ipEntry.count : 0;
    const globalCount = globalEntry !== undefined && globalEntry.expiresAt > now ? globalEntry.count : 0;

    // Already at or over limit — return blocked WITHOUT incrementing.
    // Mirrors KV semantics: counter check happens before increment.
    if (ipCount >= maxIp || globalCount >= maxGlobal) {
      return { blocked: true };
    }

    // Auth failed and not yet blocked — increment both counters atomically.
    // Preserve the original expiresAt for existing non-expired entries so that
    // an attacker cannot extend the window by making repeated attempts just
    // before expiry. Only set a new expiresAt when creating a fresh entry.
    // DO input gate ensures no concurrent write races.
    const ipExpiresAt = ipEntry !== undefined && ipEntry.expiresAt > now ? ipEntry.expiresAt : expiresAt;
    const globExpiresAt = globalEntry !== undefined && globalEntry.expiresAt > now ? globalEntry.expiresAt : expiresAt;
    await Promise.all([
      this.ctx.storage.put<CountEntry>(ipKey, { count: ipCount + 1, expiresAt: ipExpiresAt }),
      this.ctx.storage.put<CountEntry>(globalKey, { count: globalCount + 1, expiresAt: globExpiresAt }),
    ]);

    // Lazy sweep after write — probabilistic (1-in-10) to avoid O(n) storage scan on every call.
    const sweepByte = new Uint8Array(1);
    crypto.getRandomValues(sweepByte);
    if (sweepByte[0]! < 26) {
      // 26/256 ≈ 10%
      try {
        await this._sweep(now);
      } catch (sweepErr) {
        log.error('admin/guard.sweep_error', {
          request_id,
          error:
            sweepErr instanceof SphyrError
              ? sweepErr
              : new SphyrError('ADMIN_GUARD_SWEEP_ERROR', {
                  caught: true,
                  errName: sweepErr?.constructor?.name ?? 'UnknownError',
                }),
        });
      }
    }

    return { blocked: false };
  }

  /**
   * Clears the per-IP counter on successful authentication.
   * Global counter is intentionally NOT reset — resetting it on success would
   * let an attacker who knows the key clear the lockout signal for future rounds.
   *
   * @param ipKey - Storage key for per-IP counter (e.g. "admin_fail:1.2.3.4")
   */
  async resetIp(ipKey: string): Promise<void> {
    await this.ctx.storage.delete(ipKey);
  }

  /**
   * TEST-ONLY METHOD: Gated by NODE_ENV check to prevent invocation in production.
   *
   * This method checks NODE_ENV at entry to enforce test-only execution.
   * The guard blocks invocation when NODE_ENV = 'production' or 'staging',
   * and permits execution when NODE_ENV is undefined (vitest/Miniflare test environment).
   *
   * Long-term: Build-time esbuild stripping of _*ForTest methods.
   */

  /** Test-only: wipe all DO storage for per-test isolation. */
  async _resetForTest(): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    await this.ctx.storage.deleteAll();
  }

  /**
   * Lazy expiry sweep — delete all entries where expiresAt <= now.
   */
  private async _sweep(now: number): Promise<void> {
    const all = await this.ctx.storage.list<CountEntry>();
    const toDelete: string[] = [];
    for (const [k, v] of all) {
      if (v.expiresAt <= now) {
        toDelete.push(k);
      }
    }
    if (toDelete.length > 0) {
      await this.ctx.storage.delete(toDelete);
    }
  }
}
