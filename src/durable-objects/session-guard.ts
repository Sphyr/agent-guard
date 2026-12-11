// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../types';
import type { RateLimitResult } from '../lib/rate-limit';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';
import { RECORD_SEQ_TTL_MS } from '../lib/records';

/**
 * SessionGuardDO — Consolidated Durable Object that combines ReplayCacheDO and RateLimiterDO.
 *
 * Storage tables (initialized in constructor via blockConcurrencyWhile):
 *   replay_cache(sig TEXT PRIMARY KEY, expires_at INTEGER) — written by claim()
 *   rate_limit_counters(namespace TEXT, bucket TEXT, count INTEGER, PK(namespace, bucket))
 *     namespace='rps'           — per-second RPS counter (checkRateLimit())
 *     namespace='w:{windowSec}' — arbitrary-window counter (checkWindow())
 *
 * The tables are structurally disjoint. clearRateLimits() operates exclusively
 * on rate_limit_counters rows. alarm() sweeps both tables: expired replay_cache
 * rows and stale rate_limit_counters rows (those whose expires_at has passed).
 *
 * Shard addressing: callers use idFromName(keyId) (bare key ID, no prefix — )
 * so that each key gets its own isolated instance with independent replay + rate-limit state.
 *
 * The DO input gate serializes all calls to the same instance — no transaction() needed.
 */
export class SessionGuardDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS replay_cache (
          sig TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        )
      `);
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS rate_limit_counters (
          namespace  TEXT NOT NULL,
          bucket     TEXT NOT NULL,
          count      INTEGER NOT NULL,
          expires_at INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (namespace, bucket)
        )
      `);
      // Migrate existing DO instances that predate the expires_at column.
      try {
        ctx.storage.sql.exec('ALTER TABLE rate_limit_counters ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0');
      } catch {
        // Column already exists — no migration needed.
      }
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS circuit_breaker_counters (
          namespace  TEXT NOT NULL,
          bucket     INTEGER NOT NULL,
          count      INTEGER NOT NULL DEFAULT 0,
          expires_at INTEGER NOT NULL,
          PRIMARY KEY (namespace, bucket)
        )
      `);
      // W-07 (2026-05-15 review): fail-safe counters live in their own physical table to
      // prevent any wrong-namespace query from cross-contaminating the circuit-breaker
      // (an independent safety control). Single-column PK because this table is dedicated
      // to fail-safe only — no namespace discriminator needed.
      //
      // Data migration policy (Option A — clean cut): existing 'fs'-namespace rows in
      // circuit_breaker_counters are NOT migrated to the new table. The new table starts
      // empty; any in-flight fail-safe counters reset on window expiry (max 1 hour of
      // leakage during a D1-outage already in progress). Trade-off accepted because:
      //   (1) fail-safe activates only during D1 outages — typically rare and brief;
      //   (2) a copy-then-cleanup migration would introduce a new failure surface here
      //       in the constructor's blockConcurrencyWhile, which must remain fast;
      //   (3) the alarm sweep will physically delete the orphan 'fs' rows from
      //       circuit_breaker_counters once their expires_at passes.
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS fail_safe_counters (
          bucket     INTEGER PRIMARY KEY,
          count      INTEGER NOT NULL DEFAULT 0,
          expires_at INTEGER NOT NULL
        )
      `);
      // per-key block-timestamp ring buffer for BLOCK_RATE_SPIKE counting.
      // key_id is informational — DO instance is already per-key via idFromName(keyId).
      // No index needed: at most 200 rows per key (hard cap enforced by trackBlock).
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS ring_buffer_blocks (
          key_id TEXT NOT NULL,
          ts_ms  INTEGER NOT NULL
        )
      `);
      // WP8: per-session record counter for signed action records (record v3 `seq`).
      // session_ref is the salted session reference, never the token. Rows idle for
      // RECORD_SEQ_TTL_MS are swept by alarm(); sessions live far shorter.
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS record_seq (
          session_ref TEXT PRIMARY KEY,
          seq         INTEGER NOT NULL,
          expires_at  INTEGER NOT NULL
        )
      `);
    });
  }

  /**
   * Returns the next record number for a session: 1 for its first record, then 2, 3, ...
   * Atomic: the DO input gate serialises calls to this shard and the upsert is one statement.
   * A gap in the numbers a client holds therefore means a record it does not have.
   */
  async nextRecordSeq(sessionRef: string): Promise<number> {
    const expiresAt = Date.now() + RECORD_SEQ_TTL_MS;
    const row = this.ctx.storage.sql
      .exec<{
        seq: number;
      }>(
        'INSERT INTO record_seq (session_ref, seq, expires_at) VALUES (?, 1, ?) ON CONFLICT(session_ref) DO UPDATE SET seq = seq + 1, expires_at = excluded.expires_at RETURNING seq',
        sessionRef,
        expiresAt,
      )
      .toArray()[0];
    await this.scheduleSweepAlarm('nextRecordSeq');
    if (!row) throw new SphyrError('RECORD_SEQ_FAILED', { source: 'session-guard' });
    return row.seq;
  }

  /**
   * Atomically checks and records a signature for replay detection.
   *
   * always writes the replay entry regardless of HMAC validity.
   * Rationale: claim() is only reachable after the session null-check in phaseHmac
   * filters unauthenticated callers. An attacker must have a valid session to reach
   * claim() — so "poisoning" is strictly self-DoS within their own per-key shard.
   * Storage is TTL-bounded and alarm-pruned every 60s. Cross-user impact is
   * architecturally impossible (per-key shard via idFromName(keyId)).
   *
   * @param sig    - Normalized (lowercased) HMAC signature.
   * @param ttlSec - TTL in seconds (must match TIMEOUTS.CLOCK_SKEW_WINDOW_SEC).
   * @returns true if not a replay, false if replay.
   */
  async claim(sig: string, ttlSec: number): Promise<boolean> {
    const now = Date.now();
    const expiresAt = now + ttlSec * 1000;

    const existing =
      this.ctx.storage.sql
        .exec<{ expires_at: number }>('SELECT expires_at FROM replay_cache WHERE sig = ?', sig)
        .toArray()[0] ?? null;

    if (existing && existing.expires_at > now) {
      // Active replay entry — return without scheduling alarm to avoid timing signal.
      return false;
    }

    // Always write — per the call site doc comment for full rationale.
    this.ctx.storage.sql.exec(
      'INSERT INTO replay_cache (sig, expires_at) VALUES (?, ?) ON CONFLICT(sig) DO UPDATE SET expires_at = excluded.expires_at',
      sig,
      expiresAt,
    );

    // Schedule deferred cleanup if not already scheduled ( — moves O(n) sweep off hot path).
    try {
      const scheduled = await this.ctx.storage.getAlarm();
      if (scheduled === null) {
        await this.ctx.storage.setAlarm(Date.now() + 60_000);
      }
    } catch (sweepErr) {
      log.error('pipeline/session-guard.sweep_error', {
        error:
          sweepErr instanceof SphyrError
            ? sweepErr
            : new SphyrError('SESSION_GUARD_SWEEP_ERROR', {
                caught: true,
                errName: sweepErr?.constructor?.name ?? 'UnknownError',
              }),
        path: 'claim',
      });
    }

    return true;
  }

  /**
   * Arms the deferred cleanup alarm() if not already scheduled, so the alarm sweeper
   * eventually purges expired rate_limit_counters rows. Mirrors claim(). Without this,
   * IP-keyed shards that only ever call checkRateLimit/checkWindow (verify_ip:, mcp_ip:,
   * gn_ip:, ip_audit:, run_job:) never armed the alarm and orphaned their row. [SEC-2026-06-20]
   */
  private async scheduleSweepAlarm(path: string): Promise<void> {
    try {
      const scheduled = await this.ctx.storage.getAlarm();
      if (scheduled === null) {
        await this.ctx.storage.setAlarm(Date.now() + 60_000);
      }
    } catch (sweepErr) {
      log.error('pipeline/session-guard.sweep_error', {
        error:
          sweepErr instanceof SphyrError
            ? sweepErr
            : new SphyrError('SESSION_GUARD_SWEEP_ERROR', {
                caught: true,
                errName: sweepErr?.constructor?.name ?? 'UnknownError',
              }),
        path,
      });
    }
  }

  /**
   * Atomically increments the fixed-window (per-second) rate-limit counter.
   * Fail-open: callers catch exceptions and allow-through (rate-limit.ts wrapper).
   *
   * Replaces RateLimiterDO.check() — keyId param removed (shard already
   * scoped by idFromName at call site; keyId was only used for logging context).
   *
   * @param maxRps - Maximum requests per second allowed for this shard.
   */
  async checkRateLimit(maxRps: number): Promise<RateLimitResult> {
    const now = Date.now();
    const windowSeconds = Math.floor(now / 1000);
    const namespace = 'rps';
    const bucket = String(windowSeconds);
    const prevBucket = String(windowSeconds - 1);
    const resetInMs = 1000 - (now % 1000);
    const expiresAt = (windowSeconds + 2) * 1000;

    const row =
      this.ctx.storage.sql
        .exec<{
          count: number;
        }>('SELECT count FROM rate_limit_counters WHERE namespace = ? AND bucket = ?', namespace, bucket)
        .toArray()[0] ?? null;
    const count = row?.count ?? 0;

    if (count >= maxRps) {
      // current = count at the time of the check (pre-increment), not count+1.
      // This is the correct value — it's what triggered the block.
      return { allowed: false, remaining: 0, current: count, resetInMs };
    }

    // Atomic increment via upsert (DO input gate + SQL atomicity replaces transaction()).
    this.ctx.storage.sql.exec(
      'INSERT INTO rate_limit_counters (namespace, bucket, count, expires_at) VALUES (?, ?, 1, ?) ON CONFLICT(namespace, bucket) DO UPDATE SET count = count + 1',
      namespace,
      bucket,
      expiresAt,
    );

    // Inline prior-bucket cleanup ( — counters self-clean by design).
    this.ctx.storage.sql.exec(
      'DELETE FROM rate_limit_counters WHERE namespace = ? AND bucket = ?',
      namespace,
      prevBucket,
    );

    // Arm the sweeper so this freshly-written row is eventually purged when idle.
    await this.scheduleSweepAlarm('checkRateLimit');

    return { allowed: true, remaining: maxRps - count - 1, current: count + 1, resetInMs };
  }

  /**
   * Atomically increments a fixed-window counter with a configurable window size.
   * Used for hourly (or other non-per-second) rate limits (e.g., console mutations).
   *
   * Key namespace: namespace='w:{windowSec}', bucket='{windowBucket}' — structurally
   * distinct from checkRateLimit() keys which use namespace='rps' (no collision possible).
   *
   * @param windowSec - Window duration in seconds (e.g., 3600 for hourly).
   * @param max       - Maximum requests allowed per window.
   */
  async checkWindow(windowSec: number, max: number): Promise<RateLimitResult> {
    const now = Date.now();
    const nowSec = Math.floor(now / 1000);
    const windowBucket = Math.floor(nowSec / windowSec);
    const namespace = `w:${windowSec}`;
    const bucket = String(windowBucket);
    const prevBucket = String(windowBucket - 1);
    const resetInMs = (windowSec - (nowSec % windowSec)) * 1000;
    const expiresAt = (windowBucket + 2) * windowSec * 1000;

    const row =
      this.ctx.storage.sql
        .exec<{
          count: number;
        }>('SELECT count FROM rate_limit_counters WHERE namespace = ? AND bucket = ?', namespace, bucket)
        .toArray()[0] ?? null;
    const count = row?.count ?? 0;

    if (count >= max) {
      return { allowed: false, remaining: 0, current: count, resetInMs };
    }

    this.ctx.storage.sql.exec(
      'INSERT INTO rate_limit_counters (namespace, bucket, count, expires_at) VALUES (?, ?, 1, ?) ON CONFLICT(namespace, bucket) DO UPDATE SET count = count + 1',
      namespace,
      bucket,
      expiresAt,
    );

    this.ctx.storage.sql.exec(
      'DELETE FROM rate_limit_counters WHERE namespace = ? AND bucket = ?',
      namespace,
      prevBucket,
    );

    // Arm the sweeper so this freshly-written row is eventually purged when idle.
    await this.scheduleSweepAlarm('checkWindow');

    return { allowed: true, remaining: max - count - 1, current: count + 1, resetInMs };
  }

  /**
   * Clears all rate-limit window counters for this shard.
   * Called by admin resume to unblock a key after a pause.
   *
   * SECURITY: Deletes only rate_limit_counters rows. Must NOT delete replay_cache rows —
   * wiping replay state on key resume would allow sig replay post-unblock.
   * D-Claude: targeted delete is a security boundary.
   * Threat:  (Tampering — mitigated by separate physical tables).
   */
  async clearRateLimits(): Promise<void> {
    this.ctx.storage.sql.exec('DELETE FROM rate_limit_counters');
  }

  /**
   * Atomically increments a per-shard circuit-breaker counter and returns post-increment state.
   *
   * Closes TOCTOU RACE #1 (phase-97 audit).
   * Replaces the KV `cb:<id>:<window>` get+put pattern previously in phaseCredits' D1 catch
   * block. The DO input gate serializes all calls to the same shard — no two concurrent
   * Worker isolates can interleave read-compute-write on the same key_id.
   *
   * Threshold logic is encapsulated here:
   *   - count > 5  → tripped:    true (return DB_OVERLOAD upstream)
   *   - count >= 10 → autoPause: true (caller invokes pauseKey() in phaseCredits)
   *
   * @param windowMinute - Window bucket = Math.floor(Date.now() / 60_000). Computed by caller
   *                       so two callers in the same minute operate on the same bucket.
   * @returns { tripped, autoPause, count } — count is post-increment.
   */
  async checkAndIncrementCircuitBreaker(
    windowMinute: number,
  ): Promise<{ tripped: boolean; autoPause: boolean; count: number }> {
    const namespace = 'cb';
    const bucket = windowMinute;
    // Window is 60s; +2 buckets of buffer so alarm has time to sweep without racing live writes.
    const expiresAt = (windowMinute + 2) * 60_000;

    // Upsert FIRST — circuit breaker counts every D1 failure (no early return on threshold).
    // ON CONFLICT DO UPDATE SET count = count + 1 is atomic at the SQL level; DO input gate
    // ensures no concurrent RPC call can interleave between this and the SELECT below.
    this.ctx.storage.sql.exec(
      'INSERT INTO circuit_breaker_counters (namespace, bucket, count, expires_at) VALUES (?, ?, 1, ?) ON CONFLICT(namespace, bucket) DO UPDATE SET count = count + 1',
      namespace,
      bucket,
      expiresAt,
    );

    // Read back post-increment count for threshold decisions.
    const row = this.ctx.storage.sql
      .exec<{
        count: number;
      }>('SELECT count FROM circuit_breaker_counters WHERE namespace = ? AND bucket = ?', namespace, bucket)
      .toArray()[0];
    const count = row?.count ?? 1;

    // Lazy alarm scheduling — copy of claim() pattern (lines 91-98). Schedule only if none
    // pending so high-frequency callers don't repeatedly reset the alarm.
    try {
      const scheduled = await this.ctx.storage.getAlarm();
      if (scheduled === null) {
        await this.ctx.storage.setAlarm(Date.now() + 60_000);
      }
    } catch (sweepErr) {
      log.error('pipeline/session-guard.sweep_error', {
        error:
          sweepErr instanceof SphyrError
            ? sweepErr
            : new SphyrError('SESSION_GUARD_SWEEP_ERROR', {
                caught: true,
                errName: sweepErr?.constructor?.name ?? 'UnknownError',
              }),
        path: 'checkAndIncrementCircuitBreaker',
      });
    }

    return {
      count,
      tripped: count > 5,
      autoPause: count >= 10,
    };
  }

  /**
   * Atomically checks the per-user fail-safe ceiling and increments only when below the cap.
   *
   * Closes TOCTOU RACE #2 (phase-97 audit).
   * Replaces the KV `fp:<user_id>:<hourWindow>` get+put pattern previously in phaseCredits'
   * D1 catch block. Per design: per-user semantic — a user with N keys still
   * gets exactly 5 free passes per hour total during a D1 outage (NOT 5 per key).
   *
   * Ceiling logic is encapsulated here:
   *   - currentCount >= 5 → return { allowed: false, count } WITHOUT incrementing
   *   - otherwise          → atomic upsert + return { allowed: true, count: currentCount + 1 }
   *
   * @param windowHour - Window bucket = Math.floor(Date.now() / 3_600_000). Computed by caller.
   * @returns { allowed, count } — count is current count (post-increment if allowed, unchanged if not).
   */
  async checkAndIncrementFailSafe(windowHour: number): Promise<{ allowed: boolean; count: number }> {
    // W-07 (2026-05-15 review): fail-safe writes target the dedicated fail_safe_counters
    // table so a schema bug or wrong-namespace query cannot cross-contaminate circuit-breaker
    // state. The table has no namespace column — it is dedicated to fail-safe only.
    const bucket = windowHour;
    // Window is 3600s; +2 buckets of buffer matches the circuit-breaker pattern.
    const expiresAt = (windowHour + 2) * 3_600_000;

    // SELECT first — DO input gate ensures no concurrent call can interleave between
    // SELECT and INSERT, so the read-then-conditional-write is atomic.
    const existing =
      this.ctx.storage.sql
        .exec<{
          count: number;
        }>('SELECT count FROM fail_safe_counters WHERE bucket = ?', bucket)
        .toArray()[0] ?? null;

    const currentCount = existing?.count ?? 0;

    if (currentCount >= 5) {
      // Ceiling reached — refuse without incrementing.
      return { allowed: false, count: currentCount };
    }

    // Below ceiling — atomic upsert.
    this.ctx.storage.sql.exec(
      'INSERT INTO fail_safe_counters (bucket, count, expires_at) VALUES (?, 1, ?) ON CONFLICT(bucket) DO UPDATE SET count = count + 1',
      bucket,
      expiresAt,
    );

    // Lazy alarm scheduling — same pattern as checkAndIncrementCircuitBreaker.
    try {
      const scheduled = await this.ctx.storage.getAlarm();
      if (scheduled === null) {
        await this.ctx.storage.setAlarm(Date.now() + 60_000);
      }
    } catch (sweepErr) {
      log.error('pipeline/session-guard.sweep_error', {
        error:
          sweepErr instanceof SphyrError
            ? sweepErr
            : new SphyrError('SESSION_GUARD_SWEEP_ERROR', {
                caught: true,
                errName: sweepErr?.constructor?.name ?? 'UnknownError',
              }),
        path: 'checkAndIncrementFailSafe',
      });
    }

    return { allowed: true, count: currentCount + 1 };
  }

  /**
   * Records a block event and returns the count of blocks within the rolling windowMs.
   *
   * BLOCK_RATE_SPIKE ring buffer:
   * 1. INSERT new timestamp for this key
   * 2. DELETE entries older than windowMs (rolling window)
   * 3. DELETE entries beyond the 200-entry hard cap (keeps newest 200)
   * 4. SELECT COUNT(*) and return
   *
   * The DO input gate serializes concurrent calls per shard. Full-scan of 200 rows is O(200)
   * — acceptable given the per-key instance scope and the constant cap size.
   *
   * @param keyId    - Key identifier (informational; DO shard already scoped by idFromName).
   * @param nowMs    - Current timestamp in milliseconds (Date.now()).
   * @param windowMs - Rolling window size in milliseconds (e.g., 60_000 for 60s window).
   * @returns Count of blocks within the windowMs period (post-insert).
   */
  async trackBlock(keyId: string, nowMs: number, windowMs: number): Promise<number> {
    // 1. INSERT new timestamp.
    this.ctx.storage.sql.exec('INSERT INTO ring_buffer_blocks (key_id, ts_ms) VALUES (?, ?)', keyId, nowMs);
    // 2. DELETE entries older than the rolling window.
    this.ctx.storage.sql.exec('DELETE FROM ring_buffer_blocks WHERE key_id = ? AND ts_ms < ?', keyId, nowMs - windowMs);
    // 3. Enforce 200-entry hard cap — keep newest 200 timestamps.
    this.ctx.storage.sql.exec(
      'DELETE FROM ring_buffer_blocks WHERE key_id = ? AND rowid NOT IN (SELECT rowid FROM ring_buffer_blocks WHERE key_id = ? ORDER BY ts_ms DESC LIMIT 200)',
      keyId,
      keyId,
    );
    // 4. SELECT COUNT(*) and return.
    const row = this.ctx.storage.sql
      .exec<{ cnt: number }>('SELECT COUNT(*) as cnt FROM ring_buffer_blocks WHERE key_id = ?', keyId)
      .toArray()[0];
    return row?.cnt ?? 0;
  }

  /**
   * TEST-ONLY METHODS: These methods are gated by NODE_ENV check to prevent invocation in production.
   *
   * All _*ForTest methods check NODE_ENV at entry to enforce test-only execution.
   * The guard blocks invocation when NODE_ENV = 'production' or 'staging',
   * and permits execution when NODE_ENV is undefined (vitest/Miniflare test environment).
   *
   * Long-term: Build-time esbuild stripping of _*ForTest methods
   * to eliminate the runtime guard surface. For now, the NODE_ENV gate is the sole barrier
   * to test-only method access from production Workers holding the DO stub.
   */

  /** Test-only: wipe all DO storage for per-test isolation. Removes all replay_cache,
   *  rate_limit_counters, circuit_breaker_counters, and fail_safe_counters entries.
   *  Also cancels any pending alarm so it cannot fire between tests when real timers
   *  are restored.
   */
  async _resetForTest(): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    await this.ctx.storage.deleteAlarm();
    this.ctx.storage.sql.exec('DELETE FROM replay_cache');
    this.ctx.storage.sql.exec('DELETE FROM rate_limit_counters');
    this.ctx.storage.sql.exec('DELETE FROM circuit_breaker_counters');
    // W-07: also clear the dedicated fail-safe table so per-test isolation covers both
    // independent safety-control tables.
    this.ctx.storage.sql.exec('DELETE FROM fail_safe_counters');
    // clear ring buffer so block-count assertions start from zero per test.
    this.ctx.storage.sql.exec('DELETE FROM ring_buffer_blocks');
    // WP8: record numbers start at 1 again for each test's session.
    this.ctx.storage.sql.exec('DELETE FROM record_seq');
  }

  /** Test-only: force-expire a replay_cache entry so alarm() will physically delete it. */
  async _expireForTest(sig: string): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    this.ctx.storage.sql.exec('UPDATE replay_cache SET expires_at = 0 WHERE sig = ?', sig);
  }

  /** Test-only: check whether a sig row exists in replay_cache (for alarm deletion assertions). */
  async _replayCacheHasRowForTest(sig: string): Promise<boolean> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const row = this.ctx.storage.sql
      .exec<{ sig: string }>('SELECT sig FROM replay_cache WHERE sig = ?', sig)
      .toArray()[0];
    return row !== undefined;
  }

  /** Test-only: return expires_at (ms epoch) for a sig in replay_cache, or null if absent. Used to assert TTL. */
  async _replayCacheExpiresAtForTest(sig: string): Promise<number | null> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const row = this.ctx.storage.sql
      .exec<{ expires_at: number }>('SELECT expires_at FROM replay_cache WHERE sig = ?', sig)
      .toArray()[0];
    return row?.expires_at ?? null;
  }

  /** Test-only: force-expire all rate_limit_counters rows so alarm() will physically delete them. */
  async _expireRateLimitsForTest(): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    this.ctx.storage.sql.exec('UPDATE rate_limit_counters SET expires_at = 1 WHERE expires_at > 0');
  }

  /** Test-only: return the count of rows in rate_limit_counters (for alarm deletion assertions). */
  async _rateLimitRowCountForTest(): Promise<number> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const row = this.ctx.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM rate_limit_counters').toArray()[0];
    return row?.n ?? 0;
  }

  /** Test-only: pre-seed a checkWindow counter to a specific count.
   *  windowSec must match the window used by the production caller (e.g., 900 for device_auth_poll_ip).
   *  Uses real Date.now() — do not call under vi.useFakeTimers.
   */
  async _setWindowCountForTest(windowSec: number, count: number): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const windowBucket = Math.floor(nowSec / windowSec);
    const namespace = `w:${windowSec}`;
    const bucket = String(windowBucket);
    const expiresAt = (windowBucket + 2) * windowSec * 1000;
    this.ctx.storage.sql.exec(
      'INSERT INTO rate_limit_counters (namespace, bucket, count, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT(namespace, bucket) DO UPDATE SET count = excluded.count',
      namespace,
      bucket,
      count,
      expiresAt,
    );
  }

  /** Test-only: get current count for a given (namespace, bucket) in circuit_breaker_counters. */
  async _getCircuitBreakerCountForTest(namespace: string, bucket: number): Promise<number> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const row = this.ctx.storage.sql
      .exec<{
        count: number;
      }>('SELECT count FROM circuit_breaker_counters WHERE namespace = ? AND bucket = ?', namespace, bucket)
      .toArray()[0];
    return row?.count ?? 0;
  }

  /** Test-only: force-expire all circuit_breaker_counters rows so alarm() will physically delete them. */
  async _expireCircuitBreakersForTest(): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    this.ctx.storage.sql.exec('UPDATE circuit_breaker_counters SET expires_at = 1');
  }

  /** Test-only (W-07): get current count for a given bucket in fail_safe_counters. */
  async _getFailSafeCountForTest(bucket: number): Promise<number> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    const row = this.ctx.storage.sql
      .exec<{
        count: number;
      }>('SELECT count FROM fail_safe_counters WHERE bucket = ?', bucket)
      .toArray()[0];
    return row?.count ?? 0;
  }

  /** Test-only (W-07): force-expire all fail_safe_counters rows so alarm() will physically delete them. */
  async _expireFailSafesForTest(): Promise<void> {
    if (this.env.NODE_ENV === 'production' || this.env.NODE_ENV === 'staging') {
      throw new Error('Test-only DO method invoked outside test environment');
    }
    this.ctx.storage.sql.exec('UPDATE fail_safe_counters SET expires_at = 1');
  }

  /**
   * Deferred cleanup handler for expired replay_cache entries.
   *
   * Scheduled by claim() via setAlarm(now + 60_000) when no alarm is pending.
   * Replaces the inline O(n) sweep from the KV-style implementation —
   * cleanup runs once every 60s instead of on every claim() write, removing the
   * latency spike and DoS surface flagged by @security .
   *
   * Cloudflare runs alarm() exclusively (no concurrent claim() during alarm),
   * so the DELETE is safe without additional serialization.
   */
  override async alarm(): Promise<void> {
    try {
      const now = Date.now();
      this.ctx.storage.sql.exec('DELETE FROM replay_cache WHERE expires_at <= ?', now);
      // Sweep stale rate-limit rows. expires_at > 0 guard skips pre-migration rows (DEFAULT 0).
      this.ctx.storage.sql.exec('DELETE FROM rate_limit_counters WHERE expires_at > 0 AND expires_at <= ?', now);
      // Sweep stale circuit-breaker counters. No `expires_at > 0` guard
      // needed — circuit_breaker_counters always writes expires_at at insert time.
      // W-07: also sweeps any legacy 'fs'-namespace rows left over from the pre-split
      // schema (Option A clean-cut migration policy — see constructor comment).
      this.ctx.storage.sql.exec('DELETE FROM circuit_breaker_counters WHERE expires_at <= ?', now);
      // W-07 (2026-05-15 review): sweep stale fail-safe counters from the dedicated table.
      this.ctx.storage.sql.exec('DELETE FROM fail_safe_counters WHERE expires_at <= ?', now);
      // sweep ring buffer entries older than 1 hour (safe upper bound — no
      // production rule uses window_seconds > 3600).
      this.ctx.storage.sql.exec('DELETE FROM ring_buffer_blocks WHERE ts_ms < ?', now - 3_600_000);
      // WP8: sweep record counters of sessions idle longer than RECORD_SEQ_TTL_MS.
      this.ctx.storage.sql.exec('DELETE FROM record_seq WHERE expires_at <= ?', now);
    } catch (alarmErr) {
      log.error('pipeline/session-guard.alarm_error', {
        error:
          alarmErr instanceof SphyrError
            ? alarmErr
            : new SphyrError('SESSION_GUARD_ALARM_ERROR', {
                caught: true,
                errName: alarmErr?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
  }
}
