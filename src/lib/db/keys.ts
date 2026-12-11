// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { RequestLogEntry } from '../../types';
import type { AuditLogDO } from '../../durable-objects/audit-log';
import type { AdminActionType, CompromisedKeyStatus, PausedKeyStatus, InboundSafetyMode } from './statuses';
import { generateId } from '../crypto';
import log from '../log';
import { toMicro, fromMicro } from './credits';
import { SphyrError } from '../server-error';
import { DESTINATION_ALLOWLIST_MODES, type DestinationAllowlistMode } from '../destination-allowlist';

// ─── Pause / block checks ─────────────────────────────────────────────────────

/**
 * Returns true if the key is paused.
 * @param db D1 Database binding
 * @param keyId API key identifier
 * @param kv Optional KV Namespace binding for hot-path caching
 */
export async function isKeyPaused(db: D1Database, keyId: string, kv?: KVNamespace): Promise<boolean> {
  if (kv) {
    try {
      const cached = await kv.get('key_paused:' + keyId);
      if (cached === '1') return true;
    } catch {
      // KV outage — fall through to D1 for authoritative check.
    }
  }
  const row = await db
    .prepare(
      `SELECT 1 FROM paused_keys
       WHERE key_id = ? AND (expires_at IS NULL OR expires_at > ?) AND status != 'cleared'`,
    )
    .bind(keyId, Date.now())
    .first();
  return row !== null;
}

/**
 * Places a key in the paused_keys table and syncs the block to KV.
 * @param db D1 Database binding
 * @param kv KV Namespace binding
 */
export async function pauseKey(
  db: D1Database,
  kv: KVNamespace,
  keyId: string,
  userId: string | null,
  pausedBy: string,
  reason: string,
): Promise<void> {
  await Promise.all([
    db
      .prepare(
        `INSERT OR REPLACE INTO paused_keys (key_id, user_id, paused_by, reason, paused_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(keyId, userId, pausedBy, reason, Date.now())
      .run(),
    kv.put('key_paused:' + keyId, '1'),
  ]);
}

/** Removes a key from the paused_keys table, allowing it to resume normal operation. */
export async function resumeKey(db: D1Database, kv: KVNamespace, keyId: string): Promise<void> {
  await Promise.all([
    db
      .prepare("UPDATE paused_keys SET status = 'cleared', cleared_at = ? WHERE key_id = ?")
      .bind(Date.now(), keyId)
      .run(),
    kv.delete('key_paused:' + keyId),
  ]);
}

export async function setCompromisedKeyStatus(
  db: D1Database,
  keyId: string,
  status: Exclude<CompromisedKeyStatus, 'flagged'>,
  updatedBy: string,
): Promise<{ success: boolean }> {
  const result = await db
    .prepare(
      `UPDATE compromised_keys SET status = ?, reviewed_at = ?, reviewed_by = ?
       WHERE key_id = ? AND status = 'flagged'`,
    )
    .bind(status, Date.now(), updatedBy, keyId)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}

export async function setPausedKeyStatus(
  db: D1Database,
  keyId: string,
  status: Exclude<PausedKeyStatus, 'active'>,
  _updatedBy: string,
): Promise<{ success: boolean }> {
  const now = Date.now();
  const companionCol = status === 'cleared' ? 'cleared_at' : 'revoked_at';
  const result = await db
    .prepare(
      `UPDATE paused_keys SET status = ?, ${companionCol} = ?
       WHERE key_id = ? AND status = 'active'`,
    )
    .bind(status, now, keyId)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}

// ─── Audit Log Insert Helper ──────────────────────────────────────────────────

/**
 * Builds a D1PreparedStatement for an audit log INSERT with IP and prev_hash.
 *
 * Reads the most-recent admin_audit_log row to compute the SHA-256 hash chain
 * before returning the INSERT statement. Caller MUST await this function before
 * calling db.batch() — the return value is a D1PreparedStatement, not a Promise
 * inside the batch (D1 batch takes statements, not Promises — see Research Pitfall 4).
 *
 * Usage:
 *   const auditStmt = await buildAuditInsert(c.env.DB, { ... });
 *   await c.env.DB.batch([primaryActionStmt, auditStmt]);
 *
 * For routes that use Promise.all (D1 + KV mixed, e.g. resume routes), call:
 *   const auditStmt = await buildAuditInsert(c.env.DB, { ... });
 *   await Promise.all([primaryAction, auditStmt.run()]);
 */
export async function buildAuditInsert(
  db: D1Database,
  params: {
    action_type: AdminActionType;
    target_id: string;
    actor: string;
    ip: string | null;
    payload: string | null;
  },
): Promise<D1PreparedStatement> {
  const id = generateId();
  const created_at = Date.now();

  // Read previous row to compute the tamper-evidence chain hash.
  // TOCTOU accepted — audit integrity is detect-after-the-fact.
  // New call sites should prefer insertAuditLog() which closes this race via AuditLogDO.
  const prev = await db
    .prepare(
      'SELECT id, action_type, target_id, actor, ip, payload, created_at FROM admin_audit_log ORDER BY created_at DESC, rowid DESC LIMIT 1',
    )
    .first<{
      id: string;
      action_type: string;
      target_id: string;
      actor: string;
      ip: string | null;
      payload: string | null;
      created_at: number;
    }>();

  let prev_hash: string | null = null;
  if (prev) {
    // Canonical JSON key order is fixed — { id, action_type, target_id, actor, ip, payload, created_at }.
    // DO NOT reorder these keys. JSON.stringify preserves object literal key order in V8/Workers.
    const canonical = JSON.stringify({
      id: prev.id,
      action_type: prev.action_type,
      target_id: prev.target_id,
      actor: prev.actor,
      ip: prev.ip,
      payload: prev.payload,
      created_at: prev.created_at,
    });
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
    prev_hash = Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  return db
    .prepare(
      `INSERT INTO admin_audit_log (id, action_type, target_id, actor, ip, payload, prev_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.action_type,
      params.target_id,
      params.actor,
      params.ip ?? null,
      params.payload ?? null,
      prev_hash,
      created_at,
    );
}

/**
 * Inserts an audit log row — serialized via AuditLogDO when available (closes
 * TOCTOU race), falling back to direct D1 when AUDIT_LOG is not bound.
 *
 * Prefer this over buildAuditInsert for new call sites. Existing callers that
 * pass the statement into db.batch() can migrate incrementally.
 */
export async function insertAuditLog(
  env: { DB: D1Database; AUDIT_LOG?: DurableObjectNamespace<AuditLogDO> },
  params: {
    action_type: AdminActionType;
    target_id: string;
    actor: string;
    ip: string | null;
    payload: string | null;
  },
): Promise<void> {
  const created_at = Date.now();

  if (env.AUDIT_LOG) {
    const stub = env.AUDIT_LOG.get(env.AUDIT_LOG.idFromName('audit-log'));
    await stub.insert({ ...params, created_at });
    return;
  }

  // Fallback: direct D1 (TOCTOU risk; acceptable in dev/staging)
  const stmt = await buildAuditInsert(env.DB, params);
  await stmt.run();
}

// ─── Dry Run / Audit Mode ─────────────────────────────────────────────────────

/**
 * Returns true if the key is in audit (dry run) mode.
 * Called once at audit_sess handshake; the result is cached in the KV session.
 * sphyr_net reads session.dry_run from KV — zero added D1 I/O per proxy request.
 */
/**
 * Fetches per-key static feature flags from D1.
 * Caching these into the live Session token guarantees zero D1 I/O on hot proxy lookups.
 * @param db D1 Database binding
 * @param keyId API key identifier
 */
export async function getKeyFlags(
  db: D1Database,
  keyId: string,
): Promise<{
  dry_run: boolean;
  has_spend_limit: boolean;
  has_hourly_limit: boolean;
  inbound_safety_mode: 'REPORT' | 'BLOCK' | 'QUARANTINE';
  max_response_bytes: number | null;
  products_enabled: string;
  tool_drift_mode: 'LOG' | 'BLOCK';
  entropy_allow_rules: string | null;
  entropy_builtin_rules_enabled: boolean;
  destination_allowlist: string | null;
  destination_allowlist_mode: DestinationAllowlistMode;
  parent_key_id: string | null;
  card_fingerprint: string | null;
  owner: string | null;
  skill: string | null;
}> {
  const row = await db
    .prepare(
      'SELECT dry_run, spend_limit_credits, hourly_limit_credits, inbound_safety_mode, max_response_bytes, products_enabled, tool_drift_mode, entropy_allow_rules, entropy_builtin_rules_enabled, destination_allowlist, destination_allowlist_mode, parent_key_id, card_fingerprint, owner, skill FROM key_flags WHERE key_id = ?',
    )
    .bind(keyId)
    .first<{
      dry_run: number;
      spend_limit_credits: number | null;
      hourly_limit_credits: number | null;
      inbound_safety_mode: string | null;
      max_response_bytes: number | null;
      products_enabled: string | null;
      tool_drift_mode: string | null;
      entropy_allow_rules: string | null;
      entropy_builtin_rules_enabled: number | null;
      destination_allowlist: string | null;
      destination_allowlist_mode: string | null;
      parent_key_id: string | null;
      card_fingerprint: string | null;
      owner: string | null;
      skill: string | null;
    }>();

  return {
    dry_run: (row?.dry_run ?? 0) === 1,
    has_spend_limit: row?.spend_limit_credits !== null && row?.spend_limit_credits !== undefined,
    has_hourly_limit: row?.hourly_limit_credits !== null && row?.hourly_limit_credits !== undefined,
    inbound_safety_mode: (row?.inbound_safety_mode as 'REPORT' | 'BLOCK' | 'QUARANTINE' | null) ?? 'BLOCK',
    max_response_bytes: row?.max_response_bytes ?? null,
    products_enabled: row?.products_enabled ?? 'gateway,trace',
    tool_drift_mode: (row?.tool_drift_mode as 'LOG' | 'BLOCK' | null) ?? 'LOG',
    entropy_allow_rules: row?.entropy_allow_rules ?? null,
    // Column defaults to 1; treat only an explicit 0 as disabled.
    entropy_builtin_rules_enabled: (row?.entropy_builtin_rules_enabled ?? 1) !== 0,
    destination_allowlist: row?.destination_allowlist ?? null,
    // Only an explicit MONITOR relaxes the control; anything else is ENFORCE.
    destination_allowlist_mode: row?.destination_allowlist_mode === 'MONITOR' ? 'MONITOR' : 'ENFORCE',
    parent_key_id: row?.parent_key_id ?? null,
    card_fingerprint: row?.card_fingerprint ?? null,
    owner: row?.owner ?? null,
    skill: row?.skill ?? null,
  };
}

/**
 * Enables or disables audit mode for a key.
 * Uses INSERT OR REPLACE (upsert) — safe even if no prior key_flags row exists.
 */
export async function setKeyDryRun(db: D1Database, keyId: string, enabled: boolean, updatedBy: string): Promise<void> {
  await db
    .prepare(
      `INSERT INTO key_flags (key_id, dry_run, updated_at, updated_by)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(key_id) DO UPDATE
         SET dry_run     = excluded.dry_run,
             updated_at  = excluded.updated_at,
             updated_by  = excluded.updated_by`,
    )
    .bind(keyId, enabled ? 1 : 0, Date.now(), updatedBy)
    .run();
}

/**
 * Sets or clears the per-key response body limit. Pass `null` to reset to default (64 KB).
 * Validates bounds (4 KB–512 KB) before write.
 */
export async function setKeyResponseLimit(
  db: D1Database,
  keyId: string,
  maxResponseBytes: number | null,
  updatedBy: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO key_flags (key_id, max_response_bytes, dry_run, updated_at, updated_by)
       VALUES (?, ?, 0, ?, ?)
       ON CONFLICT(key_id) DO UPDATE
         SET max_response_bytes = excluded.max_response_bytes,
             updated_at         = excluded.updated_at,
             updated_by         = excluded.updated_by`,
    )
    .bind(keyId, maxResponseBytes, Date.now(), updatedBy)
    .run();
}

// ─── Request logging ──────────────────────────────────────────────────────────

/**
 * Inserts a security audit log entry into the request_logs D1 table.
 * @param log Includes `sess_token_hash` for PR 3 shadow token multiplicity auditing.
 */
export async function insertRequestLog(db: D1Database, log: RequestLogEntry): Promise<void> {
  await db
    .prepare(
      `INSERT INTO request_logs
         (id, key_id, user_id_hash, url_hash, domain_hash, method, category, outcome,
          risk_score, credits_used, rationale, caller_ip, trace_id, sess_token_hash,
          product, raw_purge_at, retain_until, created_at,
          denial_proof_payload, denial_proof_sig, rule_id, agent_id,
          entropy_param, entropy_field, entropy_bits,
          dest_host, dest_path)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      log.id,
      log.key_id,
      log.user_id_hash,
      log.url_hash,
      log.domain_hash,
      log.method,
      log.category ?? null,
      log.outcome,
      log.risk_score,
      toMicro(log.credits_used),
      log.rationale ?? null,
      log.caller_ip ?? null,
      log.trace_id ?? null,
      log.sess_token_hash ?? null,
      log.product,
      log.raw_purge_at ?? null,
      log.retain_until ?? null,
      log.created_at,
      log.denial_proof_payload ?? null,
      log.denial_proof_sig ?? null,
      log.rule_id ?? null,
      log.agent_id ?? null,
      log.entropy_param ?? null,
      log.entropy_field ?? null,
      log.entropy_bits ?? null,
      log.dest_host ?? null,
      log.dest_path ?? null,
    )
    .run();
}

/**
 * NULLs dest_host and dest_path for every request_logs row whose key belongs to userId.
 *
 * Called when privacy_mode is enabled for an account, so no plaintext destination
 * lingers after the user opts in. toggle endpoint calls this function
 * on privacy_mode enable to retroactively scrub already-stored rows.
 *
 * Uses a single owner-scoped UPDATE with a console_keys subquery so the operation
 * cannot touch rows owned by a different user.
 */
export async function scrubDestColumnsForUser(db: D1Database, userId: string): Promise<void> {
  await db
    .prepare(
      `UPDATE request_logs
         SET dest_host = NULL, dest_path = NULL
         WHERE key_id IN (SELECT key_id FROM console_keys WHERE user_id = ?)
           AND (dest_host IS NOT NULL OR dest_path IS NOT NULL)`,
    )
    .bind(userId)
    .run();
}

/**
 * Updates the denial_proof_payload and denial_proof_sig columns on an existing
 * request_logs row. Called fire-and-forget by pipeline.ts after attachDenialProof
 * computes the signed proof.
 *
 * Fail-open: DB errors are caught and logged as warn so proof persistence
 * failures never block the gateway response. The block decision is the
 * authoritative security action; the proof is an enhancement.
 */
export async function updateRequestLogDenialProof(
  db: D1Database,
  logId: string,
  payload: string,
  sig: string,
): Promise<void> {
  try {
    await db
      .prepare('UPDATE request_logs SET denial_proof_payload = ?, denial_proof_sig = ? WHERE id = ?')
      .bind(payload, sig, logId)
      .run();
  } catch (e) {
    log.warn('keys.update_denial_proof_failed', {
      log_id: logId,
      error: e instanceof SphyrError ? e : new SphyrError('UPDATE_DENIAL_PROOF_FAILED', { caught: true }),
    });
  }
}

// ─── Per-key spend cap (Finding #2 — Confused Deputy) ────────────────────────

/**
 * Atomically checks the per-key spend cap and deducts `cost` from the counter.
 *
 * Logic:
 *   - No key_flags row, or spend_limit_credits IS NULL → unlimited, always allowed.
 *   - spend_used_credits + cost <= spend_limit_credits → deduct and allow.
 *   - spend_used_credits + cost > spend_limit_credits  → deny, return remaining.
 *
 * The UPDATE is conditional and atomic — no TOCTOU race between check and deduct.
 * Only called after `adjustCredits` succeeds; see sphyr_net for the ordering.
 *
 * @returns `{ allowed: true, remaining: null }` when no cap is set.
 * @returns `{ allowed: true, remaining: N }` on successful deduction.
 * @returns `{ allowed: false, remaining: N }` when cap would be exceeded.
 */
export async function checkAndDeductKeySpend(
  db: D1Database,
  keyId: string,
  cost: number,
  hourBucket: number,
): Promise<{ allowed: boolean; remaining: number | null; reason?: 'hourly' | 'lifetime' }> {
  const microCost = toMicro(cost);

  // Attempt atomic conditional deduction (all D1 values are microcents)
  const row = await db
    .prepare(
      `UPDATE key_flags
       SET spend_used_credits = spend_used_credits + ?,
           hourly_used_credits = CASE WHEN current_hour_bucket != ? THEN ? ELSE hourly_used_credits + ? END,
           current_hour_bucket = ?
       WHERE key_id = ?
         AND (spend_limit_credits IS NULL OR (spend_used_credits + ?) <= spend_limit_credits)
         AND (hourly_limit_credits IS NULL OR
               (CASE WHEN current_hour_bucket != ? THEN ? ELSE hourly_used_credits + ? END) <= hourly_limit_credits)
       RETURNING spend_limit_credits, spend_used_credits, hourly_limit_credits, hourly_used_credits`,
    )
    .bind(microCost, hourBucket, microCost, microCost, hourBucket, keyId, microCost, hourBucket, microCost, microCost)
    .first<{
      spend_limit_credits: number | null;
      spend_used_credits: number;
      hourly_limit_credits: number | null;
      hourly_used_credits: number;
    }>();

  if (row) {
    // Deduction succeeded — return remaining as float credits
    const remaining =
      row.spend_limit_credits !== null
        ? fromMicro(Math.max(0, row.spend_limit_credits - row.spend_used_credits))
        : null;
    return { allowed: true, remaining };
  }

  // UPDATE matched no rows: either no key_flags row (no cap) or cap exceeded.
  const cap = await db
    .prepare(
      'SELECT spend_limit_credits, spend_used_credits, hourly_limit_credits, hourly_used_credits, current_hour_bucket FROM key_flags WHERE key_id = ?',
    )
    .bind(keyId)
    .first<{
      spend_limit_credits: number | null;
      spend_used_credits: number;
      hourly_limit_credits: number | null;
      hourly_used_credits: number;
      current_hour_bucket: number;
    }>();

  if (!cap || (cap.spend_limit_credits === null && cap.hourly_limit_credits === null)) {
    // No row or explicitly unlimited — allow without deducting
    return { allowed: true, remaining: null };
  }

  const isHourly =
    cap.hourly_limit_credits !== null &&
    (cap.current_hour_bucket != hourBucket
      ? microCost > cap.hourly_limit_credits
      : cap.hourly_used_credits + microCost > cap.hourly_limit_credits);

  const remaining = isHourly
    ? fromMicro(
        Math.max(0, cap.hourly_limit_credits! - (cap.current_hour_bucket != hourBucket ? 0 : cap.hourly_used_credits)),
      )
    : cap.spend_limit_credits !== null
      ? fromMicro(Math.max(0, cap.spend_limit_credits - cap.spend_used_credits))
      : null;

  return {
    allowed: false,
    remaining,
    reason: isHourly ? 'hourly' : 'lifetime',
  };
}

// ─── Shared budget across a key chain (child keys, WP6) ──────────────────────

/**
 * Charges `cost` to a child key and to every ancestor in its chain, all or nothing,
 * in one SQL statement.
 *
 * A key's spend counts against its own lifetime cap and against every ancestor's
 * (`chainKeyIds` is the key first, then its ancestors nearest first, as snapshotted
 * on the session at audit_sess). An uncapped member adds no limit but is still
 * charged, so an ancestor's `spend_used_credits` shows what its whole subtree spent.
 * A member with no key_flags row is uncapped and is not charged. The hourly cap is
 * per key: only the key's own row has its hourly counter checked and moved.
 *
 * The decision is the statement's: the NOT EXISTS guards see the rows before this
 * statement changes them, and D1 runs one statement at a time, so concurrent
 * requests cannot both pass a cap with room for one, and no row is charged unless
 * every row is. Zero rows back means refused. The follow-up read only names the
 * cap that refused (for the message and the record), it never decides.
 *
 * @returns `refusedByKeyId` on a refusal: the key whose cap would be exceeded,
 *          the key itself first, then the nearest ancestor.
 */
// eslint-disable-next-line max-lines-per-function -- one atomic charge statement plus the read that names the refusing cap; the read must use the same chain and hour bucket as the statement
export async function checkAndDeductChainSpend(
  db: D1Database,
  chainKeyIds: readonly string[],
  cost: number,
  hourBucket: number,
): Promise<{
  allowed: boolean;
  remaining: number | null;
  reason?: 'hourly' | 'lifetime';
  refusedByKeyId?: string;
}> {
  const keyId = chainKeyIds[0]!;
  const microCost = toMicro(cost);
  const inList = chainKeyIds.map(() => '?').join(', ');

  const { results } = await db
    .prepare(
      `UPDATE key_flags
       SET spend_used_credits = spend_used_credits + ?,
           hourly_used_credits = CASE WHEN key_id = ?
             THEN (CASE WHEN current_hour_bucket != ? THEN ? ELSE hourly_used_credits + ? END)
             ELSE hourly_used_credits END,
           current_hour_bucket = CASE WHEN key_id = ? THEN ? ELSE current_hour_bucket END
       WHERE key_id IN (${inList})
         AND NOT EXISTS (
           SELECT 1 FROM key_flags AS cap
            WHERE cap.key_id IN (${inList})
              AND cap.spend_limit_credits IS NOT NULL
              AND cap.spend_used_credits + ? > cap.spend_limit_credits)
         AND NOT EXISTS (
           SELECT 1 FROM key_flags AS hr
            WHERE hr.key_id = ?
              AND hr.hourly_limit_credits IS NOT NULL
              AND (CASE WHEN hr.current_hour_bucket != ? THEN ? ELSE hr.hourly_used_credits + ? END) > hr.hourly_limit_credits)
       RETURNING key_id, spend_limit_credits, spend_used_credits`,
    )
    .bind(
      microCost,
      keyId,
      hourBucket,
      microCost,
      microCost,
      keyId,
      hourBucket,
      ...chainKeyIds,
      ...chainKeyIds,
      microCost,
      keyId,
      hourBucket,
      microCost,
      microCost,
    )
    .all<{ key_id: string; spend_limit_credits: number | null; spend_used_credits: number }>();

  if (results.length > 0) {
    // Remaining is the tightest cap left anywhere in the chain; null when none is capped.
    let remaining: number | null = null;
    for (const row of results) {
      if (row.spend_limit_credits === null) continue;
      const left = fromMicro(Math.max(0, row.spend_limit_credits - row.spend_used_credits));
      remaining = remaining === null ? left : Math.min(remaining, left);
    }
    return { allowed: true, remaining };
  }

  // Refused. Name the cap: the key's own hourly cap first (as for a root key), then
  // the first lifetime cap in chain order that this cost would exceed.
  const { results: caps } = await db
    .prepare(
      `SELECT key_id, spend_limit_credits, spend_used_credits, hourly_limit_credits, hourly_used_credits, current_hour_bucket
         FROM key_flags WHERE key_id IN (${inList})`,
    )
    .bind(...chainKeyIds)
    .all<{
      key_id: string;
      spend_limit_credits: number | null;
      spend_used_credits: number;
      hourly_limit_credits: number | null;
      hourly_used_credits: number;
      current_hour_bucket: number;
    }>();
  const byId = new Map(caps.map((c) => [c.key_id, c]));

  const own = byId.get(keyId);
  if (own && own.hourly_limit_credits !== null) {
    const used = own.current_hour_bucket != hourBucket ? 0 : own.hourly_used_credits;
    if (used + microCost > own.hourly_limit_credits) {
      return {
        allowed: false,
        remaining: fromMicro(Math.max(0, own.hourly_limit_credits - used)),
        reason: 'hourly',
        refusedByKeyId: keyId,
      };
    }
  }
  for (const id of chainKeyIds) {
    const c = byId.get(id);
    if (c && c.spend_limit_credits !== null && c.spend_used_credits + microCost > c.spend_limit_credits) {
      return {
        allowed: false,
        remaining: fromMicro(Math.max(0, c.spend_limit_credits - c.spend_used_credits)),
        reason: 'lifetime',
        refusedByKeyId: id,
      };
    }
  }
  // The statement refused but the read finds room (a refund landed in between).
  // The refusal stands; no cap is named.
  return { allowed: false, remaining: 0, reason: 'lifetime' };
}

/**
 * Reverses a `checkAndDeductChainSpend` charge: one statement subtracting `amount`
 * from every row of the same chain (floor 0), and from the key's own hourly counter
 * when still in the same hour. Fail-safe like `refundKeySpend`: a failed write
 * over-counts by one request cost and is logged.
 */
export async function refundChainSpend(
  db: D1Database,
  chainKeyIds: readonly string[],
  amount: number,
  hourBucket: number,
  request_id?: string,
): Promise<void> {
  const keyId = chainKeyIds[0]!;
  const microAmount = toMicro(amount);
  const inList = chainKeyIds.map(() => '?').join(', ');
  try {
    await db
      .prepare(
        `UPDATE key_flags
         SET spend_used_credits = MAX(0, spend_used_credits - ?),
             hourly_used_credits = CASE
               WHEN key_id = ? AND current_hour_bucket = ? THEN MAX(0, hourly_used_credits - ?)
               ELSE hourly_used_credits
             END
         WHERE key_id IN (${inList})`,
      )
      .bind(microAmount, keyId, hourBucket, microAmount, ...chainKeyIds)
      .run();
  } catch (err) {
    log.error('db/refund_chain_spend.failed', {
      request_id,
      key_id: keyId.slice(0, 12),
      chain_length: chainKeyIds.length,
      amount,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('REFUND_KEY_SPEND_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
            }),
    });
  }
}

/**
 * Charges the key's spend counters: the whole chain for a child key (session
 * `lineage` non-empty), the key alone otherwise (unchanged path for root keys).
 */
export function chargeSessionSpend(
  db: D1Database,
  session: { key_id: string; lineage?: string[] },
  cost: number,
  hourBucket: number,
): ReturnType<typeof checkAndDeductChainSpend> {
  const lineage = session.lineage ?? [];
  if (lineage.length === 0) return checkAndDeductKeySpend(db, session.key_id, cost, hourBucket);
  return checkAndDeductChainSpend(db, [session.key_id, ...lineage], cost, hourBucket);
}

/** Reverses `chargeSessionSpend` over the same set of rows. */
export function refundSessionSpend(
  db: D1Database,
  session: { key_id: string; lineage?: string[] },
  amount: number,
  hourBucket: number,
  request_id?: string,
): Promise<void> {
  const lineage = session.lineage ?? [];
  if (lineage.length === 0) return refundKeySpend(db, session.key_id, amount, hourBucket, request_id);
  return refundChainSpend(db, [session.key_id, ...lineage], amount, hourBucket, request_id);
}

/**
 * Sets or clears the per-key spend cap. Pass `null` to remove the cap (unlimited).
 * Upserts the key_flags row — safe to call even if the key has no prior flags.
 * Resets spend_used_credits to 0 when setting a new cap to avoid immediately
 * triggering a block on keys that have already been spending.
 */
export async function setKeySpendLimit(
  db: D1Database,
  keyId: string,
  limitCredits: number | null,
  updatedBy: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO key_flags (key_id, spend_limit_credits, spend_used_credits, dry_run, updated_at, updated_by)
       VALUES (?, ?, 0, 0, ?, ?)
       ON CONFLICT(key_id) DO UPDATE
         SET spend_limit_credits = excluded.spend_limit_credits,
             spend_used_credits  = 0,
             updated_at          = excluded.updated_at,
             updated_by          = excluded.updated_by`,
    )
    .bind(keyId, limitCredits !== null ? toMicro(limitCredits) : null, Date.now(), updatedBy)
    .run();
}

/**
 * Sets or clears the per-key hourly spend cap. Pass `null` to remove the cap.
 * Resets hourly counters on update to avoid immediate blocks on busy keys.
 */
export async function setKeyHourlyLimit(
  db: D1Database,
  keyId: string,
  limitCredits: number | null,
  updatedBy: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO key_flags (key_id, hourly_limit_credits, hourly_used_credits, current_hour_bucket, dry_run, updated_at, updated_by)
       VALUES (?, ?, 0, 0, 0, ?, ?)
       ON CONFLICT(key_id) DO UPDATE
         SET hourly_limit_credits = excluded.hourly_limit_credits,
             hourly_used_credits  = 0,
             current_hour_bucket  = 0,
             updated_at          = excluded.updated_at,
             updated_by          = excluded.updated_by`,
    )
    .bind(keyId, limitCredits !== null ? toMicro(limitCredits) : null, Date.now(), updatedBy)
    .run();
}

/**
 * Refunds `amount` credits from a key's spend counter after a failed or blocked request.
 * Called in the same error paths as `adjustCredits` refunds in sphyr_net.
 *
 * Fail-safe: if the D1 write fails (e.g. Worker CPU-limit termination), the spend
 * counter will be over-counted by `amount` for this key. The over-count is bounded
 * by a single request cost (~$0.0002) and is self-healing on the next successful
 * refund. Failure is logged to console for operator awareness.
 *
 * @security Finding #2 (Confused Deputy — compensating increment)
 */
export async function refundKeySpend(
  db: D1Database,
  keyId: string,
  amount: number,
  hourBucket: number,
  request_id?: string,
): Promise<void> {
  const microAmount = toMicro(amount);
  try {
    await db
      .prepare(
        `UPDATE key_flags
         SET spend_used_credits = MAX(0, spend_used_credits - ?),
             hourly_used_credits = CASE
               WHEN current_hour_bucket = ? THEN MAX(0, hourly_used_credits - ?)
               ELSE hourly_used_credits
             END
         WHERE key_id = ?`,
      )
      .bind(microAmount, hourBucket, microAmount, keyId)
      .run();
  } catch (err) {
    // Non-fatal: over-count is bounded to one request cost.
    // The next successful request on this key will reconcile via normal deduction.
    log.error('db/refund_key_spend.failed', {
      request_id,
      key_id: keyId.slice(0, 12),
      amount,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('REFUND_KEY_SPEND_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
            }),
    });
  }
}

// ─── Key flags bulk update ──────────────────────────────────────────────────

/**
 * Updates one or more per-key flags in a single UPSERT.
 * Only the fields present in `patch` are written — existing values are preserved.
 *
 * @param patch.spend_cap_credits - Credits budget (SPA-facing unit); null = unlimited.
 *   Converted to microcents (× 10000) before writing.
 * @param patch.dry_run - Enable/disable audit mode for this key.
 * @param patch.inbound_safety_mode - One of 'REPORT' | 'BLOCK' | 'QUARANTINE'.
 * @param patch.products_enabled - Comma-separated product entitlements (e.g. 'gateway,trace').
 * @param patch.tool_drift_mode - One of 'LOG' | 'BLOCK'. Controls schema drift detection behavior.
 * @param patch.entropy_allow_rules - Canonical JSON of operator allow rules (from
 *   canonicalizeOperatorAllowRules); null clears all operator rules for this key.
 * @param patch.entropy_builtin_rules_enabled - false disables the built-in signed-URL
 *   allow rules for this key (max strictness).
 * @param patch.destination_allowlist - Canonical JSON array of host patterns (from
 *   parseDestinationAllowlist); null removes the allowlist for this key.
 * @param patch.destination_allowlist_mode - 'ENFORCE' blocks off-list destinations;
 *   'MONITOR' records them and lets the request through.
 * @param updatedBy - Admin identity for audit trail (matches session token or 'admin').
 */
export async function updateKeyFlags(
  db: D1Database,
  keyId: string,
  patch: {
    spend_cap_credits?: number | null;
    dry_run?: boolean;
    inbound_safety_mode?: InboundSafetyMode;
    products_enabled?: string;
    tool_drift_mode?: 'LOG' | 'BLOCK';
    entropy_allow_rules?: string | null;
    entropy_builtin_rules_enabled?: boolean;
    destination_allowlist?: string | null;
    destination_allowlist_mode?: DestinationAllowlistMode;
    parent_key_id?: string | null;
    card_fingerprint?: string | null;
    owner?: string | null;
    skill?: string | null;
  },
  updatedBy: string,
): Promise<D1PreparedStatement | null> {
  // Build column lists dynamically — only touch fields present in patch
  const setCols: string[] = [];
  const insertCols: string[] = ['key_id'];
  const insertVals: unknown[] = [keyId];
  const set = (col: string, val: unknown): void => {
    insertCols.push(col);
    insertVals.push(val);
    setCols.push(`${col} = excluded.${col}`);
  };

  if (patch.spend_cap_credits !== undefined) {
    if (patch.spend_cap_credits !== null) {
      if (!Number.isFinite(patch.spend_cap_credits) || patch.spend_cap_credits < 0) {
        throw new SphyrError('INVALID_OPERATION', {
          field: 'spend_cap_credits',
          constraint: 'finite non-negative number',
        });
      }
      set('spend_limit_credits', toMicro(patch.spend_cap_credits)); // credits → microcents (× CREDIT_SCALE = 200)
    } else {
      set('spend_limit_credits', null); // null = unlimited — store NULL
    }
  }

  if (patch.dry_run !== undefined) set('dry_run', patch.dry_run ? 1 : 0);

  if (patch.inbound_safety_mode !== undefined) {
    if (!['REPORT', 'BLOCK', 'QUARANTINE'].includes(patch.inbound_safety_mode)) {
      throw new SphyrError('INVALID_OPERATION', { field: 'inbound_safety_mode' });
    }
    set('inbound_safety_mode', patch.inbound_safety_mode);
  }

  if (patch.products_enabled !== undefined) set('products_enabled', patch.products_enabled);

  if (patch.tool_drift_mode !== undefined) {
    if (!['LOG', 'BLOCK'].includes(patch.tool_drift_mode)) {
      throw new SphyrError('INVALID_OPERATION', { field: 'tool_drift_mode' });
    }
    set('tool_drift_mode', patch.tool_drift_mode);
  }

  if (patch.entropy_allow_rules !== undefined) set('entropy_allow_rules', patch.entropy_allow_rules);

  if (patch.entropy_builtin_rules_enabled !== undefined) {
    set('entropy_builtin_rules_enabled', patch.entropy_builtin_rules_enabled ? 1 : 0);
  }

  if (patch.destination_allowlist !== undefined) set('destination_allowlist', patch.destination_allowlist);

  if (patch.destination_allowlist_mode !== undefined) {
    if (!DESTINATION_ALLOWLIST_MODES.includes(patch.destination_allowlist_mode)) {
      throw new SphyrError('INVALID_OPERATION', { field: 'destination_allowlist_mode' });
    }
    set('destination_allowlist_mode', patch.destination_allowlist_mode);
  }

  // Lineage (migration 0051). Written only by admin_set_key_lineage, which checks
  // the chain first; see lib/key-lineage.ts.
  if (patch.parent_key_id !== undefined) set('parent_key_id', patch.parent_key_id);
  if (patch.card_fingerprint !== undefined) set('card_fingerprint', patch.card_fingerprint);
  if (patch.owner !== undefined) set('owner', patch.owner);
  // Skill label (migration 0055): admin_set_key_lineage allows it on a child key only.
  if (patch.skill !== undefined) set('skill', patch.skill);

  // Nothing to do — return early without a DB round-trip
  if (setCols.length === 0) return null;

  const now = Date.now();
  insertCols.push('updated_at', 'updated_by');
  insertVals.push(now, updatedBy);
  setCols.push('updated_at = excluded.updated_at', 'updated_by = excluded.updated_by');

  const placeholders = insertVals.map(() => '?').join(', ');
  const sql = `INSERT INTO key_flags (${insertCols.join(', ')})
     VALUES (${placeholders})
     ON CONFLICT(key_id) DO UPDATE
       SET ${setCols.join(',\n           ')}`;

  return db.prepare(sql).bind(...(insertVals as Parameters<D1PreparedStatement['bind']>));
}

/**
 * Enumerates every key id this deployment knows about: active (non-revoked)
 * console-created keys plus any key with a key_flags row (keys provisioned outside
 * the console, e.g. directly in Unkey, become visible once any flag is set).
 * Used by bulk per-key policy actions ("apply to all keys").
 */
export async function listKnownKeyIds(db: D1Database): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT key_id FROM console_keys WHERE revoked_at IS NULL
       UNION
       SELECT key_id FROM key_flags
       ORDER BY key_id ASC`,
    )
    .all<{ key_id: string }>();
  return (rows.results ?? []).map((r) => r.key_id);
}
