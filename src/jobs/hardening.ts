// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import { dispatchSecurityAlert } from '../lib/alert';
import { DEFAULTS } from '../lib/constants';
import { getSystemConfig } from '../lib/db/config';
import { cancelKey } from '../lib/cancellation';
import { fromMicro } from '../lib/db/credits';
import { generateId } from '../lib/crypto';
import { emitErasureAudit } from '../lib/db/erasure-audit';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';

/**
 * Weekly SQL-based hardening job — runs every Monday 00:00 UTC.
 *
 * Three phases, in order:
 *   1. PII purge     — NULL rationale fields past their 30-day window (LOG_RAW_TTL_DAYS).
 *   2. Log retention — DELETE rows past their 180-day retention window.
 *   3. Domain bans   — Aggregate ERR_BLOCK/BLOCKED counts by domain_hash.
 *                      Any domain_hash with ≥ ban_threshold blocks in the last 7 days
 *                      is upserted into suggested_bans for admin review.
 *
 * Step 3 uses domain_hash (SHA-256 of hostname + LOG_SALT) which was added
 * in Step 5. The hash is opaque to humans but consistent — grouping by it
 * correctly aggregates all requests to the same domain. An admin reviewing
 * suggested_bans can cross-reference by replaying the hash through the logs UI.
 */
// eslint-disable-next-line max-lines-per-function -- Weekly maintenance job; phases are SQL-cohesive and no dedicated unit tests exist to validate a step-level split safely
export async function runWeeklyHardening(env: Env): Promise<HardeningReport> {
  const request_id = generateId();
  log.info('hardening.weekly_start', { request_id });

  const now = Date.now();
  const weekAgo = now - 7 * 86_400_000;

  const banThreshold = parseInt(
    (await env.DB.prepare("SELECT value FROM system_config WHERE key = 'ban_threshold'").first<{ value: string }>())
      ?.value ?? '10',
    10,
  );

  // ── Step 1: PII purge (LOG_RAW_TTL_DAYS window; default 30d, up to +7d lag — weekly cron) ──
  // dest_host and dest_path are PII-adjacent (plaintext destination URLs) and are
  // purged alongside rationale at raw_purge_at. Unlike the 0039 entropy columns
  // (entropy_param, entropy_field, entropy_bits) which are structural and exempt
  // from purge, dest columns contain user-identifiable request context (Pitfall 6 / SC-4).
  const purgeResult = await env.DB.prepare(
    `UPDATE request_logs
       SET rationale = NULL, dest_host = NULL, dest_path = NULL
       WHERE raw_purge_at <= ? AND (rationale IS NOT NULL OR dest_host IS NOT NULL OR dest_path IS NOT NULL)`,
  )
    .bind(now)
    .run();

  // ── Step 1b: Privacy-mode backstop (second layer) ───────
  // NULLs dest_host/dest_path for all privacy_mode=1 accounts as a weekly backstop
  // behind the 2-hour cron (runPrivacyScrub). IS NOT NULL guard makes this a no-op
  // for already-scrubbed rows — idempotent at zero write cost.
  // This is an independent second layer, not a replacement for the 2-hour cron.
  await env.DB.prepare(
    `UPDATE request_logs
       SET dest_host = NULL, dest_path = NULL
       WHERE key_id IN (
         SELECT ck.key_id FROM console_keys ck
         JOIN users u ON u.id = ck.user_id
         WHERE u.privacy_mode = 1
       )
       AND (dest_host IS NOT NULL OR dest_path IS NOT NULL)`,
  )
    .bind()
    .run();

  // ── Step 2: Log retention (delete rows past 180-day window) ──────────────
  const retentionResult = await env.DB.prepare('DELETE FROM request_logs WHERE retain_until <= ?').bind(now).run();
  // tool_call_logs shares the same LOG_RETAIN_DAYS window (migration 0036).
  const toolLogsResult = await env.DB.prepare('DELETE FROM tool_call_logs WHERE retain_until <= ?').bind(now).run();
  const toolLogsPurged = toolLogsResult.meta.changes ?? 0;

  // ── Step 2c: Error issues retention (retain_until window — EI-11) ─────────
  // error_issues.retain_until is bumped on every sighting (Wave 1 upsert), so an
  // active issue's window stays in the future and survives; only stale issues whose
  // last sighting aged past LOG_RETAIN_DAYS are purged. Rides the existing weekly
  // cron — no new Cloudflare [triggers] entry (the 5-cron budget is exhausted).
  const errorIssuesResult = await env.DB.prepare('DELETE FROM error_issues WHERE retain_until <= ?').bind(now).run();
  const errorIssuesPurged = errorIssuesResult.meta.changes ?? 0;

  // ── Step 2b: Admin audit retention (Privacy Policy §3 — delete after 7 years) ──
  // admin_audit_log is an append-only hash chain (prev_hash); purging only the
  // oldest rows keeps the surviving suffix internally consistent. Setting the
  // system_config key 'audit_legal_hold' to 'true' suspends purging while a
  // legal proceeding, investigation, or regulatory obligation requires preservation.
  let auditPurged = 0;
  let consoleAuditPurged = 0;
  const legalHold = await getSystemConfig(env.DB, env.SESSIONS, 'audit_legal_hold');
  if (legalHold !== 'true') {
    const auditResult = await env.DB.prepare('DELETE FROM admin_audit_log WHERE created_at <= ?')
      .bind(now - DEFAULTS.AUDIT_LOG_RETAIN_DAYS * 86_400_000)
      .run();
    auditPurged = auditResult.meta.changes ?? 0;

    // console_audit_log retains user PII (ip, target_label, payload) and previously
    // had no retention bound — it persisted indefinitely. Purge on the same window
    // and legal-hold gate as admin_audit_log. [SEC-2026-06-20]
    const consoleAuditResult = await env.DB.prepare('DELETE FROM console_audit_log WHERE created_at <= ?')
      .bind(now - DEFAULTS.AUDIT_LOG_RETAIN_DAYS * 86_400_000)
      .run();
    consoleAuditPurged = consoleAuditResult.meta.changes ?? 0;
  }

  // ── Step 3: Domain aggregation → suggested_bans ──────────────────────────
  //
  // SQL logic:
  //   • Group request_logs by domain_hash WHERE outcome IN (BLOCKED, ERR_BLOCK)
  //     and created_at is within the last 7 days.
  //   • Filter to groups with count ≥ ban_threshold (default: 10).
  //   • UPSERT into suggested_bans:
  //       - New entry → status = 'pending'
  //       - Existing 'pending' entry → update block_count and last_blocked
  //       - Existing 'banned' or 'dismissed' entry → leave status untouched
  //         (admin already reviewed it; only update the count for visibility)
  //
  // Note: domain_hash is the GROUP BY key. The suggested_bans table uses the
  // domain_hash string as the "domain" column. All entries come from this cron;
  // the admin UI only updates status (ban/dismiss) of existing cron-created rows.
  const offenders = await env.DB.prepare(
    `SELECT
         domain_hash,
         COUNT(*)                              AS block_count,
         COUNT(DISTINCT key_id)                AS distinct_keys,
         AVG(risk_score)                       AS risk_avg,
         MIN(created_at)                       AS first_seen,
         MAX(created_at)                       AS last_blocked
       FROM request_logs
       WHERE
         outcome IN ('BLOCKED', 'ERR_BLOCK', 'HONEYTOKEN')
         AND domain_hash != ''
         AND created_at >= ?
       GROUP BY domain_hash
       HAVING COUNT(*) >= ?
       ORDER BY block_count DESC`,
  )
    .bind(weekAgo, banThreshold)
    .all<{
      domain_hash: string;
      block_count: number;
      distinct_keys: number;
      risk_avg: number;
      first_seen: number;
      last_blocked: number;
    }>();

  let bannedCount = 0;

  for (const row of offenders.results ?? []) {
    // Guard: domain_hash must be a 64-char lowercase hex string (saltedHash output).
    // A non-hash value would cause the ban lookup in 06-url-safety.ts to silently miss.
    if (!/^[0-9a-f]{64}$/.test(row.domain_hash)) {
      console.error(`[hardening] REJECTED non-hash domain_hash: ${row.domain_hash.slice(0, 16)}...`);
      continue;
    }
    await env.DB.prepare(
      `INSERT INTO suggested_bans (domain, block_count, distinct_keys, risk_avg, first_seen, last_blocked, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
         ON CONFLICT(domain) DO UPDATE SET
           block_count   = suggested_bans.block_count + excluded.block_count,
           distinct_keys = excluded.distinct_keys,
           risk_avg      = excluded.risk_avg,
           first_seen    = COALESCE(suggested_bans.first_seen, excluded.first_seen),
           last_blocked  = excluded.last_blocked
           -- Do NOT reset status — preserve admin decisions (banned/dismissed)`,
    )
      .bind(row.domain_hash, row.block_count, row.distinct_keys, row.risk_avg, row.first_seen, row.last_blocked, now)
      .run();
    bannedCount++;
  }

  // ── Phase 3b: Auto-expire 'pending' bans older than 30 days with 0 recent blocks ──
  // If a domain_hash has had no blocks in the last 30 days, dismiss its pending entry
  // automatically — it may have been a transient attack that has stopped.
  const thirtyDaysAgo = now - 30 * 86_400_000;
  await env.DB.prepare(
    `UPDATE suggested_bans
       SET status = 'dismissed', reviewed_at = ?
       WHERE status = 'pending' AND last_blocked < ?`,
  )
    .bind(now, thirtyDaysAgo)
    .run();

  // ── Step 4: Ledger reconciliation ────────────────────────────────────────
  const ledgerReport = await runLedgerReconciliation(env);

  // ── Step 5: Hash-blind entropy FP clustering → suggested_allows ──────────
  //
  // Re-keyed (migration 0038) to STABLE CONTEXT (domain_hash, field, param name).
  // Migration 0039: the cluster key (param name, field, bits) is read from
  // dedicated structured columns on request_logs — NOT regex-parsed out of the
  // human-readable rationale string. The whole cluster collapses into one
  // GROUP BY (no per-event materialization into Worker memory, no encode/slice
  // or space-delimited-key corruption). Learns from production BLOCKED as well
  // as DRY_RUN_BLOCKED so live keys surface FP clusters without dry-run mode.
  //
  // TRANSITION: rows written before 0039 deployed have NULL entropy_param and
  // are skipped. The window is 7 days, so suggestions fully repopulate within a
  // week of deploy; the feature is advisory-only.
  // HASH-BLIND: entropy_param is a query-param NAME (structural, not PII).
  const ENTROPY_CLUSTER_LIMIT = 500;
  const clusterRows = await env.DB.prepare(
    `SELECT
         domain_hash,
         entropy_param            AS param_name,
         COUNT(*)                 AS hit_count,
         COUNT(DISTINCT key_id)   AS distinct_keys,
         AVG(risk_score)          AS risk_avg,
         MAX(entropy_bits)        AS sample_bits,
         MIN(created_at)          AS first_seen,
         MAX(created_at)          AS last_seen
       FROM request_logs
       WHERE outcome IN ('BLOCKED', 'DRY_RUN_BLOCKED')
         AND entropy_param IS NOT NULL
         AND entropy_field LIKE 'url%'
         AND domain_hash != ''
         AND created_at >= ?
       GROUP BY domain_hash, entropy_param
       HAVING COUNT(*) >= 5 AND COUNT(DISTINCT key_id) >= 2
       ORDER BY hit_count DESC
       LIMIT ${ENTROPY_CLUSTER_LIMIT}`,
  )
    .bind(weekAgo)
    .all<{
      domain_hash: string;
      param_name: string;
      hit_count: number;
      distinct_keys: number;
      risk_avg: number;
      sample_bits: number;
      first_seen: number;
      last_seen: number;
    }>();

  // No silent caps: if we hit the LIMIT, smaller clusters were dropped this run.
  if ((clusterRows.results?.length ?? 0) >= ENTROPY_CLUSTER_LIMIT) {
    log.warn('hardening.entropy_cluster_cap_hit', { request_id, cap: ENTROPY_CLUSTER_LIMIT });
  }

  // Reject any non-hash domain_hash (defensive — a non-hash value would make the
  // ban/allow lookup in 06-url-safety.ts silently miss).
  const candidates = (clusterRows.results ?? []).filter((r) => /^[0-9a-f]{64}$/.test(r.domain_hash));

  // block_rate denominator = ALL traffic to each destination in the window.
  // One grouped query over the candidate domains — replaces the per-cluster
  // COUNT(*) (review #9 N+1).
  const totals = new Map<string, number>();
  const domainHashes = [...new Set(candidates.map((r) => r.domain_hash))];
  if (domainHashes.length > 0) {
    const placeholders = domainHashes.map(() => '?').join(', ');
    const totalRows = await env.DB.prepare(
      `SELECT domain_hash, COUNT(*) AS total
         FROM request_logs
         WHERE domain_hash IN (${placeholders}) AND created_at >= ?
         GROUP BY domain_hash`,
    )
      .bind(...domainHashes, weekAgo)
      .all<{ domain_hash: string; total: number }>();
    for (const t of totalRows.results ?? []) totals.set(t.domain_hash, t.total);
  }

  const allowUpserts = candidates.map((c) => {
    const total = totals.get(c.domain_hash);
    const blockRate = total ? c.hit_count / total : null;
    return env.DB.prepare(
      `INSERT INTO suggested_allows
           (domain_hash, field, param_name, hit_count, distinct_keys, block_rate, risk_avg,
            sample_bits, first_seen, last_seen, status, created_at)
         VALUES (?, 'query', ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
         ON CONFLICT(domain_hash, field, param_name) DO UPDATE SET
           hit_count = excluded.hit_count,
           distinct_keys = excluded.distinct_keys,
           block_rate = excluded.block_rate,
           risk_avg = excluded.risk_avg,
           sample_bits = excluded.sample_bits,
           first_seen = COALESCE(suggested_allows.first_seen, excluded.first_seen),
           last_seen = excluded.last_seen
           -- Do NOT reset status — preserve admin decisions (approved/dismissed)`,
    ).bind(
      c.domain_hash,
      c.param_name,
      c.hit_count,
      c.distinct_keys,
      blockRate,
      c.risk_avg,
      c.sample_bits,
      c.first_seen,
      c.last_seen,
      now,
    );
  });
  if (allowUpserts.length > 0) await env.DB.batch(allowUpserts);
  const allowsSuggested = allowUpserts.length;

  // Phase 5b: Auto-dismiss pending entries with last_seen > 30 days ago
  await env.DB.prepare(
    `UPDATE suggested_allows
       SET status = 'dismissed', reviewed_at = ?
       WHERE status = 'pending' AND last_seen < ?`,
  )
    .bind(now, thirtyDaysAgo)
    .run();

  const report: HardeningReport = {
    ran_at: new Date(now).toISOString(),
    phase1_rationale_purged: purgeResult.meta.changes ?? 0,
    phase2_logs_deleted: retentionResult.meta.changes ?? 0,
    phase2_tool_logs_deleted: toolLogsPurged,
    phase2b_audit_purged: auditPurged,
    phase2b_console_audit_purged: consoleAuditPurged,
    phase2c_error_issues_deleted: errorIssuesPurged,
    phase3_domains_flagged: bannedCount,
    ban_threshold: banThreshold,
    window_days: 7,
    phase4_ledger_drift: ledgerReport,
    phase5_allows_suggested: allowsSuggested,
  };

  // ── Durable proof-of-erasure receipt (B3-1 / W-G10) ───────────────────────
  // One append-only, never-purged receipt per run covering the retention deletes
  // (incl. admin_audit_log/console_audit_log — the sharp edge the finding flagged).
  // erasure_audit itself is intentionally absent from every DELETE above — it is
  // the record that must survive the purge.
  await emitErasureAudit(env.DB, {
    trigger_type: 'retention_purge',
    user_id_hash: null,
    rows_affected: report.phase2_logs_deleted + toolLogsPurged + auditPurged + consoleAuditPurged,
    payload: {
      request_logs: report.phase2_logs_deleted,
      tool_call_logs: toolLogsPurged,
      admin_audit_log: auditPurged,
      console_audit_log: consoleAuditPurged,
      rationale_purged: report.phase1_rationale_purged,
    },
    actor: 'cron',
    ip_hash: null,
  });

  log.info('hardening.weekly_complete', {
    request_id,
    ran_at: report.ran_at,
    phase1_rationale_purged: report.phase1_rationale_purged,
    phase2_logs_deleted: report.phase2_logs_deleted,
    phase2b_audit_purged: report.phase2b_audit_purged,
    phase2c_error_issues_deleted: report.phase2c_error_issues_deleted,
    phase3_domains_flagged: report.phase3_domains_flagged,
    ban_threshold: report.ban_threshold,
    window_days: report.window_days,
    phase4_drifted_users: report.phase4_ledger_drift?.drifted_users ?? 0,
    phase5_allows_suggested: report.phase5_allows_suggested,
  });
  return report;
}

export interface HardeningReport {
  ran_at: string;
  phase1_rationale_purged: number;
  phase2_logs_deleted: number;
  phase2_tool_logs_deleted: number;
  phase2b_audit_purged: number;
  phase2b_console_audit_purged: number;
  phase2c_error_issues_deleted: number;
  phase3_domains_flagged: number;
  ban_threshold: number;
  window_days: number;
  phase4_ledger_drift?: ReconciliationReport;
  phase5_allows_suggested: number;
}

/**
 * Runs a 5-minute SQL scan to detect multiple active session tokens
 * for the same key_id (Shadow Sessions leak detection).
 * PR 3 Multiplicity Audit.
 */
export async function runShadowTokenScan(
  env: Env,
): Promise<{ shadow_tokens_detected: number; shadow_keys_paused: number }> {
  const request_id = generateId();
  log.info('hardening.shadow_scan_start', { request_id });

  const now = Date.now();
  const tenMinutesAgo = now - 130 * 60_000;

  const result = await env.DB.prepare(
    `SELECT key_id
       FROM (
         SELECT key_id, sess_token_hash
         FROM request_logs
         WHERE created_at >= ?
           AND sess_token_hash IS NOT NULL
         GROUP BY key_id, sess_token_hash
         -- Threshold of 1: any session with at least 1 request qualifies.
         -- A stolen session making even a single request should surface for review.
         -- False positives are admin-reviewed, not auto-acted-upon (unless
         -- auto_pause_shadow_sessions = 'true' in system_config).
         HAVING COUNT(*) >= 1
       )
       GROUP BY key_id
       HAVING COUNT(*) > 1`,
  )
    .bind(tenMinutesAgo)
    .all<{ key_id: string }>();

  const detected = result.results?.length ?? 0;

  if (detected > 0 && env.ALERT_WEBHOOK_URL) {
    const keysGroup = (result.results ?? []).map((r) => r.key_id.slice(0, 12)).join(', ');
    await dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
      event: 'COHERENCE_FAILURE',
      key_id_prefix: 'multiple_keys',
      user_id: 'system_cron',
      detail: `shadow_sessions_detected_on:${keysGroup}`,
      detected_at: new Date(now).toISOString(),
      app_name: env.APP_NAME,
    });
  }

  // ── Auto-pause if enabled ─────────────────────────────────────────────────
  // Controlled by system_config key 'auto_pause_shadow_sessions' = 'true'.
  // Defaults to alert-only (false) to avoid false positives from NAT or
  // reconnection events. Enable only after validating alert signal quality.
  let shadowKeysPaused = 0;
  if (detected > 0) {
    const autoPause = await getSystemConfig(env.DB, env.SESSIONS, 'auto_pause_shadow_sessions');
    if (autoPause === 'true') {
      for (const row of result.results ?? []) {
        try {
          await cancelKey(env, {
            keyId: row.key_id,
            userId: null,
            pausedBy: 'system_cron',
            reason: 'shadow_session_detected',
            action: 'pause',
          });
          shadowKeysPaused++;
          log.info('hardening.shadow_scan_key_paused', { request_id, key_id_prefix: row.key_id.slice(0, 12) });
        } catch (err) {
          log.error('hardening.shadow_scan_pause_failed', {
            request_id,
            key_id_prefix: row.key_id.slice(0, 12),
            error:
              err instanceof SphyrError
                ? err
                : new SphyrError('HARDENING_JOB_FAILED', {
                    caught: true,
                    errName: err?.constructor?.name ?? 'UnknownError',
                  }),
          });
        }
      }
    }
  }

  log.info('hardening.shadow_scan_complete', {
    request_id,
    shadow_tokens_detected: detected,
    shadow_keys_paused: shadowKeysPaused,
  });
  return { shadow_tokens_detected: detected, shadow_keys_paused: shadowKeysPaused };
}

// ── Ledger Reconciliation ────────────────────────────────────────────────────

export interface ReconciliationReport {
  checked_at: string;
  drifted_users: number;
  drifts: Array<{ user_id: string; balance: number; ledger_sum: number; drift: number }>;
}

/**
 * Compares credit_balances.balance against SUM(credit_ledger.delta) per user.
 * Any discrepancy > 100 microcents (0.0001 credits) is reported as drift
 * and triggers a LEDGER_DRIFT security alert. Read-only — no auto-correction.
 */
export async function runLedgerReconciliation(env: Env): Promise<ReconciliationReport> {
  const request_id = generateId();
  const now = Date.now();

  // Note: This check does not cover drift corrected by the FIFO reconciler step 2
  // (credit_purchases only — no ledger entry written there).
  // D1 columns are INTEGER microcents; threshold 100 = 0.0001 credits
  const rows = await env.DB.prepare(
    `SELECT cb.user_id,
            cb.balance,
            COALESCE(SUM(cl.delta), 0) AS ledger_sum,
            cb.balance - COALESCE(SUM(cl.delta), 0) AS drift
       FROM credit_balances cb
       LEFT JOIN credit_ledger cl ON cl.user_id = cb.user_id
       GROUP BY cb.user_id
       HAVING ABS(drift) > 100`,
  ).all<{ user_id: string; balance: number; ledger_sum: number; drift: number }>();

  // Convert microcent values to float credits for human-readable output
  const drifts = (rows.results ?? []).map((r) => ({
    user_id: r.user_id,
    balance: fromMicro(r.balance),
    ledger_sum: fromMicro(r.ledger_sum),
    drift: fromMicro(r.drift),
  }));

  if (drifts.length > 0 && env.ALERT_WEBHOOK_URL) {
    await dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
      event: 'LEDGER_DRIFT',
      key_id_prefix: 'system_cron',
      user_id: 'system_cron',
      detail: `ledger_drift_detected:users=${drifts.length}`,
      detected_at: new Date(now).toISOString(),
      app_name: env.APP_NAME,
    });
  }

  const report: ReconciliationReport = {
    checked_at: new Date(now).toISOString(),
    drifted_users: drifts.length,
    drifts,
  };

  log.info('hardening.ledger_reconciliation_complete', { request_id, drifted_users: drifts.length });
  return report;
}

