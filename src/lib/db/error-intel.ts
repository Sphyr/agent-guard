// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { DEFAULTS } from '../constants';

/**
 * A single fingerprint-grouped error issue row.
 *
 * Privacy by construction: there is NO message/stack/free-text field. The
 * fingerprint groups on the ERR enum code, the normalized (matched) route
 * pattern, and the worker only — so no credentials or PII can land here.
 *
 * Exported so Plans 04/05 (console read API + MCP tools) share one row shape
 * rather than re-declaring it.
 */
export interface ErrorIssueRow {
  fingerprint: string;
  error_code: string;
  normalized_route: string;
  worker: 'api' | 'admin';
  count: number;
  first_seen: number;
  last_seen: number;
  status: 'open' | 'ignored' | 'resolved';
  sample_request_id: string | null;
  last_alerted_count: number;
  retain_until: number;
  created_at: number;
}

/** Fingerprint inputs for an upsert — all server-minted, no user free-text. */
export interface ErrorFingerprint {
  hash: string;
  code: string;
  route: string;
  worker: 'api' | 'admin';
  requestId?: string | null;
}

const SELECT_COLUMNS =
  'fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen, ' +
  'status, sample_request_id, last_alerted_count, retain_until, created_at';

/**
 * Absolute volume-alert thresholds, ascending. An issue's count crossing one of
 * these boundaries (from below to at-or-above) dispatches at most one
 * 'ERROR_THRESHOLD' ops alert. Co-located here (owns the
 * last_alerted_count watermark mutation; only created the column).
 */
const ALERT_THRESHOLDS = [10, 100, 1000] as const;

/**
 * Returns the highest threshold T in ALERT_THRESHOLDS such that
 * `prev < T <= next`, i.e. the count just crossed T into alert territory. Returns
 * null when no threshold was crossed by this sighting. Picking the HIGHEST crossed
 * threshold collapses a multi-threshold jump (e.g. a bulk count bump) into a single
 * alert at the most significant boundary.
 */
function highestCrossedThreshold(prev: number, next: number): number | null {
  let crossed: number | null = null;
  for (const t of ALERT_THRESHOLDS) {
    if (prev < t && t <= next) crossed = t;
  }
  return crossed;
}

/**
 * Atomically record a sighting of an error issue, returning the first-sighting
 * signal and (when a volume threshold was just crossed) the crossed threshold.
 *
 * On first sighting the row is INSERTed with count=1. On every subsequent
 * sighting of the same fingerprint the count is incremented and last_seen /
 * sample_request_id / retain_until are refreshed — all in a single atomic
 * `INSERT ... ON CONFLICT ... RETURNING` statement so concurrent writers cannot
 * race. Exactly one of N concurrent same-fingerprint writers observes
 * `count === 1` and therefore reports `firstSighting: true`.
 *
 * `first_seen` is returned from the RETURNING clause (the real first-sighting
 * instant), so Plan 03's threshold-alert payload sources it from the row rather
 * than re-reading the wall clock.
 *
 * Threshold-watermark logic lives HERE, not in Plan 01. After the
 * upsert we read back `last_alerted_count` (the previous watermark) and compute
 * the highest threshold crossed by this sighting. For the threshold path we then
 * perform a GUARDED compare-and-set:
 *
 *   UPDATE error_issues SET last_alerted_count = :crossed
 *   WHERE fingerprint = :fp AND last_alerted_count < :crossed
 *
 * and report `thresholdCrossed = crossed` ONLY when that update reports
 * `meta.changes === 1`. If a concurrent writer already claimed this threshold the
 * guard matches zero rows (changes === 0) and we report `thresholdCrossed = null`,
 * so each threshold dispatches AT MOST ONCE even under concurrency. (The
 * first-sighting path remains idempotent-tolerant — a rare duplicate first-sighting
 * alert is acceptable; the threshold path is the one tightened to exactly-once.)
 *
 * The INSERT bind order matches the schema DDL column order:
 * fingerprint, error_code, normalized_route, worker, count(=1), first_seen,
 * last_seen, status(='open'), sample_request_id, last_alerted_count(=0),
 * retain_until, created_at.
 */
export async function upsertErrorIssue(
  db: D1Database,
  fp: ErrorFingerprint,
  now: number,
): Promise<{ firstSighting: boolean; count: number; first_seen: number; thresholdCrossed: number | null }> {
  const retainUntil = now + DEFAULTS.LOG_RETAIN_DAYS * 86_400_000;
  // RETURNING is reliable under Miniflare's D1 (confirmed by the Wave 1
  // concurrency gate); count === 1 signals the INSERT branch (first sighting).
  // last_alerted_count is the watermark BEFORE this sighting (0 on insert).
  const row = await db
    .prepare(
      `INSERT INTO error_issues
         (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
          status, sample_request_id, last_alerted_count, retain_until, created_at)
       VALUES (?, ?, ?, ?, 1, ?, ?, 'open', ?, 0, ?, ?)
       ON CONFLICT(fingerprint) DO UPDATE
         SET count             = count + 1,
             last_seen         = excluded.last_seen,
             sample_request_id = excluded.sample_request_id,
             retain_until      = excluded.retain_until
       RETURNING count, first_seen, last_alerted_count`,
    )
    .bind(fp.hash, fp.code, fp.route, fp.worker, now, now, fp.requestId ?? null, retainUntil, now)
    .first<{ count: number; first_seen: number; last_alerted_count: number }>();

  const count = row?.count ?? 0;
  const prevWatermark = row?.last_alerted_count ?? 0;

  // Did this sighting cross a volume threshold above the previous watermark?
  const candidate = highestCrossedThreshold(prevWatermark, count);

  // GUARDED compare-and-set: claim the threshold atomically. Only the writer whose
  // UPDATE changes exactly one row (i.e. last_alerted_count was still below the
  // crossed threshold) is allowed to dispatch — at most once per threshold.
  let thresholdCrossed: number | null = null;
  if (candidate !== null) {
    const cas = await db
      .prepare('UPDATE error_issues SET last_alerted_count = ? WHERE fingerprint = ? AND last_alerted_count < ?')
      .bind(candidate, fp.hash, candidate)
      .run();
    if ((cas.meta?.changes ?? 0) === 1) thresholdCrossed = candidate;
  }

  return {
    firstSighting: count === 1,
    count,
    first_seen: row?.first_seen ?? now,
    thresholdCrossed,
  };
}

/**
 * List error issues for a status, ordered by the requested sort.
 *
 * `status`:
 *   - 'open' | 'ignored' | 'resolved' → filters to exactly that one status
 *   - 'all' → show-all branch: omits `WHERE status` entirely so EVERY status
 * (open + ignored + resolved) returns in one list
 *             "Selecting 'All' … no status filter / show all"). 'all' is not a
 *             literal status value in the table, so it MUST be a distinct code
 *             path rather than a `WHERE status = 'all'` that matches zero rows.
 *
 * `sort`:
 *   - 'recency'   → ORDER BY last_seen DESC (uses idx_error_issues_status's
 *                   (status, last_seen DESC) ordering)
 *   - 'frequency' → ORDER BY count DESC     (uses idx_error_issues_count)
 *   - undefined   → defaults to 'frequency'
 *
 * Both orderings rely only on indexes created in Task 1 — no new index.
 * This single shared implementation is reused by Plans 04/05.
 */
export async function listErrorIssues(
  db: D1Database,
  opts: { status: string; limit: number; sort?: 'frequency' | 'recency' },
): Promise<ErrorIssueRow[]> {
  const orderBy = opts.sort === 'recency' ? 'last_seen DESC' : 'count DESC';
  // Show-all branch: omit the WHERE clause so every status returns. Keeping the
  // explicit IN-set documents the three valid statuses and excludes any future
  // unexpected status value, while the per-status path below still uses the
  // index-backed `WHERE status = ?` equality.
  const sql =
    opts.status === 'all'
      ? `SELECT ${SELECT_COLUMNS} FROM error_issues ` +
        `WHERE status IN ('open', 'ignored', 'resolved') ORDER BY ${orderBy} LIMIT ?`
      : `SELECT ${SELECT_COLUMNS} FROM error_issues WHERE status = ? ORDER BY ${orderBy} LIMIT ?`;
  const stmt = opts.status === 'all' ? db.prepare(sql).bind(opts.limit) : db.prepare(sql).bind(opts.status, opts.limit);
  const rows = await stmt.all<ErrorIssueRow>();
  return rows.results ?? [];
}

/** Fetch a single issue by fingerprint. Returns null on miss. */
export async function getErrorIssue(db: D1Database, fingerprint: string): Promise<ErrorIssueRow | null> {
  const row = await db
    .prepare(`SELECT ${SELECT_COLUMNS} FROM error_issues WHERE fingerprint = ?`)
    .bind(fingerprint)
    .first<ErrorIssueRow>();
  return row ?? null;
}

/**
 * Update an issue's triage status. Returns `{ success: false }` if no row
 * matched the fingerprint (mirrors keys.ts setCompromisedKeyStatus).
 */
export async function updateErrorIssueStatus(
  db: D1Database,
  fingerprint: string,
  status: 'open' | 'ignored' | 'resolved',
): Promise<{ success: boolean }> {
  const result = await db
    .prepare('UPDATE error_issues SET status = ? WHERE fingerprint = ?')
    .bind(status, fingerprint)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}
