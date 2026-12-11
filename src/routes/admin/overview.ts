// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../../types';
import { fromMicro } from '../../lib/db/credits';

// ─── Triage types + heuristic helper ─────────────────────────────────────────

export type TriageType = 'honeytoken' | 'suggested_ban' | 'compromised_key' | 'paused_key';

export function getRecommendation(type: TriageType): { action: string; confidence: number } {
  switch (type) {
    case 'honeytoken':
      return { action: 'Revoke key', confidence: 95 };
    case 'suggested_ban':
      return { action: 'Ban domain', confidence: 90 };
    case 'compromised_key':
      return { action: 'Revoke key', confidence: 95 };
    case 'paused_key':
      return { action: 'Resume or Revoke', confidence: 80 };
  }
}

const overviewRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── GET /overview/kpis ───────────────────────────────────────────────────────
overviewRouter.get('/kpis', async (c) => {
  const cutoff24h = Date.now() - 86_400_000;
  const cutoff5m = Date.now() - 5 * 60 * 1000;

  const [statsRow, creditRow, bansRow, compromisedRow, pausedRow, honeyRow, dryRunRow, velRow] = await Promise.all([
    c.env.DB.prepare(
      `SELECT COUNT(*) as total,
                SUM(CASE WHEN outcome='ALLOWED' THEN 1 ELSE 0 END) as allowed,
                SUM(CASE WHEN outcome IN ('BLOCKED','ERR_BLOCK') THEN 1 ELSE 0 END) as blocked
         FROM request_logs WHERE created_at > ?`,
    )
      .bind(cutoff24h)
      .first<{ total: number; allowed: number; blocked: number }>(),
    c.env.DB.prepare('SELECT SUM(balance) as pool FROM credit_balances').first<{ pool: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) as cnt FROM suggested_bans WHERE status='pending'").first<{ cnt: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) as cnt FROM compromised_keys WHERE status='flagged'").first<{ cnt: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) as cnt FROM paused_keys WHERE status='active'").first<{ cnt: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) as cnt FROM request_logs WHERE outcome='HONEYTOKEN' AND created_at > ?`)
      .bind(cutoff24h)
      .first<{ cnt: number }>(),
    c.env.DB.prepare(`SELECT COUNT(*) as cnt FROM request_logs WHERE outcome='DRY_RUN_BLOCKED' AND created_at > ?`)
      .bind(cutoff24h)
      .first<{ cnt: number }>(),
    c.env.DB.prepare(
      `SELECT COUNT(*) as cnt, ROUND(COALESCE(SUM(credits_used), 0), 6) as credits FROM request_logs WHERE created_at > ?`,
    )
      .bind(cutoff5m)
      .first<{ cnt: number; credits: number }>(),
  ]);

  const velCnt = velRow?.cnt ?? 0;
  const velCredits = velRow?.credits ?? 0;
  const reqPerMin = Math.round((velCnt / 5) * 10) / 10;
  const creditsPerHour = Math.round((fromMicro(velCredits) / 5) * 60 * 10) / 10;

  return c.json({
    total_requests: statsRow?.total ?? 0,
    allowed: statsRow?.allowed ?? 0,
    blocked: statsRow?.blocked ?? 0,
    honeytoken_hits: honeyRow?.cnt ?? 0,
    dry_run_flagged: dryRunRow?.cnt ?? 0,
    credit_pool: Math.round(fromMicro(creditRow?.pool ?? 0) * 100) / 100,
    compromised_keys: compromisedRow?.cnt ?? 0,
    paused_keys: pausedRow?.cnt ?? 0,
    pending_bans: bansRow?.cnt ?? 0,
    req_per_min: reqPerMin,
    credits_per_hour: creditsPerHour,
  });
});

// ─── GET /overview/chart ──────────────────────────────────────────────────────
overviewRouter.get('/chart', async (c) => {
  const raw = c.req.query('range');
  const range = (['24h', '7d', '30d'] as const).includes(raw as '24h' | '7d' | '30d')
    ? (raw as '24h' | '7d' | '30d')
    : '24h';

  const cutoff =
    range === '24h'
      ? Date.now() - 86_400_000
      : range === '7d'
        ? Date.now() - 7 * 86_400_000
        : Date.now() - 30 * 86_400_000;

  const bucketExpr =
    range === '24h'
      ? "strftime('%Y-%m-%dT%H:00', created_at / 1000, 'unixepoch')"
      : "strftime('%Y-%m-%d', created_at / 1000, 'unixepoch')";

  const [reqRows, burnRows] = await Promise.all([
    c.env.DB.prepare(
      `SELECT ${bucketExpr} AS bucket,
              COUNT(*) AS total,
              SUM(CASE WHEN outcome='ALLOWED' THEN 1 ELSE 0 END) AS allowed,
              SUM(CASE WHEN outcome IN ('BLOCKED','ERR_BLOCK') THEN 1 ELSE 0 END) AS blocked
       FROM request_logs WHERE created_at > ?
       GROUP BY bucket ORDER BY bucket ASC`,
    )
      .bind(cutoff)
      .all<{ bucket: string; total: number; allowed: number; blocked: number }>(),
    c.env.DB.prepare(
      `SELECT ${bucketExpr} AS bucket, MIN(balance_after) AS balance
       FROM credit_ledger WHERE created_at > ?
       GROUP BY bucket ORDER BY bucket ASC`,
    )
      .bind(cutoff)
      .all<{ bucket: string; balance: number }>(),
  ]);

  const requests_by_outcome = (reqRows.results ?? []).map((r) => ({
    bucket: r.bucket,
    allowed: r.allowed ?? 0,
    blocked: r.blocked ?? 0,
    total: r.total ?? 0,
  }));

  const block_rate = requests_by_outcome.map((r) => ({
    bucket: r.bucket,
    block_pct: r.total > 0 ? Math.round((r.blocked / r.total) * 1000) / 10 : 0,
  }));

  const credit_burndown = (burnRows.results ?? []).map((r) => ({
    bucket: r.bucket,
    balance: Math.round(fromMicro(r.balance ?? 0) * 100) / 100,
  }));

  return c.json({ range, requests_by_outcome, block_rate, credit_burndown });
});

// ─── GET /overview/triage ─────────────────────────────────────────────────────
overviewRouter.get('/triage', async (c) => {
  const [bansRows, compromisedRows, pausedRows] = await Promise.all([
    c.env.DB.prepare(
      "SELECT domain, block_count, status FROM suggested_bans WHERE status='pending' ORDER BY block_count DESC LIMIT 100",
    ).all<{ domain: string; block_count: number; status: string }>(),
    c.env.DB.prepare(
      "SELECT key_id, user_id, status, detected_at FROM compromised_keys WHERE status='flagged' ORDER BY detected_at DESC LIMIT 100",
    ).all<{ key_id: string; user_id: string; status: string; detected_at: number }>(),
    c.env.DB.prepare(
      "SELECT key_id, user_id, reason, paused_at, status FROM paused_keys WHERE status='active' ORDER BY paused_at DESC LIMIT 100",
    ).all<{ key_id: string; user_id: string; reason: string | null; paused_at: number; status: string }>(),
  ]);

  const suggested_bans = (bansRows.results ?? []).map((r) => {
    const rec = getRecommendation('suggested_ban');
    return {
      id: r.domain,
      type: 'suggested_ban' as TriageType,
      label: `Domain ${r.domain} flagged (${r.block_count} blocks)`,
      recommended_action: rec.action,
      confidence: rec.confidence,
      metadata: { domain: r.domain, block_count: r.block_count },
    };
  });

  // Compromised keys emitted only into honeytoken_hits (RESEARCH open question #2).
  // Rationale: avoids duplicate display; compromised_keys group left empty.
  // KPI "Honeytoken Hits" counts request_logs events; triage consolidates both
  // "Honeytoken Hits" and "Compromised Keys" UI sections into one actionable list.
  const honeytoken_hits = (compromisedRows.results ?? []).map((r) => {
    const rec = getRecommendation('honeytoken');
    return {
      id: r.key_id,
      type: 'honeytoken' as TriageType,
      label: `Key ${r.key_id.slice(0, 8)}... flagged for user ${r.user_id.slice(0, 16)}…`,
      recommended_action: rec.action,
      confidence: rec.confidence,
      metadata: { key_id: r.key_id, user_id: r.user_id, detected_at: r.detected_at },
    };
  });

  const paused_keys = (pausedRows.results ?? []).map((r) => {
    const rec = getRecommendation('paused_key');
    return {
      id: r.key_id,
      type: 'paused_key' as TriageType,
      label: `Key ${r.key_id.slice(0, 8)}... paused for user ${r.user_id.slice(0, 16)}…${r.reason ? ` (${r.reason})` : ''}`,
      recommended_action: rec.action,
      confidence: rec.confidence,
      metadata: { key_id: r.key_id, user_id: r.user_id, reason: r.reason, paused_at: r.paused_at },
    };
  });

  const groups = {
    honeytoken_hits,
    suggested_bans,
    compromised_keys: [] as typeof honeytoken_hits,
    paused_keys,
  };

  const total = honeytoken_hits.length + suggested_bans.length + paused_keys.length;

  return c.json({ total, groups });
});

export default overviewRouter;
