// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import { saltedHash } from '../../../lib/crypto';
import { fromMicro } from '../../../lib/db/credits';
import { makeErr, type McpToolResult } from '../../utils/errors';

/** Maps a raw rationale string to a human-readable support description. */
function decodeRationale(r: string): string {
  if (r.startsWith('hmac_invalid')) {
    return 'HMAC failure — headers not signed correctly (possible SDK version mismatch or wrong HMAC_SECRET)';
  }
  if (r.startsWith('sess_ip_mismatch')) {
    return 'IP address mismatch — caller IP changed mid-session (VPN, NAT rotation, or mobile data switch)';
  }
  if (r.startsWith('entropy_violation')) {
    const field = r.match(/field=([^,]+)/)?.[1] ?? 'unknown';
    const bits = r.match(/bits=([^,\s]+)/)?.[1] ?? '?';
    return `High-entropy payload in field '${field}' (${bits} bits) — possible secret or base64 blob in request body`;
  }
  if (r.startsWith('honeytoken_triggered')) {
    return 'Honeytoken triggered — key used against the decoy domain. Key is likely compromised or leaked.';
  }
  if (r.startsWith('rate_limit')) {
    const actual = r.match(/actual=(\d+)/)?.[1] ?? '?';
    const max = r.match(/actual=\d+\/(\d+)/)?.[1] ?? '?';
    return `Rate limit exceeded — ${actual}/${max} req/s`;
  }
  if (r.startsWith('insufficient_credits')) {
    const bal = r.match(/bal=([^,]+)/)?.[1] ?? '?';
    return `Insufficient credits — balance at $${bal}`;
  }
  if (r === 'key_paused') return 'Key is manually paused via emergency_stop';
  if (r === 'global_pause') return 'System-wide kill switch is active';
  if (r.startsWith('domain_banned')) return 'Target domain is hard-banned';
  if (r.startsWith('ssrf_hostname_match')) return 'SSRF attempt — private/internal hostname in target URL';
  if (r.startsWith('ssrf_dns_pinned')) return 'SSRF via DNS — target resolved to a private IP';
  if (r.startsWith('dns_failed')) return `DNS resolution failure — ${r.replace('dns_failed:', '')}`;
  if (r.startsWith('fetch_error')) return `Upstream HTTP error — ${r.replace('fetch_error:', '')}`;
  if (r === 'insecure_protocol') return 'HTTP used instead of HTTPS';
  if (r.startsWith('header_')) return 'Malformed or malicious request headers detected';
  if (r.startsWith('redirect_blocked')) return 'Redirect to a disallowed destination';
  if (r.startsWith('credit_db_error')) return 'Credit deduction DB error (transient — safe to retry)';
  return r;
}

/**
 * Resolves missing key_id or user_id by cross-referencing paused_keys and request_logs.
 * Sequential: each result may feed the parallel queries in fetchCustomerData.
 */
async function resolveIdentifiers(
  env: Env,
  key_id: string | undefined,
  user_id: string | undefined,
): Promise<{ resolvedKeyId: string | null; resolvedUserId: string | null }> {
  let resolvedKeyId: string | null = key_id ?? null;
  let resolvedUserId: string | null = user_id ?? null;

  if (key_id && !user_id) {
    const pk = await env.DB.prepare('SELECT user_id FROM paused_keys WHERE key_id = ?')
      .bind(key_id)
      .first<{ user_id: string | null }>();
    if (pk?.user_id) {
      resolvedUserId = pk.user_id;
    } else {
      // request_logs.user_id is dual-write (raw + hash); use console_keys for
      // canonical raw user_id lookup by key_id.
      const ck = await env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
        .bind(key_id)
        .first<{ user_id: string }>();
      resolvedUserId = ck?.user_id ?? null;
    }
  }

  if (user_id && !key_id) {
    const pk = await env.DB.prepare(
      "SELECT key_id FROM paused_keys WHERE user_id = ? AND status = 'active' ORDER BY paused_at DESC LIMIT 1",
    )
      .bind(user_id)
      .first<{ key_id: string }>();
    if (pk?.key_id) {
      resolvedKeyId = pk.key_id;
    } else {
      // console_keys retains raw user_id as canonical FK — use it to resolve key_id.
      // request_logs.user_id is not reliable for user→key resolution after the schema migration.
      const ck = await env.DB.prepare(
        'SELECT key_id FROM console_keys WHERE user_id = ? ORDER BY created_at DESC LIMIT 1',
      )
        .bind(user_id)
        .first<{ key_id: string }>();
      resolvedKeyId = ck?.key_id ?? null;
    }
  }

  return { resolvedKeyId, resolvedUserId };
}

/** Runs all five parallel D1 queries for customer context data. */
async function fetchCustomerData(env: Env, resolvedKeyId: string | null, resolvedUserId: string | null) {
  const cutoff24h = Date.now() - 86_400_000;

  // user_id_hash is now the sole identifier for request_logs.
  // All rows have user_id_hash populated after the write-side cleanup in the prior plan.
  const resolvedUserIdHash = resolvedUserId ? await saltedHash(resolvedUserId, env.LOG_SALT, 'user_id') : null;

  return Promise.all([
    resolvedUserId
      ? env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
          .bind(resolvedUserId)
          .first<{ balance: number }>()
      : Promise.resolve(null),

    resolvedKeyId
      ? env.DB.prepare(
          `SELECT COUNT(*) as total,
                  SUM(CASE WHEN outcome NOT IN ('ALLOWED', 'DRY_RUN_BLOCKED') THEN 1 ELSE 0 END) as blocked,
                  ROUND(SUM(credits_used), 6) as credits_burned
                FROM request_logs WHERE key_id = ? AND created_at > ?`,
        )
          .bind(resolvedKeyId, cutoff24h)
          .first<{ total: number; blocked: number | null; credits_burned: number | null }>()
      : env.DB.prepare(
          `SELECT COUNT(*) as total,
                  SUM(CASE WHEN outcome NOT IN ('ALLOWED', 'DRY_RUN_BLOCKED') THEN 1 ELSE 0 END) as blocked,
                  ROUND(SUM(credits_used), 6) as credits_burned
                FROM request_logs WHERE user_id_hash = ? AND created_at > ?`,
        )
          .bind(resolvedUserIdHash!, cutoff24h)
          .first<{ total: number; blocked: number | null; credits_burned: number | null }>(),

    resolvedKeyId
      ? env.DB.prepare(
          `SELECT outcome, rationale, created_at FROM request_logs
               WHERE key_id = ? AND outcome NOT IN ('ALLOWED', 'DRY_RUN_BLOCKED')
               ORDER BY created_at DESC LIMIT 10`,
        )
          .bind(resolvedKeyId)
          .all<{ outcome: string; rationale: string | null; created_at: number }>()
      : env.DB.prepare(
          `SELECT outcome, rationale, created_at FROM request_logs
               WHERE user_id_hash = ? AND outcome NOT IN ('ALLOWED', 'DRY_RUN_BLOCKED')
               ORDER BY created_at DESC LIMIT 10`,
        )
          .bind(resolvedUserIdHash!)
          .all<{ outcome: string; rationale: string | null; created_at: number }>(),

    resolvedKeyId
      ? env.DB.prepare(
          "SELECT reason, paused_at, paused_by, status FROM paused_keys WHERE key_id = ? AND status IN ('active', 'revoked')",
        )
          .bind(resolvedKeyId)
          .first<{ reason: string | null; paused_at: number; paused_by: string; status: string }>()
      : Promise.resolve(null),

    resolvedKeyId
      ? env.DB.prepare(
          "SELECT status, detected_at FROM compromised_keys WHERE key_id = ? AND status IN ('flagged', 'revoked')",
        )
          .bind(resolvedKeyId)
          .first<{ status: string; detected_at: number }>()
      : Promise.resolve(null),
  ]);
}

async function handleGetCustomerContext(env: Env, args: { key_id?: string; user_id?: string }): Promise<McpToolResult> {
  const { key_id, user_id } = args;
  if (!key_id && !user_id) {
    return makeErr('MISSING_IDENTIFIER', 'Provide at least one of key_id or user_id.');
  }

  const { resolvedKeyId, resolvedUserId } = await resolveIdentifiers(env, key_id, user_id);
  const [creditRow, statsRow, recentViolations, pausedRow, compromisedRow] = await fetchCustomerData(
    env,
    resolvedKeyId,
    resolvedUserId,
  );

  const isCompromised = compromisedRow !== null;
  const isPaused = pausedRow !== null;
  let keyStatus: string;
  if (isCompromised) {
    keyStatus =
      compromisedRow!.status === 'revoked' ? 'Revoked (Honeytoken)' : 'Compromised (Honeytoken — Pending Review)';
  } else if (isPaused) {
    keyStatus = 'Paused';
  } else {
    keyStatus = 'Active';
  }

  const rawViolations = (recentViolations.results ?? []).map((r) => r.rationale ?? 'unknown');
  const decodedViolations = rawViolations.map(decodeRationale);
  const tally = new Map<string, number>();
  for (const v of decodedViolations) tally.set(v, (tally.get(v) ?? 0) + 1);
  const primaryBlocker = [...tally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;

  const creditsBurned24h = fromMicro(statsRow?.credits_burned ?? 0);
  const burnRatePerHour = Math.round((creditsBurned24h / 24) * 10000) / 10000;

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(
          {
            key_prefix: resolvedKeyId ? `${resolvedKeyId.slice(0, 16)}…` : null,
            user_id_prefix: resolvedUserId ? `${resolvedUserId.slice(0, 16)}…` : null,
            status: keyStatus,
            primary_blocker: primaryBlocker,
            credits_remaining: creditRow != null ? fromMicro(creditRow.balance) : null,
            burn_rate_24h_credits: creditsBurned24h,
            burn_rate_per_hour: burnRatePerHour,
            requests_24h: statsRow?.total ?? 0,
            non_allowed_24h: statsRow?.blocked ?? 0,
            recent_violations: decodedViolations.slice(0, 5),
            paused_reason: pausedRow?.reason ?? null,
            paused_at: pausedRow?.paused_at ? new Date(pausedRow.paused_at).toISOString() : null,
            compromised_since: compromisedRow?.detected_at ? new Date(compromisedRow.detected_at).toISOString() : null,
            _internal: {
              resolved_key_id: resolvedKeyId ? `${resolvedKeyId.slice(0, 16)}…` : null,
              resolved_user_id: resolvedUserId ? `${resolvedUserId.slice(0, 16)}…` : null,
              is_paused: isPaused,
              is_compromised: isCompromised,
              raw_violations: rawViolations,
            },
          },
          null,
          2,
        ),
      },
    ],
  };
}

export function registerMonitoringTools(server: McpServer, env: Env): void {
  server.tool(
    'admin_stats',
    '(Admin Only) Returns a system-wide 24-hour summary: total requests, ' +
      'BLOCKED vs ALLOWED breakdown, and total credits consumed. ' +
      'Covers all keys and users — not scoped to a single caller. ' +
      'Optional product filter (default: all products).',
    {
      product: z.string().max(32).optional().describe('Filter by product (e.g. "gateway"). Omit for all products.'),
    },
    async ({ product }) => {
      const cutoff = Date.now() - 86_400_000;
      const whereClause = product ? 'WHERE created_at > ? AND product = ?' : 'WHERE created_at > ?';
      const binds = product ? [cutoff, product] : [cutoff];
      const row = await env.DB.prepare(
        `SELECT COUNT(*) as total,
                SUM(CASE WHEN outcome = 'BLOCKED' OR outcome = 'ERR_BLOCK' THEN 1 ELSE 0 END) as blocked,
                SUM(CASE WHEN outcome = 'ALLOWED' THEN 1 ELSE 0 END) as allowed,
                SUM(CASE WHEN outcome = 'DRY_RUN_BLOCKED' THEN 1 ELSE 0 END) as dry_run_flagged,
                ROUND(SUM(credits_used), 6) as total_credits
              FROM request_logs ${whereClause}`,
      )
        .bind(...binds)
        .first<{
          total: number;
          blocked: number | null;
          allowed: number | null;
          dry_run_flagged: number | null;
          total_credits: number | null;
        }>();

      const total = row?.total ?? 0;
      const blocked = row?.blocked ?? 0;
      const dry_run_flagged = row?.dry_run_flagged ?? 0;
      const allowed = (row?.allowed ?? 0) + dry_run_flagged;
      const total_credits = fromMicro(row?.total_credits ?? 0);
      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              window: '24h',
              ...(product ? { product } : {}),
              total_requests: total,
              blocked,
              allowed,
              dry_run_flagged,
              blocked_pct: total > 0 ? Math.round((blocked / total) * 100) : 0,
              allowed_pct: total > 0 ? Math.round((allowed / total) * 100) : 0,
              total_credits,
            }),
          },
        ],
      };
    },
  );

  server.tool(
    'admin_get_customer_context',
    '(Admin Only) Returns a human-readable customer intelligence summary for a support ' +
      'investigation. Aggregates key status, paused/compromised state, credit balance, ' +
      '24-hour burn rate, and recent block history with decoded rationale. ' +
      'Use this as the first step before calling admin_recommend_action.',
    {
      key_id: z
        .string()
        .min(1)
        .max(256)
        .optional()
        .describe('key_id to look up. At least one of key_id or user_id is required.'),
      user_id: z
        .string()
        .min(1)
        .max(256)
        .optional()
        .describe('User/owner ID to look up. At least one of key_id or user_id is required.'),
    },
    ({ key_id, user_id }) => handleGetCustomerContext(env, { key_id, user_id }),
  );
}
