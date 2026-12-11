// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * AI-admin error-intelligence MCP tools (Plan 145-04, Wave 4a — VIEWS).
 *
 * Exposes `list_error_issues` and `get_error_issue` as ADMIN-ONLY MCP tools.
 * They are registered exclusively via registerAdminSuiteTools (createAdminMcpServer
 * → /admin/mcp) and are therefore invisible on the public /mcp endpoint — the
 * route-level admin gate is the auth boundary.
 *
 * HARD EI-07 Agentjacking neutralization: every object returned to the
 * agent is built by an EXPLICIT field-pick from the controlled allowlist
 * {fingerprint, error_code, normalized_route, worker, count, first_seen,
 *  last_seen, status, sample_request_id}. The raw DB row is NEVER spread, and no
 * message/stack/rationale/detail/description/err_text key can ever appear — there
 * is no free-text key for a markdown/instruction payload to ride in on. (The
 * error_issues table itself has no free-text column by construction, Plan 01, so
 * this is defense-in-depth on top of that structural closure.)
 *
 * EI-09 audit-on-read: every tool read writes an admin_audit_log row
 * with action_type 'read_error_issues' BEFORE the read (matches the
 * audit-on-action ordering in emergency.ts).
 */

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import type { McpToolResult } from '../../utils/errors';
import { insertAuditLog } from '../../../lib/db/keys';
import { listErrorIssues, getErrorIssue, type ErrorIssueRow } from '../../../lib/db/error-intel';

/**
 * Project an error_issues row onto the controlled output allowlist.
 *
 * This is the HARD EI-07 gate in code: build the output object by EXPLICITLY
 * naming each allowed field. Never `...row`. Adding a free-text column to
 * ErrorIssueRow in the future cannot leak it here because it is not named below.
 */
function toStructuredOutput(row: ErrorIssueRow): {
  fingerprint: string;
  error_code: string;
  normalized_route: string;
  worker: 'api' | 'admin';
  count: number;
  first_seen: string;
  last_seen: string;
  status: 'open' | 'ignored' | 'resolved';
  sample_request_id: string | null;
} {
  return {
    fingerprint: row.fingerprint, // 64-char hex
    error_code: row.error_code, // ERR enum value or 'UNHANDLED_ERROR'
    normalized_route: row.normalized_route, // matched route pattern — no raw URL, no credentials
    worker: row.worker, // 'api' | 'admin'
    count: row.count, // integer
    first_seen: new Date(row.first_seen).toISOString(), // ISO 8601
    last_seen: new Date(row.last_seen).toISOString(), // ISO 8601
    status: row.status, // 'open' | 'ignored' | 'resolved'
    sample_request_id: row.sample_request_id, // server-minted id, not PII
    // PROHIBITED (never named): message, stack, rationale, detail, description, err_text
  };
}

async function auditRead(env: Env, payload: Record<string, unknown>): Promise<void> {
  await insertAuditLog(env, {
    action_type: 'read_error_issues',
    target_id: 'error_issues',
    actor: 'admin_mcp',
    ip: null, // MCP tool handlers do not receive a client IP
    payload: JSON.stringify(payload),
  });
}

async function handleListErrorIssues(
  env: Env,
  args: { status?: 'open' | 'ignored' | 'resolved'; limit?: number; sort?: 'frequency' | 'recency' },
): Promise<McpToolResult> {
  const status = args.status ?? 'open';
  const limit = args.limit ?? 50;
  const sort = args.sort;

  await auditRead(env, { tool: 'list_error_issues', status, limit, sort });

  const rows = await listErrorIssues(env.DB, { status, limit, sort });
  const structured = rows.map(toStructuredOutput);
  return { content: [{ type: 'text' as const, text: JSON.stringify(structured) }] };
}

async function handleGetErrorIssue(env: Env, args: { fingerprint: string }): Promise<McpToolResult> {
  await auditRead(env, { tool: 'get_error_issue', fingerprint: args.fingerprint });

  const row = await getErrorIssue(env.DB, args.fingerprint);
  if (!row) {
    return {
      content: [{ type: 'text' as const, text: JSON.stringify({ error: 'Issue not found', code: 'NOT_FOUND' }) }],
      isError: true,
    };
  }
  return { content: [{ type: 'text' as const, text: JSON.stringify(toStructuredOutput(row)) }] };
}

export function registerErrorIntelTools(server: McpServer, env: Env): void {
  server.tool(
    'list_error_issues',
    '(Admin Only) Lists fingerprint-grouped error issues from the platform error-intelligence ' +
      'store. Returns STRUCTURED FIELDS ONLY — {fingerprint, error_code, normalized_route, worker, ' +
      'count, first_seen, last_seen, status, sample_request_id}. No error message, stack, or any ' +
      'free-text is ever returned (Agentjacking-safe by construction). Each call is audit-logged ' +
      '(read_error_issues). Filter by status and order by frequency or recency.',
    {
      status: z.enum(['open', 'ignored', 'resolved']).optional(),
      limit: z.number().int().min(1).max(200).optional(),
      sort: z.enum(['frequency', 'recency']).optional(),
    },
    (args) => handleListErrorIssues(env, args),
  );

  server.tool(
    'get_error_issue',
    '(Admin Only) Fetches a single fingerprint-grouped error issue by its 64-char fingerprint. ' +
      'Returns STRUCTURED FIELDS ONLY (same controlled allowlist as list_error_issues) — never any ' +
      'error message, stack, or free-text. The read is audit-logged (read_error_issues).',
    { fingerprint: z.string().length(64) },
    (args) => handleGetErrorIssue(env, args),
  );
}
