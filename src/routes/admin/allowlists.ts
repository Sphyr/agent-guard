// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env, SessionData } from '../../types';
import { errorResponse } from '../../lib/errors';
import { setSuggestedAllowStatus } from '../../lib/db/suggested-allows';
import { parseCIDR, expandIpv6 } from '../../lib/ip-allowlist';
import { buildAuditInsert, updateKeyFlags, listKnownKeyIds } from '../../lib/db/keys';
import { getClientIp } from '../../lib/client-ip';
import { sha256 } from '../../lib/crypto';
import { BUILTIN_ALLOW_RULES, canonicalizeOperatorAllowRules, parseOperatorAllowRules } from '../../lib/allow-rules';
import { bustAllSessionsForKey } from '../../mcp/tools/admin/shared';

const allowlistsRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

// ─── Allowlists: Entropy ──────────────────────────────────────────────────────

allowlistsRouter.get('/entropy', async (c) => {
  const row = await c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'entropy_allowlist'").first<{
    value: string;
  }>();
  let prefixes: string[] = [];
  try {
    prefixes = JSON.parse(row?.value ?? '[]') as string[];
  } catch {
    // Corrupt config — return empty list rather than crashing
    prefixes = [];
  }
  return c.json({ prefixes });
});

allowlistsRouter.put('/entropy', async (c) => {
  let body: { prefixes?: unknown };
  try {
    body = await c.req.json<{ prefixes?: unknown }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  if (!Array.isArray(body.prefixes)) return c.json(errorResponse('INVALID_INPUT', 'prefixes must be an array'), 400);
  const invalid = body.prefixes.find((p) => typeof p !== 'string' || p.length > 64 || p.length === 0);
  if (invalid !== undefined)
    return c.json(errorResponse('INVALID_INPUT', 'each prefix must be a non-empty string of max 64 characters'), 400);
  if (body.prefixes.length > 200)
    return c.json(errorResponse('INVALID_INPUT', 'prefixes array exceeds maximum of 200 entries'), 400);
  const value = JSON.stringify(body.prefixes);
  const now = Date.now();
  await Promise.all([
    c.env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('entropy_allowlist', ?, ?, ?)",
    )
      .bind(value, 'admin_api', now)
      .run(),
    c.env.SESSIONS.put('config:entropy_allowlist', value, { expirationTtl: 300 }),
  ]);
  return c.json({ ok: true, count: body.prefixes.length });
});

// ─── Allowlists: Entropy allow rules (per-key, context-scoped) ────────────────

interface EntropyRulesBody {
  /** Canonical JSON for entropy_allow_rules, null = clear; absent = leave untouched. */
  rules_json?: string | null;
  /** Absent = leave untouched. */
  builtin_rules_enabled?: boolean;
}

/**
 * Validates a PUT/apply-all request body. Returns the patch to apply, or an error
 * string for a 400. At least one of `rules` / `builtin_rules_enabled` is required.
 */
function parseEntropyRulesBody(body: Record<string, unknown>): EntropyRulesBody | { error: string } {
  const out: EntropyRulesBody = {};
  if (body['rules'] !== undefined) {
    const result = canonicalizeOperatorAllowRules(body['rules']);
    if (!result.ok) return { error: result.error };
    out.rules_json = result.json;
  }
  if (body['builtin_rules_enabled'] !== undefined) {
    if (typeof body['builtin_rules_enabled'] !== 'boolean') return { error: 'builtin_rules_enabled must be a boolean' };
    out.builtin_rules_enabled = body['builtin_rules_enabled'];
  }
  if (out.rules_json === undefined && out.builtin_rules_enabled === undefined)
    return { error: 'provide rules and/or builtin_rules_enabled' };
  return out;
}

/** Session patch matching the audit_sess compaction convention (omit defaults). */
function sessionEntropyMutator(patch: EntropyRulesBody): (session: SessionData) => void {
  return (session) => {
    if (patch.rules_json !== undefined) session.entropy_allow_rules = patch.rules_json ?? undefined;
    if (patch.builtin_rules_enabled !== undefined)
      session.entropy_builtin_rules_enabled = patch.builtin_rules_enabled ? undefined : false;
  };
}

allowlistsRouter.get('/entropy-rules', async (c) => {
  const builtins = BUILTIN_ALLOW_RULES.map((r) => ({
    hostSuffix: r.hostSuffix,
    field: r.field,
    name: r.name,
    requiredSiblings: r.requiredSiblings,
    valueShape: r.valueShape?.source ?? null,
  }));
  const rows = await c.env.DB.prepare(
    `SELECT k.key_id, kf.entropy_allow_rules, kf.entropy_builtin_rules_enabled
     FROM (SELECT key_id FROM console_keys WHERE revoked_at IS NULL
           UNION SELECT key_id FROM key_flags) k
     LEFT JOIN key_flags kf ON kf.key_id = k.key_id
     ORDER BY k.key_id ASC`,
  ).all<{ key_id: string; entropy_allow_rules: string | null; entropy_builtin_rules_enabled: number | null }>();
  const keys = (rows.results ?? []).map((r) => ({
    key_id: r.key_id,
    builtin_rules_enabled: (r.entropy_builtin_rules_enabled ?? 1) !== 0,
    // Read through the fail-safe parser so a corrupt stored value renders as [] here too.
    rules: parseOperatorAllowRules(r.entropy_allow_rules).map((rule) => ({
      hostSuffix: rule.hostSuffix,
      name: rule.name,
      ...(rule.requiredSiblings.length > 0 ? { requiredSiblings: rule.requiredSiblings } : {}),
    })),
  }));
  return c.json({ builtins, keys });
});

allowlistsRouter.put('/entropy-rules/:key_id', async (c) => {
  const keyId = c.req.param('key_id');
  if (!keyId || keyId.length > 256)
    return c.json(errorResponse('INVALID_INPUT', 'key_id is required and must be ≤256 characters'), 400);
  let body: Record<string, unknown>;
  try {
    body = await c.req.json<Record<string, unknown>>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  const patch = parseEntropyRulesBody(body);
  if ('error' in patch) return c.json(errorResponse('INVALID_INPUT', patch.error), 400);

  const updatedBy = await sha256(c.get('sessionToken') ?? '');
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'update_flags',
    target_id: keyId,
    actor: updatedBy,
    ip: getClientIp(c),
    payload: JSON.stringify({
      entropy_allow_rules: patch.rules_json,
      builtin_rules_enabled: patch.builtin_rules_enabled,
    }),
  });
  const updateStmt = await updateKeyFlags(
    c.env.DB,
    keyId,
    { entropy_allow_rules: patch.rules_json, entropy_builtin_rules_enabled: patch.builtin_rules_enabled },
    updatedBy,
  );
  if (!updateStmt) return c.json({ ok: true });
  await c.env.DB.batch([updateStmt, auditStmt]);
  // Patch live sessions so the rule change applies without a re-handshake.
  // Non-fatal: KV outage must NOT roll back the committed D1 write.
  await bustAllSessionsForKey(
    c.env,
    keyId,
    sessionEntropyMutator(patch),
    'admin/allowlists.entropy_rules_sess_bust_failed',
  ).catch(() => {});
  return c.json({ ok: true });
});

allowlistsRouter.post('/entropy-rules/apply-all', async (c) => {
  let body: Record<string, unknown>;
  try {
    body = await c.req.json<Record<string, unknown>>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  const patch = parseEntropyRulesBody(body);
  if ('error' in patch) return c.json(errorResponse('INVALID_INPUT', patch.error), 400);

  const updatedBy = await sha256(c.get('sessionToken') ?? '');
  const keyIds = await listKnownKeyIds(c.env.DB);
  if (keyIds.length === 0) return c.json({ ok: true, applied: 0 });

  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'update_flags',
    target_id: 'all_keys',
    actor: updatedBy,
    ip: getClientIp(c),
    payload: JSON.stringify({
      entropy_allow_rules: patch.rules_json,
      builtin_rules_enabled: patch.builtin_rules_enabled,
      key_count: keyIds.length,
    }),
  });
  const stmts: D1PreparedStatement[] = [];
  for (const kid of keyIds) {
    const stmt = await updateKeyFlags(
      c.env.DB,
      kid,
      { entropy_allow_rules: patch.rules_json, entropy_builtin_rules_enabled: patch.builtin_rules_enabled },
      updatedBy,
    );
    if (stmt) stmts.push(stmt);
  }
  await c.env.DB.batch([...stmts, auditStmt]);
  const mutate = sessionEntropyMutator(patch);
  for (const kid of keyIds) {
    // Non-fatal per key: KV outage must NOT roll back the committed D1 writes.
    await bustAllSessionsForKey(c.env, kid, mutate, 'admin/allowlists.entropy_rules_sess_bust_failed').catch(() => {});
  }
  return c.json({ ok: true, applied: keyIds.length });
});

// ─── Allowlists: Suggested (context-keyed, hash-blind — migration 0038) ──────
//
// Suggestions are clustered by (domain_hash, field, param name) and are ADVISORY
// ONLY: resolving one never creates a rule. The operator recognizes the context
// from the param name + their own traffic and authors the actual per-key rule
// in the entropy-rules section. No cleartext destination is stored or returned.

allowlistsRouter.get('/suggested', async (c) => {
  const rows = await c.env.DB.prepare(
    `SELECT domain_hash, field, param_name, hit_count, distinct_keys, block_rate, risk_avg, first_seen, last_seen
     FROM suggested_allows WHERE status = 'pending' ORDER BY hit_count DESC`,
  ).all();
  return c.json({ suggestions: rows.results ?? [] });
});

allowlistsRouter.post('/suggested/resolve', async (c) => {
  let body: { domain_hash?: unknown; field?: unknown; param_name?: unknown; resolution?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  if (typeof body.domain_hash !== 'string' || !/^[0-9a-f]{64}$/.test(body.domain_hash))
    return c.json(errorResponse('INVALID_INPUT', 'domain_hash must be a 64-char lowercase hex hash'), 400);
  if (typeof body.param_name !== 'string' || body.param_name.length === 0 || body.param_name.length > 128)
    return c.json(errorResponse('INVALID_INPUT', 'param_name is required and must be ≤128 characters'), 400);
  const field = body.field === undefined ? 'query' : body.field;
  if (typeof field !== 'string' || field.length > 32)
    return c.json(errorResponse('INVALID_INPUT', 'field must be a string of ≤32 characters'), 400);
  if (body.resolution !== 'approved' && body.resolution !== 'dismissed')
    return c.json(errorResponse('INVALID_INPUT', "resolution must be 'approved' or 'dismissed'"), 400);

  const result = await setSuggestedAllowStatus(
    c.env.DB,
    { domain_hash: body.domain_hash, field, param_name: body.param_name },
    body.resolution,
    'admin_api',
  );
  if (!result.success)
    return c.json(errorResponse('CONFLICT', 'Item is not in a state that allows this transition'), 409);
  return c.json({ ok: true });
});

// ─── Allowlists: IP ───────────────────────────────────────────────────────────

allowlistsRouter.get('/ip', async (c) => {
  const row = await c.env.DB.prepare("SELECT value FROM system_config WHERE key = 'admin_allowed_ips'").first<{
    value: string;
  }>();
  const raw = row?.value ?? '';
  const cidrs = raw
    ? raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .join('\n')
    : '';
  return c.json({ cidrs });
});

allowlistsRouter.put('/ip', async (c) => {
  let body: { cidrs?: unknown };
  try {
    body = await c.req.json<{ cidrs?: unknown }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Request body must be valid JSON'), 400);
  }
  if (typeof body.cidrs !== 'string') {
    return c.json(errorResponse('INVALID_INPUT', 'cidrs must be a string'), 400);
  }
  const lines = body.cidrs
    .split(/[\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  // Validate each entry. parseCIDR is IPv4-only.
  // IPv6 entries (containing ':') are now structurally validated via expandIpv6:
  //   1. Strip optional /prefix to get the bare host address.
  //   2. Pass the host to expandIpv6() — returns null for malformed IPv6 addresses.
  //   3. If a /prefix exists, parse as integer and reject if NaN, < 0, or > 128.
  // IPv4 entries (containing '.') fall through to parseCIDR for validation.
  const invalidEntries = lines.filter((entry) => {
    if (entry.includes(':')) {
      // IPv6 entry — validate structurally
      const slashIdx = entry.indexOf('/');
      const host = slashIdx !== -1 ? entry.slice(0, slashIdx) : entry;
      // Pre-filter: three or more consecutive colons (e.g. ':::') are never valid IPv6.
      // expandIpv6 incorrectly accepts ':::' by treating it as '::' due to split('::') quirk.
      if (host.includes(':::')) return true; // triple-colon — reject
      // Fail-closed : any IPv6 form that expandIpv6 cannot canonicalize is rejected,
      // including IPv4-embedded literals (e.g. 2001:db8::192.0.2.1). Use pure IPv4 CIDR for IPv4.
      if (expandIpv6(host) === null) return true; // malformed host — reject
      if (slashIdx !== -1) {
        const prefixStr = entry.slice(slashIdx + 1);
        const prefix = parseInt(prefixStr, 10);
        if (isNaN(prefix) || prefix < 1 || prefix > 128) return true; // out-of-range or /0 prefix — reject (/0 matches all, defeats allowlist)
      }
      return false; // valid IPv6 (with or without prefix)
    }
    if (entry.includes('.')) return parseCIDR(entry) === null; // IPv4 — validate with parseCIDR
    return parseCIDR(entry) === null; // garbage — reject
  });
  if (invalidEntries.length > 0) {
    return c.json(errorResponse('INVALID_INPUT', `Invalid CIDR entries: ${invalidEntries.join(', ')}`), 400);
  }

  const stored = lines.join(',');
  const now = Date.now();

  // build audit statement before D1 write (must await — D1 batch takes statements, not Promises)
  const ip = getClientIp(c);
  const actor = await sha256(c.get('sessionToken') ?? '');
  const auditStmt = await buildAuditInsert(c.env.DB, {
    action_type: 'update_system_config',
    target_id: 'admin_allowed_ips',
    actor,
    ip,
    payload: JSON.stringify({ key: 'admin_allowed_ips', cidrs: lines }),
  });

  // batch D1 write + audit in a single atomic operation
  await c.env.DB.batch([
    c.env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', ?, ?, ?)",
    ).bind(stored, 'admin_api', now),
    auditStmt,
  ]);

  // update KV cache immediately after D1 write (mirrors GET handler 60s TTL)
  await c.env.SESSIONS.put('config:admin_allowed_ips', stored, { expirationTtl: 60 });

  return c.json({ ok: true });
});

export default allowlistsRouter;
