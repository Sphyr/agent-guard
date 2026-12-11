// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import { runLedgerReconciliation } from '../../../jobs/hardening';
import { setSuggestedAllowStatus } from '../../../lib/db/suggested-allows';
import type { McpToolResult } from '../../utils/errors';
import { rekeyHmacEncryption } from '../../../jobs/rekey-hmac';
import { buildKeyring, parseEnvelopeVersion } from '../../../lib/crypto';
import { insertAuditLog } from '../../../lib/db/keys';
import { dispatchSecurityAlert } from '../../../lib/alert';

async function handleReconcileLedger(env: Env): Promise<McpToolResult> {
  const report = await runLedgerReconciliation(env);
  return { content: [{ type: 'text' as const, text: JSON.stringify(report, null, 2) }] };
}


async function handleRekeyHmac(env: Env, ip: string): Promise<McpToolResult> {
  const keyring = buildKeyring(env);
  // Keyring guard: current-version key must be present (keys come from env only).
  // Use has() so the secret bytes are never materialized.
  if (!keyring.keys.has(keyring.currentVersion)) {
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify({
            error: 'Keyring has no current-version key. Ensure HMAC_KEY_V<HMAC_CURRENT_VERSION> is set.',
            code: 'KEYRING_EMPTY',
          }),
        },
      ],
      isError: true,
    };
  }

  const report = await rekeyHmacEncryption(env.DB, keyring);

  // Audit row — from→to version transition in payload
  await insertAuditLog(env, {
    action_type: 'rekey_hmac',
    target_id: 'console_keys+console_webhooks',
    actor: 'admin_mcp',
    ip,
    payload: JSON.stringify({
      report,
      transition: { from: report.from_versions, to: report.to_version },
    }),
  });

  // Await the alert — operator-initiated, off the request hot path, so the ≤5s
  // bounded dispatch completes inline rather than risk being dropped under isolate teardown
  // (matches the cron-job pattern in jobs/hardening.ts). dispatchSecurityAlert self-catches,
  // so a webhook outage can never fail the rekey.
  if (env.ALERT_WEBHOOK_URL) {
    await dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
      event: 'KEY_ROTATION',
      key_id_prefix: 'n/a',
      user_id: 'admin_mcp',
      detail: `rekey_hmac: rekeyed=${report.console_keys.rekeyed + report.console_webhooks.rekeyed}, failed=${report.console_keys.failed + report.console_webhooks.failed}, from=${JSON.stringify(report.from_versions)}, to=${report.to_version}`,
      detected_at: new Date().toISOString(),
      app_name: env.APP_NAME ?? 'sphyr',
    });
  }

  // Return counts only — never key material or plaintext
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({ status: 'REKEY_COMPLETE', ...report, current_version: keyring.currentVersion }),
      },
    ],
  };
}

async function handleRetireHmacVersion(env: Env, ip: string, version: number): Promise<McpToolResult> {
  const keyring = buildKeyring(env);

  // Guard: never retire the current write version
  if (version === keyring.currentVersion) {
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify({
            error: `Version ${version} is the current write version. Rotate to a new version first before retiring v${version}.`,
            code: 'CANNOT_RETIRE_CURRENT_VERSION',
          }),
        },
      ],
      isError: true,
    };
  }

  // Count rows on target version using app-code parse — NOT SQL LIKE with version interpolation.
  // SQL `LIKE 'enc:' || ? || ':%'` would match enc:10:… when target=1 (prefix collision.
  // Instead: SELECT all enc:% rows, then in JS count where parseEnvelopeVersion().version === target.
  // parseEnvelopeVersion returns version=1 for legacy bare enc:<blob> rows, so target=1 correctly
  // includes legacy rows; enc:10: rows parse as version 10 and never count toward target=1.
  let totalCount = 0;

  for (const [table, col] of [
    ['console_keys', 'hmac_secret'],
    ['console_webhooks', 'secret'],
  ] as const) {
    const rows = await env.DB.prepare(`SELECT ${col} AS secret FROM ${table} WHERE ${col} LIKE 'enc:%'`).all<{
      secret: string;
    }>();
    for (const row of rows.results ?? []) {
      try {
        const { version: rowVersion } = parseEnvelopeVersion(row.secret);
        if (rowVersion === version) totalCount++;
      } catch {
        // Malformed envelope — does not count as the target version
      }
    }
  }

  if (totalCount > 0) {
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify({
            error: `${totalCount} row(s) are still encrypted with version ${version}. Run admin_rekey_hmac first, then retry.`,
            code: 'VERSION_STILL_IN_USE',
            count: totalCount,
          }),
        },
      ],
      isError: true,
    };
  }

  // Zero rows on this version — confirm safe to retire with audit row.
  // action_type 'retire_hmac' makes retirement independently queryable from rekey
  // (B2-4 / W-D01); payload.action retained for back-compat with existing consumers.
  await insertAuditLog(env, {
    action_type: 'retire_hmac',
    target_id: `hmac_key_v${version}`,
    actor: 'admin_mcp',
    ip,
    payload: JSON.stringify({ action: 'retirement_confirmed', version, rows_remaining: 0 }),
  });

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: 'VERSION_SAFE_TO_RETIRE',
          version,
          message: `Zero D1 rows remain on version ${version}. NOTE: this count covers console_keys + console_webhooks only — short-lived device-auth KV entries (enc: blobs, TTL up to 900s) are NOT scanned (WR-01). Wait at least 900s after the last login/rotation activity before deleting, or an in-flight device-auth flow on this version will fail. To retire: run wrangler secret delete HMAC_KEY_V${version}. The key will no longer be loadable after deletion.`,
        }),
      },
    ],
  };
}

async function handleUpdateEntropyAllowlist(env: Env, args: { prefixes: string[] }): Promise<McpToolResult> {
  const { prefixes } = args;
  const value = JSON.stringify(prefixes);
  const now = Date.now();
  await Promise.all([
    env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('entropy_allowlist', ?, ?, ?)",
    )
      .bind(value, 'admin_mcp', now)
      .run(),
    env.SESSIONS.put('config:entropy_allowlist', value, { expirationTtl: 300 }),
  ]);
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: 'ALLOWLIST_UPDATED',
          prefixes,
          count: prefixes.length,
          message: `Entropy allowlist updated with ${prefixes.length} entries. Active within 300s.`,
        }),
      },
    ],
  };
}

async function handleResolveEntropySuggestion(
  env: Env,
  args: { domain_hash: string; param_name: string; resolution: 'approved' | 'dismissed' },
): Promise<McpToolResult> {
  const { domain_hash, param_name, resolution } = args;

  // Status-only by design (hash-blind learning, migration 0038): a suggestion never
  // auto-creates a rule. The operator authors the actual per-key allow rule via the
  // entropy-rules admin API.
  const result = await setSuggestedAllowStatus(
    env.DB,
    { domain_hash, field: 'query', param_name },
    resolution,
    'admin_mcp',
  );

  if (!result.success) {
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify({
            error: `No pending suggestion for domain_hash "${domain_hash.slice(0, 16)}…" + param "${param_name}".`,
            code: 'SUGGESTION_NOT_FOUND',
          }),
        },
      ],
      isError: true,
    };
  }

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: 'SUGGESTION_RESOLVED',
          domain_hash,
          param_name,
          resolution,
          message:
            `Suggestion marked ${resolution}. No rule was created — author a per-key allow rule ` +
            'via the entropy-rules admin API if this context should be trusted.',
        }),
      },
    ],
  };
}

export function registerEmergencyTools(server: McpServer, env: Env, ip: string): void {
  server.tool(
    'admin_reconcile_ledger',
    '(Admin Only) Compares credit_balances.balance against the running sum of ' +
      'credit_ledger entries per user. Reports any users whose materialized balance ' +
      'has drifted from the ledger total by more than 0.0001 credits. ' +
      'Read-only — no auto-correction applied.',
    {},
    () => handleReconcileLedger(env),
  );


  server.tool(
    'admin_update_entropy_allowlist',
    '(Admin Only) Replaces the runtime entropy allow-list. Token prefixes matching ' +
      'these patterns are skipped by the entropy scanner. Max 200 entries, each max 64 chars. ' +
      'Changes take effect within 300s (KV cache TTL) or immediately via cache put.',
    {
      prefixes: z
        .array(z.string().max(64))
        .max(200)
        .describe('Array of token prefix strings to allow through the entropy scanner.'),
    },
    ({ prefixes }) => handleUpdateEntropyAllowlist(env, { prefixes }),
  );

  server.tool(
    'admin_rekey_hmac',
    '(Admin Only) Re-encrypts every HMAC secret not already on the current key version ' +
      'across console_keys and console_webhooks. Keys come from env only — no key arguments ' +
      'accepted. Returns counts only: {rekeyed, skipped, failed} per table plus the ' +
      'current_version. Safe to re-run: rows already on the current version are skipped ' +
      '(idempotent). Writes a rekey_hmac audit row with the from→to version transition ' +
      'and fires a KEY_ROTATION alert. Run admin_retire_hmac_version after ' +
      'confirming zero rows remain on the old version.',
    {},
    () => handleRekeyHmac(env, ip),
  );

  server.tool(
    'admin_retire_hmac_version',
    '(Admin Only) Checks whether any secrets remain encrypted with the given key version. ' +
      'Returns VERSION_SAFE_TO_RETIRE (+ wrangler secret delete instructions) if zero rows ' +
      'remain, or VERSION_STILL_IN_USE (with the count) if rows are still on that version. ' +
      'Refuses to retire the current write version. Row count is computed in application code ' +
      'via parseEnvelopeVersion — never via SQL LIKE with version interpolation (collision-free). ' +
      'The tool does NOT delete secrets — it instructs the operator to do so. ' +
      'Writes a retire_hmac audit row (payload.action retirement_confirmed) on success.',
    { version: z.number().int().min(1).describe('Key version number to check for retirement readiness.') },
    ({ version }) => handleRetireHmacVersion(env, ip, version),
  );

  server.tool(
    'admin_resolve_entropy_suggestion',
    '(Admin Only) Resolves a context-keyed entropy suggestion from the hash-blind ' +
      'auto-learn pipeline (status only — never creates a rule). The suggestion is ' +
      'keyed by (domain_hash, param name) and must be pending in suggested_allows. ' +
      'To actually trust the context, author a per-key allow rule via the ' +
      'entropy-rules admin API.',
    {
      domain_hash: z
        .string()
        .regex(/^[0-9a-f]{64}$/)
        .describe('The salted destination hash from the suggestion (64-char lowercase hex).'),
      param_name: z.string().min(1).max(128).describe('The query param name from the suggestion.'),
      resolution: z.enum(['approved', 'dismissed']).describe("Mark as 'approved' (handled) or 'dismissed'."),
    },
    ({ domain_hash, param_name, resolution }) =>
      handleResolveEntropySuggestion(env, { domain_hash, param_name, resolution }),
  );
}
