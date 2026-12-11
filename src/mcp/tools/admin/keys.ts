// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import { orchestrateKeyResume, verifyKeyNotCompromised } from '../../../lib/admin';
import { getKeyFlags, setKeyDryRun, setKeyResponseLimit, updateKeyFlags } from '../../../lib/db/keys';
import { parseDestinationAllowlist } from '../../../lib/destination-allowlist';
import { childWiderThanAncestors, loadAncestors, KEY_LINEAGE_MAX_DEPTH } from '../../../lib/key-lineage';
import { getCancellation, listCancellations } from '../../../lib/cancellation';
import { SKILL_LABEL_MAX, isValidSkillLabel } from '../../../lib/skill-label';
import { ERR, makeErr, type McpToolResult } from '../../utils/errors';
import { bustAllSessionsForKey, dropAllSessionsForKey } from './shared';

async function handleListPaused(env: Env): Promise<McpToolResult> {
  const { results: pausedRows } = await env.DB.prepare(
    "SELECT key_id, reason, paused_at FROM paused_keys WHERE status = 'active'",
  ).all<{ key_id: string; reason: string | null; paused_at: number }>();

  const { results: compromisedRows } = await env.DB.prepare(
    `SELECT key_id, status, detected_at FROM compromised_keys WHERE status IN ('flagged', 'revoked')`,
  ).all<{ key_id: string; status: string; detected_at: number }>();

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          paused_keys: pausedRows ?? [],
          compromised_keys: compromisedRows ?? [],
          totals: {
            paused: (pausedRows ?? []).length,
            compromised: (compromisedRows ?? []).length,
          },
        }),
      },
    ],
  };
}

async function handleResumeKey(env: Env, args: { target_key_id: string }): Promise<McpToolResult> {
  const { target_key_id } = args;

  const existing = await env.DB.prepare("SELECT 1 FROM paused_keys WHERE key_id = ? AND status = 'active'")
    .bind(target_key_id)
    .first();

  if (!existing) {
    return makeErr(
      'KEY_NOT_FOUND',
      `key_id '${target_key_id}' was not found in paused_keys. ` +
        'It may already be active or was never paused via emergency_stop.',
    );
  }

  try {
    await verifyKeyNotCompromised(env.DB, target_key_id);
  } catch {
    return makeErr(
      'COMPROMISED_KEY_BLOCKED',
      'This key is flagged as COMPROMISED (honeytoken detection). ' +
        'It cannot be resumed via this tool. A human must review and clear it ' +
        'through the /admin dashboard.',
    );
  }

  const result = await orchestrateKeyResume(env, target_key_id);

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: 'KEY_RESUMED',
          key_id: target_key_id,
          rl_keys_cleared: result.rl_keys_cleared,
          resumed_at: result.resumed_at,
          message:
            'Key removed from D1 pause table and rate-limit counters cleared. Agent can resume normal operation.',
        }),
      },
    ],
  };
}

async function handleSetDryRun(env: Env, args: { target_key_id: string; enabled: boolean }): Promise<McpToolResult> {
  const { target_key_id, enabled } = args;
  await setKeyDryRun(env.DB, target_key_id, enabled, 'admin_mcp');
  const sessBust = await bustAllSessionsForKey(
    env,
    target_key_id,
    (session) => {
      if (enabled) {
        session.dry_run = true;
      } else {
        delete session.dry_run;
      }
    },
    'admin_set_dry_run.sess_bust_failed',
  ).catch(() => 0);
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: enabled ? 'DRY_RUN_ENABLED' : 'DRY_RUN_DISABLED',
          key_id_prefix: `${target_key_id.slice(0, 12)}…`,
          dry_run: enabled,
          sess_bust: sessBust,
          message: enabled
            ? 'Audit mode active. Heuristic blocks will be logged as DRY_RUN_BLOCKED but requests will be allowed through. Use admin_stats to monitor flagged traffic.'
            : 'Audit mode disabled. All heuristic checks are now enforced in production mode.',
        }),
      },
    ],
  };
}

async function handleSetResponseLimit(
  env: Env,
  args: { target_key_id: string; max_response_bytes: number | null },
): Promise<McpToolResult> {
  const { target_key_id, max_response_bytes } = args;
  await setKeyResponseLimit(env.DB, target_key_id, max_response_bytes, 'admin_mcp');
  const sessBust = await bustAllSessionsForKey(
    env,
    target_key_id,
    (session) => {
      if (max_response_bytes !== null) {
        session.max_response_bytes = max_response_bytes;
      } else {
        delete session.max_response_bytes;
      }
    },
    'admin_set_response_limit.sess_bust_failed',
  ).catch(() => 0);
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: max_response_bytes !== null ? 'RESPONSE_LIMIT_SET' : 'RESPONSE_LIMIT_RESET',
          key_id_prefix: `${target_key_id.slice(0, 12)}…`,
          max_response_bytes: max_response_bytes ?? 'default (65536)',
          sess_bust: sessBust,
          message:
            max_response_bytes !== null
              ? `Response body limit set to ${max_response_bytes} bytes (${Math.round(max_response_bytes / 1024)} KB). Responses exceeding this limit will be truncated.`
              : 'Response body limit reset to default (64 KB).',
        }),
      },
    ],
  };
}

/** Card fingerprint format written by the card tooling: "sha256:" and 64 lowercase hex digits. */
const CARD_FINGERPRINT_RE = /^sha256:[0-9a-f]{64}$/;

interface SetKeyLineageArgs {
  target_key_id: string;
  parent_key_id: string | null;
  destination_allowlist?: string[];
  owner?: string | null;
  card_fingerprint?: string | null;
  skill?: string | null;
}

/**
 * Checks of admin_set_key_lineage's arguments that need no database read: the parent is
 * not the key itself, the card fingerprint and skill label are well formed, and a skill
 * label is given only for a child key (SKILL_ON_ROOT_KEY). Returns the refusal, or null.
 */
function checkLineageArgs(args: SetKeyLineageArgs): McpToolResult | null {
  const { target_key_id, parent_key_id } = args;
  if (parent_key_id === target_key_id) return makeErr('LINEAGE_INVALID', 'A key cannot be its own parent.');
  if (args.card_fingerprint !== undefined && args.card_fingerprint !== null) {
    if (!CARD_FINGERPRINT_RE.test(args.card_fingerprint)) {
      return makeErr('LINEAGE_INVALID', 'card_fingerprint must be "sha256:" followed by 64 lowercase hex digits.');
    }
  }
  if (args.skill === undefined || args.skill === null) return null;
  if (!isValidSkillLabel(args.skill)) {
    return makeErr(
      'LINEAGE_INVALID',
      `skill must be 1 to ${SKILL_LABEL_MAX} letters, digits or . _ : -, starting with a letter or digit.`,
    );
  }
  // A skill runs under its own child key. parent_key_id null can only name a root key (a
  // stored parent cannot be removed, see LINEAGE_IMMUTABLE), and a root key holds the
  // whole grant, so a label on it would separate nothing.
  if (parent_key_id === null) {
    return makeErr(
      ERR.SKILL_ON_ROOT_KEY,
      `Refused: key_id '${target_key_id}' has no parent. A skill label is only allowed on a child key: issue a child key for the skill under this key and label that one.`,
    );
  }
  return null;
}

/**
 * admin_set_key_lineage: links a key to its parent and records its owner and card.
 *
 * Refuses (nothing is written) when: the key or the parent is not a live console
 * key; the parent belongs to a different user (LINEAGE_CROSS_USER); the key
 * already has a different parent (a link is set once); the parent's
 * chain is unreadable, cyclic, or would make the key deeper than
 * KEY_LINEAGE_MAX_DEPTH; or the key's allowlist (the one given here, else the
 * stored one) reaches a host that any ancestor cannot (CHILD_WIDER_THAN_PARENT);
 * or a skill label is given for a key with no parent (SKILL_ON_ROOT_KEY: a root key
 * holds the whole grant, so a label on it names a boundary nothing enforces; see
 * lib/skill-label.ts).
 * Live sessions of the key are dropped so its next session is checked against
 * the new chain.
 */
async function handleSetKeyLineage(env: Env, args: SetKeyLineageArgs): Promise<McpToolResult> {
  const { target_key_id, parent_key_id } = args;
  const refuse = (code: string, message: string): McpToolResult => makeErr(code, message);

  const invalid = checkLineageArgs(args);
  if (invalid) return invalid;

  const target = await env.DB.prepare('SELECT user_id, revoked_at FROM console_keys WHERE key_id = ? LIMIT 1')
    .bind(target_key_id)
    .first<{ user_id: string; revoked_at: string | null }>();
  if (!target || target.revoked_at !== null) {
    return refuse('KEY_NOT_FOUND', `key_id '${target_key_id}' is not an active console key.`);
  }

  // A key is only ever issued under a key of the same user. Checked here, before
  // anything about the parent is read or written, and again by every lineage walk
  // (lib/key-lineage.ts), so a cross-user row written some other way is not followed.
  if (parent_key_id !== null) {
    const parent = await env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
      .bind(parent_key_id)
      .first<{ user_id: string }>();
    if (parent && parent.user_id !== target.user_id) {
      return refuse(
        ERR.LINEAGE_CROSS_USER,
        `Refused: key_id '${target_key_id}' and parent '${parent_key_id}' belong to different users. A key can only be issued under a key of the same user.`,
      );
    }
  }

  const flags = await getKeyFlags(env.DB, target_key_id);
  if (flags.parent_key_id !== null && flags.parent_key_id !== parent_key_id) {
    return refuse(
      'LINEAGE_IMMUTABLE',
      `key_id '${target_key_id}' was already issued under '${flags.parent_key_id}'. A parent is set once; issue a new key instead.`,
    );
  }

  let allowlistJson = flags.destination_allowlist;
  if (args.destination_allowlist !== undefined) {
    const parsed = parseDestinationAllowlist(args.destination_allowlist);
    if (!parsed.ok) return refuse('LINEAGE_INVALID', parsed.error);
    allowlistJson = JSON.stringify(parsed.entries);
  }

  let inheritedOwner: string | null = null;
  if (parent_key_id !== null) {
    // The parent itself counts as the first ancestor, so its own console row is
    // checked by the same walk (unknown or revoked parent is refused).
    const lineage = await loadAncestors(env.DB, target_key_id, parent_key_id);
    if (!lineage.ok) {
      return refuse(
        'LINEAGE_INVALID',
        `The parent chain cannot be used (${lineage.reason} at '${lineage.key_id}'). At most ${KEY_LINEAGE_MAX_DEPTH} ancestors are allowed.`,
      );
    }
    const wider = childWiderThanAncestors(allowlistJson, lineage.ancestors);
    if (wider) {
      return makeErr(
        'CHILD_WIDER_THAN_PARENT',
        `Refused: ${wider.detail} (ancestor '${wider.ancestor_key_id}'${wider.hosts.length > 0 ? `: ${wider.hosts.join(', ')}` : ''}). A child key can only be narrower than every key above it.`,
      );
    }
    inheritedOwner = lineage.ancestors.find((a) => a.owner !== null)?.owner ?? null;
  }

  const stmt = await updateKeyFlags(
    env.DB,
    target_key_id,
    {
      parent_key_id,
      ...(args.destination_allowlist !== undefined ? { destination_allowlist: allowlistJson } : {}),
      ...(args.owner !== undefined ? { owner: args.owner } : {}),
      ...(args.card_fingerprint !== undefined ? { card_fingerprint: args.card_fingerprint } : {}),
      ...(args.skill !== undefined ? { skill: args.skill } : {}),
    },
    'admin_mcp',
  );
  if (stmt) await stmt.run();

  // Drop live sessions so the next audit_sess applies the chain. Fail closed:
  // if the sessions cannot be listed, the error surfaces instead of leaving a
  // session that predates the link.
  const sessionsDropped = await dropAllSessionsForKey(env, target_key_id);

  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          status: 'KEY_LINEAGE_SET',
          key_id: target_key_id,
          parent_key_id,
          destination_allowlist: allowlistJson === null ? null : (JSON.parse(allowlistJson) as string[]),
          owner: args.owner !== undefined ? args.owner : flags.owner,
          inherited_owner: inheritedOwner,
          card_fingerprint: args.card_fingerprint !== undefined ? args.card_fingerprint : flags.card_fingerprint,
          skill: args.skill !== undefined ? args.skill : flags.skill,
          sessions_dropped: sessionsDropped,
        }),
      },
    ],
  };
}

/**
 * Signed cancellation records (lib/cancellation.ts): one by id, or a key's newest 20.
 * Exactly one of the two arguments.
 */
export async function handleGetCancellations(
  env: Env,
  args: { cancellation_id?: string; target_key_id?: string },
): Promise<McpToolResult> {
  const byId = args.cancellation_id !== undefined;
  if (byId === (args.target_key_id !== undefined)) {
    return makeErr('INVALID_PARAMS', 'Pass exactly one of cancellation_id or target_key_id.');
  }
  const cancellations = byId
    ? [await getCancellation(env, args.cancellation_id!)].filter((c) => c !== null)
    : await listCancellations(env, args.target_key_id!);
  if (byId && cancellations.length === 0) {
    return makeErr('NOT_FOUND', `No cancellation record with id '${args.cancellation_id}'.`);
  }
  return {
    content: [{ type: 'text' as const, text: JSON.stringify({ cancellations }) }],
  };
}

export function registerKeyTools(server: McpServer, env: Env): void {
  server.tool(
    'admin_list_paused',
    '(Admin Only) Lists all keys currently in a paused or compromised state. ' +
      'Returns keys from paused_keys (suspended via emergency_stop) and ' +
      'compromised_keys (honeytoken detections). Compromised keys require ' +
      'manual clearance via the /admin dashboard — this tool is read-only.',
    {},
    () => handleListPaused(env),
  );

  server.tool(
    'admin_resume_key',
    '(Admin Only) Resumes a key that was paused via emergency_stop. ' +
      'Removes the pause record from D1 and clears any stale rate-limit counters from KV. ' +
      'NOTE: Keys flagged in compromised_keys (honeytoken detections) are NOT ' +
      'handled here — they require human review and clearance through the /admin dashboard.',
    {
      target_key_id: z.string().min(1).max(256).describe('The key_id to resume. Must exist in paused_keys.'),
    },
    ({ target_key_id }) => handleResumeKey(env, { target_key_id }),
  );

  server.tool(
    'admin_set_dry_run',
    '(Admin Only) Enables or disables audit (dry run) mode for a specific key. ' +
      'In dry run mode, heuristic security checks (header anomalies, IP mismatch, ' +
      'domain bans, entropy violations) are logged as DRY_RUN_BLOCKED but the ' +
      'request is allowed through. Financial and auth checks (credits, rate limits, ' +
      'SSRF, honeytoken) are never bypassed. ' +
      'The change takes effect immediately for any active session via Sess-Bust — ' +
      'the agent does not need to re-authenticate.',
    {
      target_key_id: z.string().min(1).max(256).describe('The key_id to configure.'),
      enabled: z.boolean().describe('true to enable audit mode, false to disable it and restore normal enforcement.'),
    },
    ({ target_key_id, enabled }) => handleSetDryRun(env, { target_key_id, enabled }),
  );

  server.tool(
    'admin_set_response_limit',
    '(Admin Only) Sets or clears the per-key response body size limit. ' +
      'Pass a value between 4096 (4 KB) and 524288 (512 KB) to override the ' +
      'default 64 KB limit, or null to reset to default. ' +
      'The change takes effect immediately for any active session via Sess-Bust.',
    {
      target_key_id: z.string().min(1).max(256).describe('The key_id to configure.'),
      max_response_bytes: z
        .number()
        .int()
        .min(4096)
        .max(524288)
        .nullable()
        .describe('Response body limit in bytes (4096–524288), or null to reset to default 64 KB.'),
    },
    ({ target_key_id, max_response_bytes }) => handleSetResponseLimit(env, { target_key_id, max_response_bytes }),
  );
  server.tool(
    'admin_set_key_lineage',
    '(Admin Only) Issues a key under a parent key (a child key) and records its owner and card. ' +
      'Refused when the child could reach any host that the parent, or any key above the parent, cannot ' +
      '(CHILD_WIDER_THAN_PARENT); when the parent is unknown, revoked, or would put the child more than ' +
      `${KEY_LINEAGE_MAX_DEPTH} levels down; when the parent belongs to a different user (LINEAGE_CROSS_USER); ` +
      'or when the key already has a different parent. ' +
      'Pass parent_key_id null to set only the owner and card of a root key. ' +
      'skill labels a child key with the skill it runs (copied into its records); refused on a root key (SKILL_ON_ROOT_KEY). ' +
      'Pausing or revoking the parent later refuses every key under it.',
    {
      target_key_id: z.string().min(1).max(256).describe('The key to configure (the child).'),
      parent_key_id: z.string().min(1).max(256).nullable().describe('The parent key, or null for a root key.'),
      destination_allowlist: z
        .array(z.string())
        .max(100)
        .optional()
        .describe("The child's destination allowlist, set together with the link. Omit to keep the stored one."),
      owner: z
        .string()
        .min(1)
        .max(200)
        .nullable()
        .optional()
        .describe('Person or team responsible for the key. Omit to inherit the nearest ancestor owner.'),
      card_fingerprint: z
        .string()
        .max(80)
        .nullable()
        .optional()
        .describe('Fingerprint of the card the key was issued from (sha256:<64 hex>), copied into records.'),
      skill: z
        .string()
        .max(SKILL_LABEL_MAX)
        .nullable()
        .optional()
        .describe(
          'Skill this child key runs (letters, digits, . _ : -), copied into its records. Child keys only. Null clears it.',
        ),
    },
    (args) => handleSetKeyLineage(env, args),
  );

  registerCancellationTool(server, env);
}

/** Read path for signed cancellation records (lib/cancellation.ts). */
function registerCancellationTool(server: McpServer, env: Env): void {
  server.tool(
    'admin_get_cancellations',
    '(Admin Only) Returns signed cancellation records: the proof, made when a key is paused or revoked, ' +
      'that names the key, every key issued under it at that moment, and the time. ' +
      "Pass cancellation_id (the id a refusal carries) for one record, or target_key_id for that key's newest 20. " +
      'Each verifies offline with the same public key as action records.',
    {
      cancellation_id: z
        .string()
        .regex(/^sha256:[0-9a-f]{64}$/)
        .optional()
        .describe('The id carried by a refusal (sha256:<64 hex>).'),
      target_key_id: z.string().min(1).max(256).optional().describe('A key whose cancellations to list.'),
    },
    (args) => handleGetCancellations(env, args),
  );
}
