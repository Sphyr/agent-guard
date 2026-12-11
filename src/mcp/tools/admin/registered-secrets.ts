// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Env } from '../../../types';
import { loadAncestors, loadDescendants } from '../../../lib/key-lineage';
import {
  REGISTERED_SECRETS_MAX_PER_KEY,
  REGISTERED_SECRET_LABEL_MAX_LENGTH,
  REGISTERED_SECRET_MAX_LENGTH,
  REGISTERED_SECRET_MIN_LENGTH,
  countRegisteredSecrets,
  deleteRegisteredSecret,
  fingerprintSecret,
  insertRegisteredSecret,
  listRegisteredSecrets,
  newRegisteredSecretId,
  registrationProblem,
} from '../../../lib/registered-secrets';
import { makeErr, type McpToolResult } from '../../utils/errors';
import { dropAllSessionsForKey } from './shared';

function ok(body: Record<string, unknown>): McpToolResult {
  return { content: [{ type: 'text' as const, text: JSON.stringify(body) }] };
}

async function activeKey(env: Env, keyId: string): Promise<boolean> {
  const row = await env.DB.prepare('SELECT revoked_at FROM console_keys WHERE key_id = ? LIMIT 1')
    .bind(keyId)
    .first<{ revoked_at: string | null }>();
  return row !== null && row.revoked_at === null;
}

/**
 * Drops the live sessions of the key and of every key issued under it, so the
 * next request of each starts a session that carries the change. Fail closed:
 * a KV listing error surfaces instead of leaving a stale session.
 */
async function dropSessionsDown(env: Env, keyId: string): Promise<{ keys: number; sessions: number }> {
  const keys = [keyId, ...(await loadDescendants(env.DB, keyId))];
  let sessions = 0;
  for (const k of keys) sessions += await dropAllSessionsForKey(env, k);
  return { keys: keys.length, sessions };
}

/**
 * admin_register_secret: registers a value the key, and every key issued under
 * it, must never send out. The value is fingerprinted and dropped: it is never
 * stored, logged or returned.
 */
async function handleRegister(
  env: Env,
  args: { target_key_id: string; label: string; value: string },
): Promise<McpToolResult> {
  const { target_key_id, label, value } = args;
  const problem = registrationProblem(value, label);
  if (problem) return makeErr('REGISTERED_SECRET_INVALID', problem);
  if (!env.LOG_SALT) {
    return makeErr('CONFIG_MISSING', 'LOG_SALT is not set: registered secrets cannot be fingerprinted.');
  }
  if (!(await activeKey(env, target_key_id))) {
    return makeErr('KEY_NOT_FOUND', `key_id '${target_key_id}' is not an active console key.`);
  }
  if ((await countRegisteredSecrets(env.DB, target_key_id)) >= REGISTERED_SECRETS_MAX_PER_KEY) {
    return makeErr(
      'REGISTERED_SECRET_LIMIT',
      `A key holds at most ${REGISTERED_SECRETS_MAX_PER_KEY} registered secrets. Delete one first.`,
    );
  }

  const matchData = await fingerprintSecret(value, env.LOG_SALT);
  const id = newRegisteredSecretId();
  await insertRegisteredSecret(env.DB, {
    id,
    key_id: target_key_id,
    label: label.trim(),
    match_data: matchData,
    created_at: Date.now(),
  });
  const dropped = await dropSessionsDown(env, target_key_id);
  return ok({
    status: 'REGISTERED_SECRET_ADDED',
    id,
    key_id: target_key_id,
    label: label.trim(),
    length: matchData.n,
    encodings: [...new Set(matchData.f.map((f) => f.e))],
    keys_affected: dropped.keys,
    sessions_dropped: dropped.sessions,
  });
}

/** admin_list_registered_secrets: the key's own and inherited values, by id and label only. */
async function handleList(env: Env, args: { target_key_id: string }): Promise<McpToolResult> {
  const { target_key_id } = args;
  if (!(await activeKey(env, target_key_id))) {
    return makeErr('KEY_NOT_FOUND', `key_id '${target_key_id}' is not an active console key.`);
  }
  const flags = await env.DB.prepare('SELECT parent_key_id FROM key_flags WHERE key_id = ? LIMIT 1')
    .bind(target_key_id)
    .first<{ parent_key_id: string | null }>();
  const lineage = await loadAncestors(env.DB, target_key_id, flags?.parent_key_id ?? null);
  if (!lineage.ok) {
    return makeErr('LINEAGE_INVALID', `The parent chain cannot be read (${lineage.reason} at '${lineage.key_id}').`);
  }
  const rows = await listRegisteredSecrets(env.DB, [target_key_id, ...lineage.ancestors.map((a) => a.key_id)]);
  return ok({
    key_id: target_key_id,
    registered_secrets: rows.map((r) => ({ ...r, inherited: r.key_id !== target_key_id })),
    total: rows.length,
  });
}

/** admin_delete_registered_secret: removes one value from the key it was registered on. */
async function handleDelete(env: Env, args: { target_key_id: string; id: string }): Promise<McpToolResult> {
  const { target_key_id, id } = args;
  const removed = await deleteRegisteredSecret(env.DB, target_key_id, id);
  if (!removed) {
    return makeErr(
      'REGISTERED_SECRET_NOT_FOUND',
      `No registered secret '${id}' on key '${target_key_id}'. An inherited value is deleted on the key it was registered on.`,
    );
  }
  const dropped = await dropSessionsDown(env, target_key_id);
  return ok({
    status: 'REGISTERED_SECRET_DELETED',
    id,
    key_id: target_key_id,
    keys_affected: dropped.keys,
    sessions_dropped: dropped.sessions,
  });
}

export function registerRegisteredSecretTools(server: McpServer, env: Env): void {
  server.tool(
    'admin_register_secret',
    '(Admin Only) Registers a value (an API key, password or private key) that this key, and every key ' +
      'issued under it, must never send out. Any later request that carries it in the URL, a header, the ' +
      'body or the trace id, as it is or hex, base64 or percent encoded, is refused with ' +
      'REGISTERED_SECRET_BLOCKED and a signed record. Always enforced: dry run and ENTROPY_MODE do not ' +
      'relax it. The value is fingerprinted and never stored or returned. Live sessions of the key and ' +
      `its descendants are dropped. At most ${REGISTERED_SECRETS_MAX_PER_KEY} per key.`,
    {
      target_key_id: z.string().min(1).max(256).describe('The key the value is registered on.'),
      label: z
        .string()
        .min(1)
        .max(REGISTERED_SECRET_LABEL_MAX_LENGTH)
        .describe('A name for the value, e.g. "billing API key". Must not contain the value.'),
      value: z
        .string()
        .min(REGISTERED_SECRET_MIN_LENGTH)
        .max(REGISTERED_SECRET_MAX_LENGTH)
        .describe(
          `The exact value, ${REGISTERED_SECRET_MIN_LENGTH} to ${REGISTERED_SECRET_MAX_LENGTH} characters. Accepted once, never returned.`,
        ),
    },
    (args) => handleRegister(env, args),
  );

  server.tool(
    'admin_list_registered_secrets',
    "(Admin Only) Lists the registered secrets that apply to a key: its own and its ancestors'. " +
      'Returns id, label, length, encodings, the key each was registered on and whether it is inherited. ' +
      'Never the values.',
    { target_key_id: z.string().min(1).max(256).describe('The key to list.') },
    (args) => handleList(env, args),
  );

  server.tool(
    'admin_delete_registered_secret',
    '(Admin Only) Deletes one registered secret from the key it was registered on. Keys issued under it ' +
      'stop inheriting it. Live sessions of the key and its descendants are dropped.',
    {
      target_key_id: z.string().min(1).max(256).describe('The key the value was registered on.'),
      id: z.string().min(1).max(64).describe('The registered secret id (rs_...).'),
    },
    (args) => handleDelete(env, args),
  );
}
