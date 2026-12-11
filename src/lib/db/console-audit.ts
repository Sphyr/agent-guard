// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { generateId } from '../crypto';

export const CONSOLE_ACTION_TYPES = [
  'key.created',
  'key.revoked',
  'key.flags_patched',
  'channel.created',
  'channel.deleted',
  'channel.secret_rotated',
  'rule.created',
  'rule.patched',
  'rule.deleted',
  'trace.sessions_listed',
  'trace.session_viewed',
  'account.privacy_mode_enabled',
  'account.privacy_mode_disabled',
  // Auto-topup self-serve action types — must match migration 0046 CHECK list
  'auto_topup.enabled',
  'auto_topup.updated',
  'auto_topup.disabled',
  'auto_topup.auto_disabled',
  'payment_method.added',
] as const;
export type ConsoleActionType = (typeof CONSOLE_ACTION_TYPES)[number];

export const CONSOLE_TARGET_TYPES = ['key', 'channel', 'rule', 'account', 'session', 'trace'] as const;
export type ConsoleTargetType = (typeof CONSOLE_TARGET_TYPES)[number];

export async function emitConsoleAudit(
  db: D1Database,
  params: {
    actor: string;
    action_type: ConsoleActionType;
    target_type: ConsoleTargetType;
    target_id: string | null;
    target_label: string | null;
    ip: string | null;
    payload: Record<string, unknown>;
  },
): Promise<string> {
  const id = generateId();
  const created_at = Date.now();
  await db
    .prepare(
      `INSERT INTO console_audit_log
         (id, user_id, action_type, target_type, target_id, target_label, ip, payload, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.actor,
      params.action_type,
      params.target_type,
      params.target_id ?? null,
      params.target_label ?? null,
      params.ip ?? null,
      JSON.stringify(params.payload),
      created_at,
    )
    .run();
  return id;
}
