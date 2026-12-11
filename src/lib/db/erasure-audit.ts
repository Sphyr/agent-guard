// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── Proof-of-erasure receipt (B3-1 / W-G10) ──────────────────────────────────
// Append-only, never-purged record that a data-erasure operation ran. Mirrors
// emitConsoleAudit's emitter shape. See schema.sql `erasure_audit` for the
// never-purge invariant.

import { generateId } from '../crypto';

export const ERASURE_TRIGGERS = ['gdpr_erasure', 'retention_purge'] as const;
export type ErasureTrigger = (typeof ERASURE_TRIGGERS)[number];

export async function emitErasureAudit(
  db: D1Database,
  params: {
    trigger_type: ErasureTrigger;
    user_id_hash: string | null; // salted; NULL for bulk retention_purge
    rows_affected: number;
    payload: Record<string, unknown>; // per-table counts
    actor: string | null; // role label ('admin_mcp' | 'cron') — never a raw key
    ip_hash: string | null; // salted; NULL when no caller IP (cron)
  },
): Promise<string> {
  const id = generateId();
  const created_at = Date.now();
  await db
    .prepare(
      `INSERT INTO erasure_audit
         (id, user_id_hash, trigger_type, rows_affected, payload, actor, ip_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.user_id_hash ?? null,
      params.trigger_type,
      params.rows_affected,
      JSON.stringify(params.payload),
      params.actor ?? null,
      params.ip_hash ?? null,
      created_at,
    )
    .run();
  return id;
}
