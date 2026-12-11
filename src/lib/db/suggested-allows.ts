// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { SuggestedAllowStatus } from './statuses';

/**
 * Context key for a suggested allow (migration 0038): suggestions are clustered
 * by stable context (domain_hash, field, param name), never by token value.
 */
export interface SuggestedAllowContext {
  domain_hash: string;
  field: string;
  param_name: string;
}

export async function setSuggestedAllowStatus(
  db: D1Database,
  ctx: SuggestedAllowContext,
  status: Exclude<SuggestedAllowStatus, 'pending'>,
  updatedBy: string,
): Promise<{ success: boolean }> {
  const result = await db
    .prepare(
      `UPDATE suggested_allows SET status = ?, reviewed_at = ?, reviewed_by = ?
       WHERE domain_hash = ? AND field = ? AND param_name = ? AND status = 'pending'`,
    )
    .bind(status, Date.now(), updatedBy, ctx.domain_hash, ctx.field, ctx.param_name)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}
