// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { SuggestedBanStatus } from './statuses';

export async function setSuggestedBanStatus(
  db: D1Database,
  domain: string,
  status: Exclude<SuggestedBanStatus, 'pending'>,
  updatedBy: string,
): Promise<{ success: boolean }> {
  const result = await db
    .prepare(
      `UPDATE suggested_bans SET status = ?, reviewed_at = ?, reviewed_by = ?
       WHERE domain = ? AND status = 'pending'`,
    )
    .bind(status, Date.now(), updatedBy, domain)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}
