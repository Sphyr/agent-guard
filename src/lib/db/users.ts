// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { UserStatusSettable } from './statuses';

// Which source states allow each target state.
// 'scrubbed' is not in UserStatusSettable — use scrubUser() for GDPR-compliance (it also
// nulls stripe_id, blanks rationale, deletes from paused_keys).
const ALLOWED_FROM: Record<UserStatusSettable, readonly string[]> = {
  active: ['paused', 'banned'],
  paused: ['active'],
  banned: ['active'],
};

export async function setUserStatus(
  db: D1Database,
  userId: string,
  status: UserStatusSettable,
  _updatedBy: string,
): Promise<{ success: boolean }> {
  const allowedFrom = ALLOWED_FROM[status];
  const placeholders = allowedFrom.map(() => '?').join(', ');
  const result = await db
    .prepare(
      `UPDATE users SET status = ?, updated_at = ?
       WHERE id = ? AND status IN (${placeholders})`,
    )
    .bind(status, Date.now(), userId, ...allowedFrom)
    .run();
  return { success: (result.meta?.changes ?? 0) > 0 };
}
