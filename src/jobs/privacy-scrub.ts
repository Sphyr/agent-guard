// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import log from '../lib/log';
import { generateId } from '../lib/crypto';

/**
 * b: Privacy scrub cron job — NULLs dest_host/dest_path for all request_logs
 * belonging to privacy_mode=1 accounts.
 *
 * Runs on the existing 2-hour cron cadence (shadow/stale jobs,9.11).
 * Bounds the lag window to ~2 hours for agents that never reconnect,
 * instead of the weekly hardening job's ~7 days.
 *
 * Distinct from scrubDestColumnsForUser (src/lib/db/keys.ts) which is owner-scoped
 * (single user). This function is the all-privacy-users batch scope.
 *
 * IS NOT NULL guard ensures idempotency — already-scrubbed rows cost zero writes.
 */
export async function runPrivacyScrub(env: Env): Promise<{ scrubbed: number }> {
  const request_id = generateId();
  log.info('privacy_scrub.start', { request_id });

  const result = await env.DB.prepare(
    `UPDATE request_logs
       SET dest_host = NULL, dest_path = NULL
       WHERE key_id IN (
         SELECT ck.key_id FROM console_keys ck
         JOIN users u ON u.id = ck.user_id
         WHERE u.privacy_mode = 1
       )
       AND (dest_host IS NOT NULL OR dest_path IS NOT NULL)`,
  ).run();

  const scrubbed = result.meta.changes ?? 0;

  log.info('privacy_scrub.done', { request_id, scrubbed });
  return { scrubbed };
}
