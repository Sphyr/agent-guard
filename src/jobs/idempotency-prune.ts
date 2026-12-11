// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../types';
import log from '../lib/log';
import { generateId } from '../lib/crypto';
import { SphyrError } from '../lib/server-error';

/**
 * Hourly bulk prune of expired idempotency_keys rows.
 * Complements the inline single-row sweep in src/lib/idempotency.ts — that sweep
 * only fires when a row is re-read. Rows never re-read after expiry accumulate
 * until this job deletes them.
 *
 * Emits one Analytics Engine data point per run (blobs=['idempotency-prune', status],
 * doubles=[deleted, duration_ms], indexes=['idempotency-prune']) per Gemini review
 * suggestion for job-health visibility.
 */
export interface IdempotencyPruneResult {
  deleted: number;
  duration_ms: number;
}

export async function runIdempotencyPrune(env: Env): Promise<IdempotencyPruneResult> {
  const request_id = generateId();
  const startedAt = Date.now();
  log.info('idempotency-prune.start', { request_id });

  let deleted = 0;
  let status: 'ok' | 'error' = 'ok';
  try {
    const result = await env.DB.prepare('DELETE FROM idempotency_keys WHERE expires_at < ?').bind(Date.now()).run();
    deleted = result.meta.changes ?? 0;
  } catch (err) {
    status = 'error';
    log.error('idempotency-prune.failed', {
      request_id,
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('IDEMPOTENCY_PRUNE_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
            }),
    });
    // Fall through to emit the analytics data point then re-throw
    const duration_ms_err = Date.now() - startedAt;
    try {
      env.ANALYTICS?.writeDataPoint({
        blobs: ['idempotency-prune', 'error'],
        doubles: [0, duration_ms_err],
        indexes: ['idempotency-prune'],
      });
    } catch {
      /* analytics is best-effort */
    }
    throw err;
  }

  const duration_ms = Date.now() - startedAt;

  // Gemini review mitigation — job-health visibility via Analytics Engine
  try {
    env.ANALYTICS?.writeDataPoint({
      blobs: ['idempotency-prune', status],
      doubles: [deleted, duration_ms],
      indexes: ['idempotency-prune'],
    });
  } catch {
    /* analytics is best-effort */
  }

  log.info('idempotency-prune.complete', { request_id, deleted, duration_ms });
  return { deleted, duration_ms };
}
