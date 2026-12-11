// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { sha256 } from './crypto';

export interface IdempotencyRow {
  key_hash: string;
  body_hash: string;
  response_json: string;
  status_code: number;
  created_at: number;
  expires_at: number;
}

export type CheckResult =
  | { hit: true; response_json: string; status_code: number }
  | { hit: false; conflict: true }
  | { hit: false; conflict: false };

/**
 * Look up an idempotency cache entry.
 *
 * Returns:
 *   - { hit: true, ... }                — cached response should be replayed verbatim
 *   - { hit: false, conflict: true }    — Idempotency-Key reused with different body → 409 caller
 *   - { hit: false, conflict: false }   — no row or row was expired (and deleted) → proceed to handler
 *
 * Inline single-row sweep: when a row is found but expired, DELETE it and return cache-miss.
 */
export async function checkIdempotency(
  db: D1Database,
  idempotencyKey: string,
  route: string,
  bodyHash: string,
  now: number,
): Promise<CheckResult> {
  const keyHash = await sha256(idempotencyKey + ':' + route);
  const row = await db
    .prepare('SELECT body_hash, response_json, status_code, expires_at FROM idempotency_keys WHERE key_hash = ?')
    .bind(keyHash)
    .first<Pick<IdempotencyRow, 'body_hash' | 'response_json' | 'status_code' | 'expires_at'>>();

  if (!row) return { hit: false, conflict: false };

  if (row.expires_at <= now) {
    // Inline single-row sweep: delete expired row, treat as cache miss
    await db.prepare('DELETE FROM idempotency_keys WHERE key_hash = ?').bind(keyHash).run();
    return { hit: false, conflict: false };
  }

  if (row.body_hash === bodyHash) {
    return { hit: true, response_json: row.response_json, status_code: row.status_code };
  }
  return { hit: false, conflict: true };
}

/**
 * Store a response in the idempotency cache.
 *
 * Uses INSERT OR IGNORE — on a concurrent retry, the first cached response wins
 * (REPLACE would clobber with a potentially different result from a later execution).
 * D1 write is deferred via ctx.waitUntil so the caller's response is not delayed.
 *
 * expiresAt = now + 86_400_000 (24-hour TTL).
 */
export async function storeIdempotency(
  db: D1Database,
  ctx: ExecutionContext,
  idempotencyKey: string,
  route: string,
  bodyHash: string,
  responseJson: string,
  statusCode: number,
  now: number,
): Promise<void> {
  const keyHash = await sha256(idempotencyKey + ':' + route);
  const expiresAt = now + 86_400_000; // 24h TTL
  ctx.waitUntil(
    db
      .prepare(
        `INSERT OR IGNORE INTO idempotency_keys
           (key_hash, body_hash, response_json, status_code, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(keyHash, bodyHash, responseJson, statusCode, now, expiresAt)
      .run(),
  );
}
