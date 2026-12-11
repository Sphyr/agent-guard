// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Shared cursor encoding helpers for stable keyset pagination.
 *
 * Extracted from src/routes/console.ts in for shared use
 * between GET /trace/sessions (trace pagination) and GET /v1/console/activity
 * (audit event pagination). Both endpoints encode a compound (created_at, key)
 * cursor for deterministic page boundaries when timestamps are shared across rows.
 */

/**
 * Encode a compound cursor for stable pagination across rows with identical timestamps.
 * Format: base64url(lastSeenAt + '_' + key)
 *
 * The second component is generic — `sessionHash` for trace endpoints,
 * audit row `id` for the activity endpoint.
 *
 * Extracted from console.ts in Plan 05.
 */
export function encodeCursor(lastSeenAt: number, key: string): string {
  const raw = `${lastSeenAt}_${key}`;
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Decode a compound cursor produced by encodeCursor.
 *
 * Returns null on ANY malformed input — callers MUST treat null as a client
 * error (400 INVALID_REQUEST)..
 *
 * Wrap includes: invalid base64, malformed UTF-8, missing delimiter,
 * non-numeric ts, zero/negative ts, empty key component.
 *
 * Extracted from console.ts in Plan 05.
 */
export function decodeCursor(cursor: string): { ts: number; key: string } | null {
  try {
    const padded = cursor.replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(padded);
    const sepIdx = raw.indexOf('_');
    if (sepIdx < 1) return null;
    const ts = parseInt(raw.slice(0, sepIdx), 10);
    const key = raw.slice(sepIdx + 1);
    if (!Number.isFinite(ts) || ts <= 0 || !key) return null;
    return { ts, key };
  } catch {
    return null;
  }
}
