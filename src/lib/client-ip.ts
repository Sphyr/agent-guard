// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Context } from 'hono';

/**
 * Returns the connecting client IP from the CF-Connecting-IP header, or null
 * when the header is absent (local dev, non-Cloudflare proxy).
 *
 * Returns null (not 'unknown') so callers must handle the missing-IP case
 * explicitly:
 *   - Rate limiting: use a per-route fallback bucket, not a shared 'unknown' bucket
 *     (a shared bucket lets one route exhaust another route's limit).
 *   - Auth: deny or log — never silently pass through.
 *
 * Security: Only CF-Connecting-IP is trusted. X-Forwarded-For is attacker-controlled
 * and must never be used for security decisions.
 */
export function getClientIp(c: Context): string | null {
  return c.req.header('CF-Connecting-IP') ?? null;
}
