// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Shared Hono middleware for idempotent request handling.
 *
 * Why this module exists: three different routes need header-level idempotency. If
 * each route inlines `c.req.text()` + `await next()` + `storeIdempotency()`, a
 * developer can easily call `c.req.json()` later in the handler and double-read the
 * stream (second read returns empty body; idempotency silently breaks). By centralising
 * the body read and cache here, the correct read-once ordering is structural, not
 * convention.
 *
 * Usage (route file):
 *
 *   keysRouter.post(
 *     '/:key_id/revoke',
 *     idempotencyMiddleware((c) => `POST:/api/admin/keys/${c.req.param('key_id')}/revoke`),
 *     async (c) => {
 *       // In the handler body, retrieve the pre-read raw body INSTEAD OF c.req.json():
 *       const raw = getRawBody(c);
 *       const body = raw !== undefined ? JSON.parse(raw) : await c.req.json();
 *       // ... existing handler logic ...
 *       const responseJson = JSON.stringify({ ok: true });
 *       storeResponseIfKeyed(c, responseJson, 200);
 *       return new Response(responseJson, { status: 200, headers: { 'Content-Type': 'application/json' } });
 *     },
 *   );
 *
 * The middleware SHORT-CIRCUITS when:
 *   - The Idempotency-Key header is present AND matches a cached row (replays cached response).
 *   - The Idempotency-Key header is present AND matches a cached row with different body hash (returns 409).
 *   - The Idempotency-Key header value is invalid (>128 chars or empty) — returns 400.
 *
 * When the Idempotency-Key header is absent, the middleware is a no-op — `getRawBody(c)`
 * returns undefined and the handler falls back to `c.req.json()` as before.
 */

import type { Context, MiddlewareHandler } from 'hono';
import { sha256 } from './crypto';
import { checkIdempotency, storeIdempotency } from './idempotency';
import { errorResponse } from './errors';
import { ERR } from '../mcp/utils/errors';
import log from './log';

// Context variable keys used to pass state between the middleware and the route handler.
// Kept as private module constants so typos cannot diverge callers.
const IDEM_KEY_VAR = 'idem_key' as const;
const IDEM_BODY_HASH_VAR = 'idem_body_hash' as const;
const IDEM_ROUTE_VAR = 'idem_route' as const;
const RAW_BODY_VAR = 'raw_body' as const;

/**
 * Build the idempotency middleware for a specific route. `routeTag` receives the Hono
 * context so routes with path parameters (like /:key_id/revoke) can produce a
 * parameter-scoped routeTag — two different key_ids can share one Idempotency-Key header
 * without colliding.
 */
export function idempotencyMiddleware(routeTag: (c: Context) => string): MiddlewareHandler {
  return async (c, next) => {
    const idempotencyHeader = c.req.header('Idempotency-Key');
    if (!idempotencyHeader) {
      // No Idempotency-Key header → pure passthrough. Handlers fall through to c.req.json().
      return next();
    }
    if (idempotencyHeader.length === 0 || idempotencyHeader.length > 128) {
      return c.json(errorResponse('INVALID_INPUT', 'Idempotency-Key must be 1-128 characters'), 400);
    }

    // Single body-read — ALL readers downstream use getRawBody(c). Gemini review HIGH mitigation.
    const rawBody = await c.req.text();
    const bodyHash = await sha256(rawBody);
    const route = routeTag(c);

    const db = (c.env as { DB: D1Database }).DB;
    const result = await checkIdempotency(db, idempotencyHeader, route, bodyHash, Date.now());
    if (result.hit) {
      return new Response(result.response_json, {
        status: result.status_code,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (result.conflict) {
      return c.json(
        { code: ERR.IDEMPOTENCY_CONFLICT, message: 'Idempotency-Key reused with a different request body' },
        409,
      );
    }

    // Cache miss — stash state for the handler + response-capture helper
    c.set(IDEM_KEY_VAR, idempotencyHeader);
    c.set(IDEM_BODY_HASH_VAR, bodyHash);
    c.set(IDEM_ROUTE_VAR, route);
    c.set(RAW_BODY_VAR, rawBody);
    return next();
  };
}

/**
 * Retrieve the raw body string read by the middleware. Returns undefined when the
 * middleware did NOT run (no Idempotency-Key header present). Handlers should fall back
 * to `c.req.json()` on undefined.
 */
export function getRawBody(c: Context): string | undefined {
  return c.get(RAW_BODY_VAR) as string | undefined;
}

/**
 * Response capture — call with the JSON string and status code the handler is about to
 * return. No-ops when the Idempotency-Key header was absent.
 */
export function storeResponseIfKeyed(c: Context, responseJson: string, statusCode: number): void {
  const idempotencyKey = c.get(IDEM_KEY_VAR) as string | undefined;
  const bodyHash = c.get(IDEM_BODY_HASH_VAR) as string | undefined;
  const route = c.get(IDEM_ROUTE_VAR) as string | undefined;
  if (!idempotencyKey || !bodyHash || !route) {
    const hasHeader = (c.req.header('Idempotency-Key') ?? '').length > 0;
    if (hasHeader) log.warn('idempotency.store_skipped_missing_context', {});
    return;
  }
  const db = (c.env as { DB: D1Database }).DB;
  storeIdempotency(
    db,
    c.executionCtx as ExecutionContext,
    idempotencyKey,
    route,
    bodyHash,
    responseJson,
    statusCode,
    Date.now(),
  );
}
