// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { MiddlewareHandler } from 'hono';

/**
 * Global security headers middleware.
 *
 * Applied at the app level to every response. Route-specific middlewares
 * (e.g. the admin UI's detailed CSP) set their headers in the same post-response
 * phase but run before this middleware's post-handler, so their values are already
 * present when we check with `has()`. We therefore use a conservative strategy:
 *
 *   - HSTS and Permissions-Policy are unconditional — no route needs to override them.
 *   - X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and CSP are set only
 *     when not already present so that the admin and legal routers keep their
 *     stricter per-route values.
 *
 * Invariant: admin CSP (`frame-ancestors 'none'`, custom script-src) is preserved
 * because admin.use('*', ...) runs before this post-handler fires.
 */
export const securityHeadersMiddleware: MiddlewareHandler = async (c, next) => {
  await next();

  // Always set — no route needs a different value.
  c.res.headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  c.res.headers.set(
    'Permissions-Policy',
    'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
  );

  // Set only when not already provided by a route-specific middleware.
  if (!c.res.headers.has('X-Frame-Options')) {
    c.res.headers.set('X-Frame-Options', 'DENY');
  }
  if (!c.res.headers.has('X-Content-Type-Options')) {
    c.res.headers.set('X-Content-Type-Options', 'nosniff');
  }
  if (!c.res.headers.has('Referrer-Policy')) {
    // JSON API responses never originate navigations, so the strictest policy is correct
    // and has no functional cost. `no-referrer` ensures no Referer leaks from API-context
    // requests; route-specific surfaces (marketing) keep their own looser policy via has().
    c.res.headers.set('Referrer-Policy', 'no-referrer');
  }
  if (!c.res.headers.has('Content-Security-Policy')) {
    // API endpoints return JSON — most restrictive CSP possible.
    c.res.headers.set('Content-Security-Policy', "default-src 'none'");
  }
};
