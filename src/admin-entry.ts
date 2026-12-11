// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { MiddlewareHandler, Context } from 'hono';
import type { createAdminMcpServer } from './mcp/server';
import adminRouter from './routes/admin';
import adminApiRouter from './routes/admin-api';
import { runWeeklyHardening, runShadowTokenScan } from './jobs/hardening';
import { runPrivacyScrub } from './jobs/privacy-scrub';
import { runFifoReconciler } from './jobs/fifo-reconciler';
import { runIdempotencyPrune } from './jobs/idempotency-prune';
import { runCreditExpiryWarningCheck } from './jobs/credit-expiry-warning';
import { checkRateLimit, checkWindowRateLimit } from './lib/rate-limit';
import { checkAdminAuth, checkAdminKeyEntropy } from './lib/admin-auth';
import { verifySaltIntegrity, getSystemConfig } from './lib/db/config';
import { loadAllowlist, isIpAllowed } from './lib/ip-allowlist';
import { validateAdminConfig } from './lib/validate-config';
import { errorResponse } from './lib/errors';
import log from './lib/log';
import { generateId } from './lib/crypto';
import {
  HDR_CREDITS_REMAINING,
  HDR_QUOTA_REMAINING,
  HDR_REQUEST_ID,
  HDR_REQUEST_ID_UPPER,
} from './lib/response-headers';
import { securityHeadersMiddleware } from './lib/security-headers';
import { getClientIp } from './lib/client-ip';
import { ADMIN_CSP } from './lib/csp';
import type { Env } from './types';
import { SphyrError } from './lib/server-error';
import { ERR } from './mcp/utils/errors';
import { captureIssue } from './lib/error-intel';

// ─── Cold-start guards (run once per isolate) ────────────────────────────────
let secretsVerified = false;
// Promise caches for async checks — collapses concurrent cold-start requests onto
// a single DB/KV round-trip rather than running the check N times in parallel.
// Reset to null on failure so the next request gets a fresh attempt.
let saltVerifyPromise: Promise<void> | null = null;
let honeytokenVerifyPromise: Promise<void> | null = null;

const app = new Hono<{
  Bindings: Env;
  Variables: {
    request_id: string;
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number };
  };
}>();

// ─── Request ID middleware ────────────────────────────────────────────────────
// Mints a UUID per request, sets it on context, echoes it in X-Request-Id header.
const requestIdMiddleware: MiddlewareHandler<{
  Bindings: Env;
  Variables: {
    request_id: string;
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number };
  };
}> = async (c, next) => {
  const id = generateId();
  c.set('request_id', id);
  await next();
  // Set AFTER next() — prevents route handlers from overwriting (Pitfall 7)
  c.res.headers.set(HDR_REQUEST_ID, id);
};

// emit X-Credits-Remaining, X-Quota-Remaining, X-Request-ID
// headers from the gateway_headers mutable object populated by phaseResponse() in
// src/mcp/gateway/phases/12-response.ts. Set AFTER await next() so the /mcp handler
// has finished writing to the shared object reference. X-Request-ID (uppercase ID)
// is emitted in addition to the existing X-Request-Id for casing-strict consumers;
// both carry the same UUID value (dual-casing is intentional per Research Open
// Question #3 and Gemini review suggestion on standardization).
const gatewayHeadersMiddleware: MiddlewareHandler<{
  Bindings: Env;
  Variables: {
    request_id: string;
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number };
  };
}> = async (c, next) => {
  await next();
  const gh = c.get('gateway_headers');
  if (gh?.creditsRemaining !== undefined) {
    c.res.headers.set(HDR_CREDITS_REMAINING, String(gh.creditsRemaining));
  }
  if (gh?.quotaRemaining !== undefined) {
    c.res.headers.set(HDR_QUOTA_REMAINING, String(gh.quotaRemaining));
  }
  // reuse the same UUID as X-Request-Id, just different casing convention
  const rid = c.get('request_id');
  if (rid) c.res.headers.set(HDR_REQUEST_ID_UPPER, rid);
};

// ─── Global security headers (A6) ─────────────────────────────────────────────
// Applied to every response. Hono post-handlers run in reverse registration order,
// so execution after await next() is: gatewayHeadersMiddleware first, then
// requestIdMiddleware, then securityHeadersMiddleware last. Route-specific
// middlewares (e.g. admin CSP) registered later override security headers because
// their post-handlers run before securityHeadersMiddleware's post-handler.
app.use('*', securityHeadersMiddleware);
app.use('*', requestIdMiddleware);
app.use('*', gatewayHeadersMiddleware);

// ─── Global error handler (A2) ────────────────────────────────────────────────
// Catches any unhandled exceptions and returns the canonical error envelope.
// Prevents stack traces and internal state from leaking to clients.
app.onError((err, c) => {
  const request_id = c.get('request_id');
  log.error('index.unhandled_error', {
    request_id,
    error:
      err instanceof SphyrError
        ? err
        : new SphyrError('UNHANDLED_ERROR', {
            caught: true,
            errName: err?.constructor?.name ?? 'UnknownError',
          }),
  });
  // fire-and-forget capture; NEVER awaited so the 500 is not delayed.
  // captureIssue is fail-open (top-level try/catch) so the waitUntil Promise
  // never rejects; the outer try/catch guards executionCtx unavailability.
  try {
    c.executionCtx.waitUntil(captureIssue(c.env, err, c, 'admin'));
  } catch {
    // executionCtx unavailable in some test contexts — acceptable no-op
  }
  return c.json({ ...errorResponse('INTERNAL_ERROR', 'An internal error occurred'), request_id }, 500);
});

// ─── Shared MCP handler ───────────────────────────────────────────────────────
// Extracted so both /mcp and /admin/mcp can share transport setup and cleanup.
async function handleMcpRequest(server: ReturnType<typeof createAdminMcpServer>, req: Request): Promise<Response> {
  const { WebStandardStreamableHTTPServerTransport: StreamableHTTPServerTransport } =
    await import('@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js');
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined, // stateless — no MCP-level session management needed
    enableJsonResponse: true, // allows simple POST/JSON RPC without SSE
  });
  try {
    await server.connect(transport);
    return (
      (await transport.handleRequest(req)) ??
      new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32700, message: 'No response from MCP transport' },
          id: null,
        }),
        { status: 500 },
      )
    );
  } finally {
    await server.close();
  }
}

// ─── Cold-start guard (A8) ────────────────────────────────────────────────────
// Runs three once-per-isolate checks shared by /mcp and /admin/mcp.
// Returns a Response on failure, null when all checks pass.
// The format parameter controls which error envelope to use.
async function runColdStartChecks(
  c: Context<{
    Bindings: Env;
    Variables: {
      request_id: string;
      gateway_headers: { creditsRemaining?: number; quotaRemaining?: number };
    };
  }>,
  format: 'mcp' | 'admin',
): Promise<Response | null> {
  const cfgErr = (msg: string): Response =>
    format === 'mcp'
      ? c.json({ jsonrpc: '2.0', error: { code: -32000, message: msg }, id: null }, 500)
      : c.json(errorResponse('CONFIG_ERROR', msg), 500);

  if (!secretsVerified) {
    const secretsCheck = validateAdminConfig(c.env);
    if (!secretsCheck.valid) return cfgErr('Gateway configuration error. Contact operator.');
    secretsVerified = true;
  }

  // LOG_SALT integrity check — intentionally included for /admin/mcp (A8 drift fix).
  // Admin tools that use getGhostId() depend on the salt being consistent.
  if (saltVerifyPromise === null) {
    saltVerifyPromise = verifySaltIntegrity(c.env.DB, c.env.SESSIONS, c.env.LOG_SALT);
  }
  try {
    await saltVerifyPromise;
  } catch (err) {
    saltVerifyPromise = null;
    log.error('startup.salt_integrity_failed', {
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('SALT_INTEGRITY_FAILED', {
              caught: true,
              errName: err?.constructor?.name ?? 'UnknownError',
            }),
    });
    return cfgErr('Gateway configuration error. Contact operator.');
  }

  if (honeytokenVerifyPromise === null) {
    honeytokenVerifyPromise = getSystemConfig(c.env.DB, c.env.SESSIONS, 'honeytoken_domain').then((honeyDomain) => {
      if (!honeyDomain) throw new SphyrError(ERR.HONEYTOKEN, { source: 'admin-entry' });
    });
  }
  try {
    await honeytokenVerifyPromise;
  } catch (err) {
    honeytokenVerifyPromise = null;
    log.error('startup.honeytoken_domain_missing', {
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError(ERR.HONEYTOKEN, { caught: true, errName: err?.constructor?.name ?? 'UnknownError' }),
    });
    return cfgErr('Gateway configuration error. Contact operator.');
  }

  return null;
}

// ─── Admin IP allowlist (all admin-gated paths) ───────────────────────────────
// Network-level restriction before credential checks.
// Empty allowlist = allow all (backwards compatible).
// Recovery: set ADMIN_ALLOWED_IPS env var via `wrangler secret put` to bypass
// a misconfigured allowlist without needing dashboard access.
const adminIpAllowlistMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  // CRON requests run from GitHub Actions, which have highly dynamic IP environments.
  // Instead of syncing GitHub's IP ranges, we exempt this single endpoint from the
  // IP allowlist. Authentication is still enforced unconditionally via X-Admin-Key
  // (>=256-bit entropy, checked below) — the IP allowlist is a defence-in-depth layer,
  // not the primary auth gate.
  if (c.req.path === '/admin/run-job') {
    return next();
  }

  const ip = getClientIp(c) ?? 'no-ip';
  const allowlist = await loadAllowlist(c.env.DB, c.env.ADMIN_ALLOWED_IPS, c.env.SESSIONS);
  if (!isIpAllowed(ip, allowlist)) {
    return c.json(errorResponse('FORBIDDEN', 'Forbidden'), 403);
  }
  return next();
};
app.use('/admin/*', adminIpAllowlistMiddleware);
app.use('/api/admin/*', adminIpAllowlistMiddleware); // R2-M-01: SPA API was not IP-gated
// v1/* belongs to api-worker; admin-worker does not serve those paths

// ─── ADMIN_KEY_ID entropy gate (all admin-gated paths) ────────────────────────
// Minimum 32 bytes (256 bits). A shorter key cannot provide adequate security
// for endpoints that control emergency_stop and key revocation.
// Checked once per isolate, then cached via adminKeyVerified.
const adminKeyEntropyMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  if (!checkAdminKeyEntropy(c.env.ADMIN_KEY_ID ?? '')) {
    const byteLen = new TextEncoder().encode(c.env.ADMIN_KEY_ID ?? '').length;
    log.error('startup.admin_key_too_short', { byte_len: byteLen });
    return c.json(errorResponse('CONFIG_ERROR', 'Gateway configuration error. Contact operator.'), 500);
  }
  return next();
};
app.use('/admin/*', adminKeyEntropyMiddleware);
// SEC-2026-06-20: also gate /api/admin/* (the SPA login path authenticates via
// constantTimeEqual, which rejects only an empty key — without this the 32-byte
// entropy floor was enforced everywhere EXCEPT the login surface).
app.use('/api/admin/*', adminKeyEntropyMiddleware);
// v1/* belongs to api-worker; admin-worker does not serve those paths

// ─── M-20: ADMIN_GUARD required — hard-fail when absent ─────────────────────
// Brute-force rate limiting (AdminGuardDO) is non-optional for all admin paths.
// A misconfigured deployment without ADMIN_GUARD gets 503, not silent degrade.
// Fires before any route handler or auth check, making the old degrade branch
// in checkAdminAuth unreachable and removed.
app.use('/admin/*', async (c, next) => {
  if (!c.env.ADMIN_GUARD) {
    log.error('admin_guard_binding_absent_hard_fail', { request_id: c.get('request_id') });
    return c.json(errorResponse('SERVICE_UNAVAILABLE', 'Admin service unavailable'), 503);
  }
  return next();
});

// M-20 equivalent: fail closed when ADMIN_GUARD DO is absent (covers /api/admin/* including login)
app.use('/api/admin/*', async (c, next) => {
  if (!c.env.ADMIN_GUARD) {
    log.error('admin_guard_binding_absent_hard_fail', { request_id: c.get('request_id') });
    return c.json(errorResponse('SERVICE_UNAVAILABLE', 'Admin service unavailable'), 503);
  }
  return next();
});

// ─── Admin MCP Endpoint ───────────────────────────────────────────────────────
// Serves admin suite tools only. Requires a valid X-Admin-Key header.
// Admin tool schemas are invisible to callers that cannot pass this gate —
// list_tools on /mcp will never surface admin operations.
//
// Auth uses the same checkAdminAuth used by individual admin tool calls:
// constant-time comparison + KV-backed rate limiting (3 failures / 15 min / IP).
// @security P1 — Admin Tool Registration (Additional Issue A)
app.all('/admin/mcp', async (c) => {
  const coldStart = await runColdStartChecks(c, 'admin');
  if (coldStart) return coldStart;

  const ip = getClientIp(c) ?? 'no-ip';

  // IP-level rate limit (same as /mcp, tighter at 10 req/s — admin traffic is low-volume)
  const rl = await checkRateLimit(c.env.SESSION_GUARD, `admin_mcp_ip:${ip}`, 10, undefined, true);
  if (!rl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests.'), 429);
  }

  const adminKey = c.req.header('X-Admin-Key') ?? '';
  const request_id = c.get('request_id');
  const auth = await checkAdminAuth(adminKey, ip, c.env, 'mcp', request_id);
  if (!auth.ok) {
    return c.json(errorResponse(auth.code, auth.message), auth.code === 'RATE_LIMITED' ? 429 : 401);
  }

  const { createAdminMcpServer } = await import('./mcp/server');
  return handleMcpRequest(createAdminMcpServer(c.env, ip), c.req.raw);
});

// ─── Admin Cron Dispatch ──────────────────────────────────────────────────────
// Called by GitHub Actions on schedule (replaces Cloudflare cron triggers).
// IP allowlist is intentionally bypassed for this route (GitHub Actions uses
// dynamic IPs). Rate limiting and admin key auth still apply unconditionally.
app.post('/admin/run-job', async (c) => {
  const ip = getClientIp(c) ?? 'no-ip';
  const request_id = c.get('request_id');

  // Rate-limit before auth so unauthenticated callers cannot enumerate jobs at
  // high speed. 10 req/min per IP covers all legitimate cron schedules.
  const rl = await checkWindowRateLimit(c.env.SESSION_GUARD, `run_job:${ip}`, 60, 10, request_id, true);
  if (!rl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests.'), 429);
  }

  const adminKey = c.req.header('X-Admin-Key') ?? '';
  const auth = await checkAdminAuth(adminKey, ip, c.env, 'cron', request_id);
  if (!auth.ok) {
    return c.json(errorResponse(auth.code, auth.message), auth.code === 'RATE_LIMITED' ? 429 : 401);
  }

  let body: { job?: string };
  try {
    body = await c.req.json<{ job: string }>();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Invalid JSON body'), 400);
  }

  switch (body.job) {
    case 'shadow-scan':
      return c.json(await runShadowTokenScan(c.env));
    case 'weekly-hardening':
      return c.json(await runWeeklyHardening(c.env));
    case 'privacy-scrub':
      return c.json(await runPrivacyScrub(c.env));
    case 'fifo-reconciler':
      return c.json(await runFifoReconciler(c.env));
    case 'idempotency-prune':
      return c.json(await runIdempotencyPrune(c.env));
    case 'credit-expiry-warning':
      return c.json(await runCreditExpiryWarningCheck(c.env));
    default: {
      const jobLabel = typeof body.job === 'string' ? body.job : '(invalid)';
      return c.json(errorResponse('INVALID_INPUT', `Unknown job: ${jobLabel}`), 400);
    }
  }
});

// ─── Admin SPA API (Hono RPC — cookie-gated, IP-allowlisted) ─────────────────
// H-09: cookie auth (HttpOnly agent_guard_admin) gates the routes inside
// adminApiRouter; rate-limiting ensures unauthenticated callers can still reach /login.
app.route('/api/admin', adminApiRouter);

// ─── Admin SPA Catch-All  ───────────────────────────────
// Serves admin-spa/dist/index.html for browser navigation to /admin/* paths.
// Must be registered BEFORE app.route('/admin', adminRouter) so that browser
// GET requests (no cookie, no JSON content-type) receive the SPA shell
// rather than the legacy server-rendered HTML. API/MCP calls (with cookie or
// JSON content-type) pass through to adminRouter below via return next().
//
// Security model: No server-side auth check is performed here because:
//   (1) IP allowlist + admin entropy middleware gate all
//       admin/* requests before this handler runs.
//   (2) The SPA handles authentication client-side via HttpOnly cookie (H-09);
//       all API calls from the SPA are gated by the cookie middleware in adminApiRouter.
//   (3) index.html itself contains no sensitive data — only the React bundle.
//
// fallback lives in Hono routing, not wrangler
// not_found_handling.
// canonical proof is tests/admin-spa-fallback.test.ts.
app.get('/admin/*', async (c, next) => {
  // API/MCP requests (Bearer token or JSON content-type) must pass through to
  // adminRouter so bearer auth (MCP tools), and all admin_* endpoints work.
  // this is the guard that preserves the existing admin_* test suite.
  const bearer = c.req.header('Authorization');
  const contentType = c.req.header('Content-Type') ?? '';
  if (bearer || contentType.includes('application/json')) {
    return next();
  }

  const url = new URL(c.req.url);
  const pathname = url.pathname;

  // Static asset requests (contain a file extension) → delegate to ASSETS binding.
  // This matches Vite's hashed output files like /admin/assets/index-abc123.js.
  // The check is on the LAST path segment to avoid false positives on path params.
  // IMPORTANT: Strip the /admin prefix before forwarding to ASSETS because the
  // binding serves files relative to admin-spa/dist/ (root is /), not /admin/.
  const lastSegment = pathname.substring(pathname.lastIndexOf('/') + 1);
  if (lastSegment.includes('.')) {
    const assetPath = pathname.replace(/^\/admin/, '') || '/';
    const assetReq = new Request(new URL(assetPath, url.origin), {
      method: 'GET',
      headers: c.req.raw.headers,
    });
    const assetRes = await c.env.ASSETS!.fetch(assetReq);
    // Cloudflare Workers ASSETS binding returns 404 for missing files in production.
    // Miniflare (test environment) may return 500 for missing assets — normalise to 404.
    if (!assetRes.ok && assetRes.status !== 304) {
      return new Response(null, { status: 404 });
    }
    // UAT fix (2026-04-29): ASSETS binding returns an immutable Response.
    // Middleware (requestIdMiddleware, securityHeadersMiddleware) sets headers after next()
    // and throws "Can't modify immutable headers" if we return the raw ASSETS response.
    // Wrap in a new mutable Response so downstream middleware can set X-Request-Id etc.
    const wrappedHeaders = new Headers(assetRes.headers);
    // hashed assets under /admin/assets/* are content-addressed
    // by Vite (e.g. AllowlistsPage-NJcz4Y02.js). They are guaranteed never to
    // change for a given hash, so mark them immutable for browser caching
    // Cloudflare's recommended pattern for fingerprinted assets:
    // https://developers.cloudflare.com/workers/static-assets/headers
    if (assetPath.startsWith('/assets/')) {
      wrappedHeaders.set('Cache-Control', 'public, max-age=31536000, immutable');
    }
    return new Response(assetRes.body, {
      status: assetRes.status,
      headers: wrappedHeaders,
    });
  }

  // SPA route (no extension) → serve index.html from the assets bundle.
  const indexReq = new Request(new URL('/index.html', url.origin), {
    method: 'GET',
    headers: c.req.raw.headers,
  });
  const indexRes = await c.env.ASSETS!.fetch(indexReq);
  // Handle 304 Not Modified: body is null, so return a minimal 304 that still
  // includes the CSP header so browsers that cached a pre-Phase-12 response
  // (with unsafe-inline) will adopt the new policy on the next full fetch.
  if (indexRes.status === 304) {
    return new Response(null, {
      status: 304,
      headers: {
        'Content-Security-Policy': ADMIN_CSP,
        // COOP isolates the admin browsing context from any cross-origin opener — the admin
        // dashboard shows key/customer data and uses redirect-based auth only (no popup/opener),
        // so same-origin is safe. COEP is intentionally omitted (would break subresource loads).
        'Cross-Origin-Opener-Policy': 'same-origin',
      },
    });
  }
  const headers = new Headers(indexRes.headers);
  if (!headers.get('content-type')?.includes('text/html')) {
    headers.set('content-type', 'text/html; charset=utf-8');
  }
  // Apply admin CSP — the adminRouter middleware is bypassed for SPA routes,
  // so we set it here. Defined in src/lib/csp.ts — shared with src/routes/admin.ts
  // (fully closed).
  headers.set('Content-Security-Policy', ADMIN_CSP);
  // COOP: isolate the admin browsing context from cross-origin openers (defense-in-depth for
  // an SPA that renders sensitive key/customer data). Safe here — admin auth is redirect-based
  // with no window.opener/postMessage usage. COEP omitted by design (would break subresources).
  headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  return new Response(indexRes.body, {
    status: indexRes.status,
    headers,
  });
});

// ─── Admin UI (API routes, MCP tools, server-rendered pages) ─────────────────
// Bearer-authenticated and JSON API calls reach adminRouter here.
app.route('/admin', adminRouter);

// ─── Durable Object exports ───────────────────────────────────────────────────
// Cloudflare requires these classes to be exported by name from the Worker
// entrypoint so the runtime can instantiate them from wrangler.toml bindings.
// admin-worker owns AdminGuardDO; SessionGuardDO belongs to api-worker.
export { AdminGuardDO } from './durable-objects/admin-guard';
export { AuditLogDO } from './durable-objects/audit-log';

// ─── Export: HTTP fetch (no scheduled — admin crons POST to /admin/run-job) ───
export default { fetch: app.fetch.bind(app) };
// No scheduled() handler — admin-worker has no Cloudflare cron triggers.
// Cron-triggered jobs POST to /admin/run-job via GitHub Actions (crons.yml).
