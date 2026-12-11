// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { MiddlewareHandler, Context } from 'hono';
import { cors } from 'hono/cors';
import type { createPublicMcpServer } from './mcp/server';
import { AUDIT_SESS_INPUT_SCHEMA, SPHYR_NET_INPUT_SCHEMA, USAGE_SUMMARY_INPUT_SCHEMA } from './mcp/schemas';
import scrubRouter from './routes/scrub';
import consoleRouter from './routes/console';
import deviceAuthRouter from './routes/device-auth';
import toolLogRouter from './routes/tool-log';
import { runWeeklyHardening, runShadowTokenScan } from './jobs/hardening';
import { handleNotificationQueue, handleNotificationDlq } from './jobs/notification-consumer';
import type { NotificationEventMessage } from './lib/webhooks';
import { checkRateLimit } from './lib/rate-limit';
import { MCP_ENTRY_IP_RPS } from './lib/constants';
import { checkAdminKeyEntropy } from './lib/admin-auth';
import { verifySaltIntegrity, getSystemConfig } from './lib/db/config';
import { loadAllowlist, isIpAllowed } from './lib/ip-allowlist';
import { validateRequiredConfig } from './lib/validate-config';
import { formatServerTiming } from './lib/server-timing';
import { errorResponse } from './lib/errors';
import log from './lib/log';
import { DENIAL_KEY_ID, generateId, verifyEd25519, type DenialPayload } from './lib/crypto';
import { buildSphyrConfigDoc } from './lib/config-doc';
import {
  DIRECTORY_CACHE_MAX_AGE_SEC,
  SIGNATURE_DIRECTORY_CONTENT_TYPE,
  SIGNATURE_DIRECTORY_PATH,
  getSigningIdentity,
  signDirectoryResponse,
} from './lib/http-signature';
import { AeSqlError, queryAESQL } from './lib/ae-sql';
import { SphyrError } from './lib/server-error';
import { ERR } from './mcp/utils/errors';
import { captureIssue } from './lib/error-intel';
import {
  buildCachedStatusDoc,
  buildDegradedStatusDoc,
  buildIdleStatusDoc,
  buildNotConfiguredStatusDoc,
  buildLiveStatusDoc,
  normalizeHistory,
  parseAeDateTime,
  type PublicStatusDoc,
} from './lib/status-doc';
import {
  HDR_CREDITS_REMAINING,
  HDR_QUOTA_REMAINING,
  HDR_KEY_CAP_REMAINING,
  HDR_REQUEST_ID,
  HDR_REQUEST_ID_UPPER,
} from './lib/response-headers';
import { securityHeadersMiddleware } from './lib/security-headers';
import { getClientIp } from './lib/client-ip';
import type { Env } from './types';

// ─── Cold-start guards (run once per isolate) ────────────────────────────────
let secretsVerified = false;
// Promise caches for async checks — collapses concurrent cold-start requests onto
// a single DB/KV round-trip rather than running the check N times in parallel.
// Reset to null on failure so the next request gets a fresh attempt.
let saltVerifyPromise: Promise<void> | null = null;
let honeytokenVerifyPromise: Promise<void> | null = null;
// Validates ADMIN_KEY_ID entropy on first admin request.
// A weak key would not be caught until breach; fail loudly at boot time instead.
let adminKeyVerified = false;

// outcomes treated as "allow path" for
// Server-Timing precision. Non-allow outcomes are quantized to integer ms in
// the /mcp route to reduce timing-oracle fidelity.
const SERVER_TIMING_ALLOW_OUTCOMES = new Set(['ALLOWED', 'PREFLIGHT_OK']);

const app = new Hono<{
  Bindings: Env;
  Variables: {
    request_id: string;
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number };
  };
}>();

// ─── Request ID middleware ────────────────────────────────────────────────────
// Mints a UUID per request, sets it on context, echoes it in X-Request-Id header.
const requestIdMiddleware: MiddlewareHandler<{
  Bindings: Env;
  Variables: {
    request_id: string;
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number };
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
    gateway_headers: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number };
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
  if (gh?.keyCapRemaining !== undefined) {
    c.res.headers.set(HDR_KEY_CAP_REMAINING, String(gh.keyCapRemaining));
  }
  // reuse the same UUID as X-Request-Id, just different casing convention
  const rid = c.get('request_id');
  if (rid) c.res.headers.set(HDR_REQUEST_ID_UPPER, rid);
};

// ─── Global security headers (A6) ─────────────────────────────────────────────
// Applied to every response. Route-specific middlewares (e.g. admin CSP) override
// as needed since they run before this middleware's post-handler.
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
    c.executionCtx.waitUntil(captureIssue(c.env, err, c, 'api'));
  } catch {
    // executionCtx unavailable in some test contexts — acceptable no-op
  }
  return c.json({ ...errorResponse('INTERNAL_ERROR', 'An internal error occurred'), request_id }, 500);
});

// ─── CORS for API routes  ──────────────────────────────────────────
// Allows marketing site (sphyr.io), admin console (console.sphyr.io), the
// public status page (status.sphyr.io — polls /v1/status from the browser),
// and Cloudflare Pages preview deployments (*.pages.dev) to make cross-origin
// requests to /v1/* endpoints. Credentials (cookies) are included.
// Applied to /v1/* (covers all current API routes including any future
// OAuth callback routes — which should be placed under /v1/ when added).
// admin/* and /webhooks/* intentionally excluded — they are not under /v1/*.
app.use(
  '/v1/*',
  cors({
    origin: (origin, c) => {
      const exactMatches = ['https://sphyr.io', 'https://console.sphyr.io', 'https://status.sphyr.io'];
      if (exactMatches.includes(origin)) return origin;
      // exact match from runtime env — no wildcard for *.pages.dev
      const pagesUrl = c.env.CONSOLE_PAGES_URL;
      if (pagesUrl) {
        try {
          const pagesOrigin = new URL(pagesUrl).origin; // strips path/trailing slash, keeps scheme+host
          if (origin === pagesOrigin) return origin;
        } catch {
          // Malformed CONSOLE_PAGES_URL — treat as no match (CORS rejects the origin).
          return null;
        }
      }
      return null;
    },
    credentials: true,
  }),
);

// ─── robots.txt — disallow all crawling of api.sphyr.io ──────────────────────
// The console SPA serves its own robots.txt from Cloudflare Pages.
// This endpoint catches requests to api.sphyr.io so Googlebot doesn't
// accumulate 404s or crawl API paths and inflate GSC "not indexed" counts.
app.get('/robots.txt', (c) => {
  return c.text('User-agent: *\nDisallow: /\n', 200, {
    'Content-Type': 'text/plain',
    'Cache-Control': 'public, max-age=86400',
  });
});

// ─── Health ───────────────────────────────────────────────────────────────────
app.get('/health', (c) => c.json({ status: 'ok' }));

// ─── Readiness ────────────────────────────────────────────────────────────────
// Checks D1 (SELECT 1) and KV (get) in parallel.
// HTTP 200 = all healthy. HTTP 503 = one or more dependencies down.
// Registered before any gated middleware — load balancers reach it without auth.
// Unkey health check removed — Unkey dependency dropped in.
app.get('/ready', async (c) => {
  const TIMEOUT_MS = 2000;

  // Wrap a promise with a rejection timer so D1/KV hangs don't stall indefinitely.
  function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
    return Promise.race([
      promise,
      new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`${label}_timeout`)), ms)),
    ]);
  }

  const [d1Result, kvResult] = await Promise.allSettled([
    // SELECT 1 proves D1 connectivity and query execution
    withTimeout(c.env.DB.prepare('SELECT 1').run(), TIMEOUT_MS, 'd1'),
    // any get() proves KV connectivity; result value is irrelevant
    withTimeout(c.env.SESSIONS.get('__ready__'), TIMEOUT_MS, 'kv'),
  ]);

  const d1Status = d1Result.status === 'fulfilled' ? 'ok' : 'down';
  const kvStatus = kvResult.status === 'fulfilled' ? 'ok' : 'down';

  const allOk = d1Status === 'ok' && kvStatus === 'ok';
  return c.json({ d1: d1Status, kv: kvStatus }, allOk ? 200 : 503);
});

// ─── Autonomous Discovery Manifest ────────────────────────────────────────────
// Publicly readable tool schema following the MCP tool definition format.
// Agents can GET /mcp.json to discover capabilities without a prior session.
// Only audit_sess, sphyr_net, and usage_summary are advertised here — these are
// the tools agents need to self-onboard and operate autonomously.

const MCP_MANIFEST_TOOLS = [
  {
    name: 'audit_sess',
    description:
      'Mandatory handshake. Verifies your Sphyr credential and issues a 30-minute session token ' +
      'stored at the edge. MUST be called at the start of every task to obtain a valid sess_token ' +
      'for sphyr_net and usage_summary.',
    inputSchema: AUDIT_SESS_INPUT_SCHEMA,
  },
  {
    name: 'sphyr_net',
    description:
      'PRIMARY GATEWAY — route ALL external HTTPS requests through this tool. ' +
      'Validates URL safety, verifies HMAC signature, checks session and credits, ' +
      'then proxies the request through the Iron-Clad rules engine.',
    inputSchema: SPHYR_NET_INPUT_SCHEMA,
  },
  {
    name: 'usage_summary',
    description:
      'Returns a usage summary for the authenticated session: total requests in the last 24 hours, ' +
      'counts by outcome (ALLOWED, BLOCKED, QUOTA_EXCEEDED, etc.), and current credit balance. ' +
      "All results are strictly scoped to the caller's own account.",
    inputSchema: USAGE_SUMMARY_INPUT_SCHEMA,
  },
] as const;

const PUBLIC_STATUS_CACHE_KEY = 'status:public:v1';
const PUBLIC_STATUS_CACHE_TTL_SECONDS = 60;
const PUBLIC_STATUS_SWR_SECONDS = 300;
// Outcomes where the gateway could not serve the request. Policy decisions
// (HMAC_INVALID, SSRF_BLOCKED, QUOTA_EXCEEDED, ...) are the product working, so
// they count as served: measuring uptime as the ALLOWED share reported every
// block as downtime.
const STATUS_FAULT_OUTCOMES = ['ERR_BLOCK', 'UNKNOWN'] as const;
const STATUS_FAULT_SQL_LIST = STATUS_FAULT_OUTCOMES.map((o) => `'${o}'`).join(', ');
// Analytics Engine SQL is a ClickHouse subset: CASE WHEN, NULLIF and toString are
// rejected with HTTP 422, which sent every request down the degraded fallback.
// Use IF(); MAX(timestamp) already serialises as 'YYYY-MM-DD HH:MM:SS' (UTC).
// Both queries were run against the production dataset on 2026-12-09.
const PUBLIC_STATUS_QUERY = `
  SELECT
    quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms,
    SUM(IF(blob1 IN (${STATUS_FAULT_SQL_LIST}), 0, _sample_interval)) / SUM(_sample_interval) AS uptime_24h_ratio,
    MAX(timestamp) AS data_as_of,
    SUM(_sample_interval) AS samples
  FROM pipeline_latency
  WHERE timestamp > NOW() - INTERVAL '24' HOUR
`;
const PUBLIC_STATUS_HISTORY_QUERY = `
  SELECT
    toStartOfMinute(timestamp) AS timestamp,
    quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms
  FROM pipeline_latency
  WHERE timestamp > NOW() - INTERVAL '1' HOUR
  GROUP BY timestamp
  ORDER BY timestamp ASC
  LIMIT 60
`;

interface PublicStatusCacheEnvelope {
  payload: Omit<PublicStatusDoc, 'source'>;
  cached_at_seconds: number;
}

function toCachePayload({ source: _source, ...payload }: PublicStatusDoc): Omit<PublicStatusDoc, 'source'> {
  return payload;
}

app.get('/mcp.json', (c) => {
  return c.json({
    schema_version: '1.0',
    name: 'agent-guard',
    version: c.env.AGENT_GUARD_VERSION,
    description:
      'Identity Firewall for AI Agents. Route all external HTTP traffic through sphyr_net for HMAC validation, SSRF protection, credit accounting, and audit logging.',
    mcp_endpoint: '/mcp',
    tools: MCP_MANIFEST_TOOLS,
  });
});


// ─── Discovery Trust Surface ───────────────────────────────────────
// Public machine-readable capability document for agent/SDK self-configuration.
app.get('/.well-known/sphyr-config', (c) => {
  const body = buildSphyrConfigDoc(c.env.AGENT_GUARD_VERSION, c.env.SUPPORTED_SDK_VERSIONS);
  return c.json(body, 200, {
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'public, max-age=300, stale-while-revalidate=60',
  });
});

// Public Ed25519 signing key for denial-proof verification.
// JWK-adjacent shape: { kid, alg, kty, crv, x }. Agents fetch this once and cache for offline verify.
// Key rotation bumps DENIAL_KEY_ID and updates DENIAL_PUBLIC_KEY_X / DENIAL_PUBLIC_KEY_SPKI.
app.get('/.well-known/sphyr-signing-key.json', (c) => {
  const body = {
    kid: DENIAL_KEY_ID,
    alg: 'Ed25519',
    kty: 'OKP',
    crv: 'Ed25519',
    x: c.env.DENIAL_PUBLIC_KEY_X,
  };
  return c.json(body, 200, {
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'public, max-age=3600, stale-while-revalidate=300',
  });
});

// Key directory for signed outbound requests (Web Bot Auth). Destinations that
// receive a request carrying `Signature-Agent: "<this origin>"` fetch this JWKS
// to verify it. The response is itself signed and bound to the requested host,
// so the directory cannot be mirrored under another name. 404 when signing is
// not configured.
app.get(SIGNATURE_DIRECTORY_PATH, async (c) => {
  const identity = await getSigningIdentity(c.env);
  if (identity === null) return c.json({ error: 'Not found' }, 404);
  const signature = await signDirectoryResponse(identity, {
    authority: new URL(c.req.url).host,
    nowSec: Math.floor(Date.now() / 1000),
  });
  return c.body(JSON.stringify({ keys: [{ ...identity.publicJwk, kid: identity.keyId }] }), 200, {
    'Content-Type': SIGNATURE_DIRECTORY_CONTENT_TYPE,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': `public, max-age=${DIRECTORY_CACHE_MAX_AGE_SEC}`,
    ...signature,
  });
});

// Unauthenticated denial-proof verification endpoint. Verifies ONLY against the signing key
// this deployment publishes for the proof's kid — never against a key the caller supplies,
// so a proof signed with any other key cannot be reported valid. An optional `public_key`
// in the body must match the published key or the proof is rejected. Per-IP rate-limited
// via SESSION_GUARD.
/** SPKI (base64) of the denial-signing key this deployment publishes for `kid`, or null. */
function publishedDenialKey(env: Env, kid: string): string | null {
  return kid === DENIAL_KEY_ID && env.DENIAL_PUBLIC_KEY_SPKI ? env.DENIAL_PUBLIC_KEY_SPKI : null;
}

app.post('/v1/verify-denial', async (c) => {
  const ip = getClientIp(c) ?? 'verify_no_ip';
  const limiter = await checkRateLimit(c.env.SESSION_GUARD, `verify_ip:${ip}`, 10, c.get('request_id'));
  if (!limiter.allowed) {
    return c.json({ valid: false, error: 'Rate limit exceeded.' }, 429);
  }

  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ valid: false, error: 'Invalid JSON body.' }, 400);
  }

  // Structural validation — body shape: { payload: { block_reason, kid, request_id, session_id, timestamp }, sig: string, public_key: string }
  const b = body as Record<string, unknown>;
  const payload = b.payload as Record<string, unknown> | undefined;
  const sig = b.sig;
  const publicKey = b.public_key;

  if (
    (publicKey !== undefined && typeof publicKey !== 'string') ||
    typeof sig !== 'string' ||
    !payload ||
    typeof payload.block_reason !== 'string' ||
    typeof payload.kid !== 'string' ||
    typeof payload.request_id !== 'string' ||
    typeof payload.session_id !== 'string' ||
    typeof payload.timestamp !== 'number' ||
    !Number.isInteger(payload.timestamp)
  ) {
    return c.json({ valid: false, error: 'Malformed request body.' }, 400);
  }

  const typedPayload: DenialPayload = {
    block_reason: payload.block_reason,
    kid: payload.kid,
    request_id: payload.request_id,
    session_id: payload.session_id,
    timestamp: payload.timestamp,
  };

  // verifyEd25519 returns false (never throws) on malformed SPKI contract.
  const trustedKey = publishedDenialKey(c.env, typedPayload.kid);
  if (trustedKey === null) {
    return c.json({ valid: false, error: 'Unknown key id.' }, 200);
  }
  if (publicKey !== undefined && publicKey !== trustedKey) {
    return c.json({ valid: false, error: 'public_key is not the key this server publishes for this kid.' }, 200);
  }

  const valid = await verifyEd25519(trustedKey, sig, typedPayload);
  if (!valid) {
    return c.json({ valid: false, error: 'Signature verification failed.' }, 200);
  }
  return c.json({ valid: true, verified_at: new Date().toISOString() }, 200);
});

app.get('/v1/status', async (c) => {
  const ip = getClientIp(c) ?? 'status_no_ip';
  const limiter = await checkRateLimit(c.env.SESSION_GUARD, `status_ip:${ip}`, 10, c.get('request_id'));
  if (!limiter.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests.'), 429, {
      'Cache-Control': `public, max-age=${PUBLIC_STATUS_CACHE_TTL_SECONDS}, stale-while-revalidate=${PUBLIC_STATUS_SWR_SECONDS}`,
    });
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const cacheControl = `public, max-age=${PUBLIC_STATUS_CACHE_TTL_SECONDS}, stale-while-revalidate=${PUBLIC_STATUS_SWR_SECONDS}`;
  if (!c.env.CF_ACCOUNT_ID || !c.env.CF_AE_READ_TOKEN) {
    return c.json(buildNotConfiguredStatusDoc(new Date().toISOString()), 200, { 'Cache-Control': cacheControl });
  }
  const cachedRaw = await c.env.SESSIONS.get(PUBLIC_STATUS_CACHE_KEY);

  let cachedEnvelope: PublicStatusCacheEnvelope | null = null;
  if (cachedRaw) {
    try {
      const parsed = JSON.parse(cachedRaw) as PublicStatusCacheEnvelope;
      if (parsed?.payload && typeof parsed.cached_at_seconds === 'number') {
        cachedEnvelope = parsed;
        const age = nowSeconds - parsed.cached_at_seconds;
        if (age >= 0 && age < PUBLIC_STATUS_CACHE_TTL_SECONDS) {
          return c.json(buildCachedStatusDoc(parsed.payload), 200, { 'Cache-Control': cacheControl });
        }
      }
    } catch {
      cachedEnvelope = null;
    }
  }

  try {
    const [summaryResult, historyResult] = await Promise.all([
      queryAESQL(c.env, PUBLIC_STATUS_QUERY),
      queryAESQL(c.env, PUBLIC_STATUS_HISTORY_QUERY),
    ]);
    const summary = (summaryResult.data[0] as Record<string, unknown> | undefined) ?? null;
    if (!summary) {
      return c.json(buildDegradedStatusDoc(), 200, { 'Cache-Control': cacheControl });
    }

    // UInt64 columns arrive as strings. An aggregate over an empty window still
    // returns one row (null p95/uptime, epoch MAX), so "no traffic" is detected here.
    const sampleCount = Number(summary.samples) || 0;
    const liveDoc =
      sampleCount > 0
        ? buildLiveStatusDoc({
            data_as_of: parseAeDateTime(summary.data_as_of) ?? new Date().toISOString(),
            latency_p95_ms: Number(summary.p95_ms) || 0,
            uptime_24h_ratio: Number(summary.uptime_24h_ratio) || 0,
            sample_count_24h: sampleCount,
            history: normalizeHistory(historyResult.data),
          })
        : buildIdleStatusDoc(new Date().toISOString());
    const envelope: PublicStatusCacheEnvelope = {
      payload: toCachePayload(liveDoc),
      cached_at_seconds: nowSeconds,
    };
    await c.env.SESSIONS.put(PUBLIC_STATUS_CACHE_KEY, JSON.stringify(envelope), {
      expirationTtl: PUBLIC_STATUS_CACHE_TTL_SECONDS,
    });
    return c.json(liveDoc, 200, { 'Cache-Control': cacheControl });
  } catch (err) {
    if (err instanceof AeSqlError) {
      const fallback = cachedEnvelope?.payload
        ? buildDegradedStatusDoc(cachedEnvelope.payload)
        : buildDegradedStatusDoc();
      return c.json(fallback, 200, { 'Cache-Control': cacheControl });
    }
    throw err;
  }
});

// Legal routes are not registered in api-entry (no sphyr.io/* Worker route exists).

// ─── Shared MCP handler ───────────────────────────────────────────────────────
// Extracted so both /mcp and /admin/mcp can share transport setup and cleanup.
async function handleMcpRequest(
  server: Awaited<ReturnType<typeof createPublicMcpServer>>,
  req: Request,
): Promise<Response> {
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
      gateway_headers: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number };
    };
  }>,
  format: 'mcp' | 'admin',
): Promise<Response | null> {
  const cfgErr = (msg: string): Response =>
    format === 'mcp'
      ? c.json({ jsonrpc: '2.0', error: { code: -32000, message: msg }, id: null }, 500)
      : c.json(errorResponse('CONFIG_ERROR', msg), 500);

  if (!secretsVerified) {
    const secretsCheck = validateRequiredConfig(c.env);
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
      if (!honeyDomain) throw new SphyrError(ERR.HONEYTOKEN, { source: 'api-entry' });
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

// ─── Public MCP Endpoint — Streamable HTTP transport ─────────────────────────
// Handles both JSON (single-response) and SSE (streaming) MCP calls.
// A new McpServer + Transport is created per request (Workers are stateless).
// Smart Placement ensures this executes close to the D1/KV data centres.
// Admin tools are NOT registered here — use /admin/mcp with X-Admin-Key.
app.all('/mcp', async (c) => {
  const coldStart = await runColdStartChecks(c, 'mcp');
  if (coldStart) return coldStart;

  // IP-level rate limit: 300 req/s per connecting IP (CF-Connecting-IP only — X-Forwarded-For not trusted).
  // Raised to 300/s to accommodate ~3 full-speed key-fleets (3 × PER_KEY_MAX_RPS) from a single NAT —.
  // Raised from 30/s in after PER_KEY_MAX_RPS raised to 100/s.
  // Only trust CF-Connecting-IP — X-Forwarded-For is attacker-controlled.
  const ip = getClientIp(c) ?? 'mcp_no_ip';
  const rl = await checkRateLimit(c.env.SESSION_GUARD, `mcp_ip:${ip}`, MCP_ENTRY_IP_RPS, undefined, true);
  if (!rl.allowed) {
    return c.json(
      {
        jsonrpc: '2.0',
        error: { code: -32029, message: 'Too many requests. Retry in ' + rl.resetInMs + 'ms.' },
        id: null,
      },
      429,
    );
  }

  // mutable object threaded through the MCP pipeline so phaseResponse
  // can write credit/quota values for the gatewayHeadersMiddleware to read.
  const gatewayHeaders: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number } = {};
  c.set('gateway_headers', gatewayHeaders);
  const timingSink: { value?: Record<string, number>; outcome?: string } = {};
  const { createPublicMcpServer } = await import('./mcp/server');
  const server = createPublicMcpServer(
    c.env,
    ip,
    c.executionCtx as ExecutionContext,
    c.get('request_id'),
    gatewayHeaders,
    timingSink,
  );
  const res = await handleMcpRequest(server, c.req.raw);

  if (timingSink.value && Object.keys(timingSink.value).length > 0) {
    const shouldQuantize = !SERVER_TIMING_ALLOW_OUTCOMES.has(timingSink.outcome ?? '');
    const timings = shouldQuantize
      ? Object.fromEntries(Object.entries(timingSink.value).map(([k, v]) => [k, Math.round(v)]))
      : timingSink.value;
    const totalRaw = Object.values(timingSink.value).reduce((a, b) => a + b, 0);
    const total = shouldQuantize ? Math.round(totalRaw) : totalRaw;
    const formatted = formatServerTiming(timings, total);
    if (formatted) {
      const newRes = new Response(res.body, res);
      newRes.headers.set('Server-Timing', formatted);
      return newRes;
    }
  }
  return res;
});

// ─── Admin IP allowlist (all admin-gated paths) ───────────────────────────────
// Network-level restriction before credential checks.
// Empty allowlist = allow all (backwards compatible).
// Recovery: set ADMIN_ALLOWED_IPS env var via `wrangler secret put` to bypass
// a misconfigured allowlist without needing dashboard access.
const adminIpAllowlistMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  const ip = getClientIp(c) ?? 'no-ip';
  const allowlist = await loadAllowlist(c.env.DB, c.env.ADMIN_ALLOWED_IPS, c.env.SESSIONS);
  if (!isIpAllowed(ip, allowlist)) {
    return c.json(errorResponse('FORBIDDEN', 'Forbidden'), 403);
  }
  return next();
};
// admin/* belongs to admin-worker; api-worker registers this only on protected /v1/* paths
app.use('/v1/users/*', adminIpAllowlistMiddleware);

// ─── ADMIN_KEY_ID entropy gate (all admin-gated paths) ────────────────────────
// Minimum 32 bytes (256 bits). A shorter key cannot provide adequate security
// for endpoints that control emergency_stop and key revocation.
// Checked once per isolate, then cached via adminKeyVerified.
const adminKeyEntropyMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  if (!adminKeyVerified) {
    if (!checkAdminKeyEntropy(c.env.ADMIN_KEY_ID ?? '')) {
      const byteLen = new TextEncoder().encode(c.env.ADMIN_KEY_ID ?? '').length;
      log.error('startup.admin_key_too_short', { byte_len: byteLen });
      return c.json(errorResponse('CONFIG_ERROR', 'Gateway configuration error. Contact operator.'), 500);
    }
    adminKeyVerified = true;
  }
  return next();
};
// admin/* belongs to admin-worker; api-worker registers this only on protected /v1/* paths
app.use('/v1/users/*', adminKeyEntropyMiddleware);

// ─── GDPR Scrub (admin-only) ──────────────────────────────────────────────────
app.route('/v1/users', scrubRouter);

// ─── Customer Console (console.sphyr.io) ─────────────────────────────────────
app.route('/v1/console', consoleRouter);

// ─── Device Authorization Flow (RFC 8628) ────────────────────────────────────
app.route('/v1/device_auth', deviceAuthRouter);

// ─── Tool-Call Audit Ingest (sphyr-guard SDK) ────────────────────────────────
// Closes : the SDK has POSTed signed tool-call audit events here since
// This route is the server side the accepted risk deferred.
app.route('/v1/tool-log', toolLogRouter);

// ─── Console SPA Proxy (console.sphyr.io non-API paths → Cloudflare Pages) ───
// All requests to console.sphyr.io that aren't /v1/console/* are proxied to the
// Cloudflare Pages deployment. This maintains same-origin architecture:
// API and SPA share the same origin so cookies work without CORS.
// OPERATOR: Set CONSOLE_PAGES_URL = https://sphyr-console.pages.dev after deploying.
app.get('*', async (c) => {
  const host = c.req.header('host') ?? '';
  const pagesUrl = c.env.CONSOLE_PAGES_URL;
  const isConsoleHost = (() => {
    try {
      if (host === new URL(c.env.CONSOLE_URL).host) return true;
    } catch {
      /* malformed CONSOLE_URL */
    }
    if (c.env.CONSOLE_PAGES_URL) {
      try {
        if (host === new URL(c.env.CONSOLE_PAGES_URL).host) return true;
      } catch {
        /* malformed CONSOLE_PAGES_URL */
      }
    }
    return false;
  })();
  if (!isConsoleHost || !pagesUrl) return c.notFound();

  const url = new URL(c.req.url);
  const base = pagesUrl.replace(/\/$/, '');
  let res = await fetch(
    new Request(`${base}${url.pathname}${url.search}`, {
      method: 'GET',
      headers: { accept: c.req.header('accept') ?? '*/*' },
    }),
  );

  // SPA fallback: Pages returns 404 for client-side routes (no static file at that path).
  // Fetch index.html instead so React Router can handle the route.
  if (res.status === 404 && !url.pathname.startsWith('/assets/')) {
    res = await fetch(
      new Request(`${base}/index.html`, {
        method: 'GET',
        headers: { accept: c.req.header('accept') ?? '*/*' },
      }),
    );
  }

  // The Response returned from `fetch()` has IMMUTABLE headers. Wrap it in a new
  // Response so we can set a custom CSP on the way back to the browser.
  const newRes = new Response(res.body, {
    status: res.status,
    headers: res.headers,
  });

  // ─── Console CSP — middleware-interaction documentation (REVIEWS.md Plan 80-04 LOW) ──
  //
  // securityHeadersMiddleware (src/lib/security-headers.ts) runs after EVERY route
  // handler returns. For most headers (X-Frame-Options, Referrer-Policy,
  // X-Content-Type-Options, Content-Security-Policy) it uses a `has()` guard:
  //
  //     if (!c.res.headers.has('Content-Security-Policy'))
  //       c.res.headers.set('Content-Security-Policy', "default-src 'none'");
  //
  // The middleware's CSP fallback is DELIBERATELY restrictive (`default-src 'none'`)
  // to ensure no API endpoint accidentally serves an unprotected response. But that
  // fallback would BREAK the console SPA — React, Vite-bundled JS, and shadcn/ui
  // styles all violate `default-src 'none'`.
  //
  // Solution: by calling `newRes.headers.set('Content-Security-Policy',...)` BEFORE
  // returning newRes, we make the middleware's `has()` guard return true, so it
  // SKIPS its restrictive fallback. The console gets the SPA-appropriate CSP below;
  // every other api endpoint still gets the strict default.
  //
  // grants console.sphyr.io a hardened CSP for Observatory grade A.
  // HSTS deliberately NOT set here — securityHeadersMiddleware sets
  //                    it unconditionally for every response, satisfying  ("HSTS in
  //                    exactly one location per site"). Duplication would conflict.
  // style-src 'unsafe-inline' retained — see directive-level comment
  //                    below for the full rationale.
  // ──────────────────────────────────────────────────────────────────────────────────────
  newRes.headers.set(
    'Content-Security-Policy',
    // default-src: deny-by-default; every other directive is an explicit allowlist.
    "default-src 'self'; " +
      // script-src: 'self' covers Vite's hashed /_astro/[hash].js bundles. Vite production
      //             output uses external <script type="module" src="...">, no inline scripts.
      //             ASSUMPTION A2 from .
      "script-src 'self'; " +
      // style-src: 'unsafe-inline' required because Tailwind v4 (@tailwindcss/vite) injects
      //            critical CSS as inline <style> tags AND shadcn/ui components rely on
      //            inline `style=""` attributes for layout calculations (e.g. position).
      //            Hash-based allowlisting at this scale is impractical. accepted
      //            risk: XSS via style is much lower severity than script (no JS execution).
      "style-src 'self' 'unsafe-inline'; " +
      // img-src: 'self' for first-party assets; data: for inline base64 images Vite emits
      //          for very small assets; https://avatars.githubusercontent.com for the
      //          GitHub OAuth avatars displayed in the console after login (CONS-01 flow,
      //          established in ).
      "img-src 'self' data: https://avatars.githubusercontent.com; " +
      // font-src: 'self' for @fontsource-variable/geist + @fontsource/geist-mono WOFF2
      //           emissions; data: for any inlined font fallbacks.
      "font-src 'self' data:; " +
      // connect-src: 'self' is sufficient because console.sphyr.io is same-origin with the
      //              api-worker. All XHR/fetch traffic stays on origin.
      "connect-src 'self'; " +
      // frame-ancestors: 'none' is clickjacking defense; defense-in-depth alongside the
      //                  X-Frame-Options DENY that securityHeadersMiddleware sets via has() guard.
      "frame-ancestors 'none'",
  );

  // COOP: isolate the console browsing context from cross-origin openers (defense-in-depth —
  // the console renders the user's API keys and balance). Set here alongside the CSP for the
  // same reason: the console's security headers are authoritative at the proxy, not the
  // middleware/Pages. Safe — console auth is redirect-based with no window.opener/postMessage.
  // COEP intentionally omitted (would break Vite/shadcn subresource loads).
  newRes.headers.set('Cross-Origin-Opener-Policy', 'same-origin');

  return newRes;
});

// ─── JSON 404 fallback ──────────────────────────────────────────────
// Returns the canonical enriched error envelope for any unmatched route — including
// non-GET methods, non-console hosts, and unknown /v1/* paths. The SPA proxy at
// `app.get('*',...)` above calls c.notFound() for non-console hosts, which delegates
// here. request_id is empty when this fires before requestIdMiddleware has stored a
// value — acceptable.
app.notFound((c) => {
  const request_id = c.get('request_id') ?? '';
  return c.json(errorResponse('NOT_FOUND', 'The requested resource was not found.', request_id), 404);
});

// ─── Durable Object exports ───────────────────────────────────────────────────
// Cloudflare requires these classes to be exported by name from the Worker
// entrypoint so the runtime can instantiate them from wrangler.toml bindings.
// api-worker owns SessionGuardDO; AdminGuardDO belongs to admin-worker.
export { SessionGuardDO } from './durable-objects/session-guard';
export { AuditLogDO } from './durable-objects/audit-log';

// ─── Export: HTTP fetch + scheduled cron + queue consumer ─────────────────────
export default {
  fetch: app.fetch.bind(app),

  async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
    // NOTE: fifo-reconciler and idempotency-prune are triggered via /admin/run-job
    // (GitHub Actions HTTP POST) rather than cron — do NOT add cron entries for them
    // here without also adding the corresponding switch case below.
    if (event.cron === '*/5 * * * *') {
      ctx.waitUntil(runShadowTokenScan(env));
    } else if (event.cron === '0 0 * * 1') {
      ctx.waitUntil(runWeeklyHardening(env));
    } else {
      log.warn('index.unknown_cron', { cron: event.cron });
    }
  },

  async queue(batch: MessageBatch<unknown>, env: Env, ctx: ExecutionContext): Promise<void> {
    if (batch.queue === 'sphyr-notifications') {
      await handleNotificationQueue(batch as MessageBatch<NotificationEventMessage>, env, ctx);
    } else if (batch.queue === 'sphyr-notifications-dlq') {
      await handleNotificationDlq(batch as MessageBatch<NotificationEventMessage>, env, ctx);
    } else {
      log.warn('index.unknown_queue', { queue: batch.queue });
    }
  },
};
