// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Context } from 'hono';
import { setCookie, getCookie, deleteCookie } from 'hono/cookie';
import { z } from 'zod';
import type { MiddlewareHandler } from 'hono';
import type { Env } from '../types';
import {
  consoleSessionMiddleware,
  buildSessionCookie,
  parseCookie,
  clearSessionCookie,
  CONSOLE_SESSION_TTL_SEC,
} from '../lib/console-auth';
import type { ConsoleSession } from '../lib/console-auth';
import { errorResponse } from '../lib/errors';
import {
  SIGNUP_BONUS_CREDITS,
  MS_PER_YEAR,
  MS_PER_30_DAYS,
  SEC_PER_DAY,
} from '../lib/constants';
import {
  generateId,
  signHmac,
  saltedHash,
  encryptHmacSecret,
  decryptHmacSecret,
  constantTimeEqual,
  generateSigningSecret,
  buildKeyring,
} from '../lib/crypto';
import { checkWindowRateLimit } from '../lib/rate-limit';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';
import { updateKeyFlags, getKeyFlags, scrubDestColumnsForUser } from '../lib/db/keys';
import { cancelKey } from '../lib/cancellation';
import { listErrorIssues, getErrorIssue, updateErrorIssueStatus } from '../lib/db/error-intel';
import { InboundSafetyMode, InboundSafetyModeSchema } from '../lib/db/statuses';
import { toMicro, fromMicro } from '../lib/db/credits';
import {
  DESTINATION_ALLOWLIST_MODES,
  decodeDestinationAllowlist,
  parseDestinationAllowlist,
  type DestinationAllowlistMode,
} from '../lib/destination-allowlist';
import {
  listWebhooks,
  createWebhook,
  deleteWebhook,
  getWebhookForDelivery,
  recordDelivery,
  rotateWebhookSecret,
  listNotificationRules,
  createNotificationRule,
  patchNotificationRule,
  deleteNotificationRule,
  getAllActiveRulesForUser,
  SUBSCRIBABLE_EVENTS,
  type WebhookEvent,
} from '../lib/db/console-webhooks';
import { emitConsoleAudit, CONSOLE_ACTION_TYPES, CONSOLE_TARGET_TYPES } from '../lib/db/console-audit';
import { encodeCursor, decodeCursor } from '../lib/cursor';
import { getClientIp } from '../lib/client-ip';
import { isWebhookUrlSafe, checkWebhookUrlSafety } from '../lib/webhooks';
import { bustAllSessionsForKey } from '../mcp/tools/admin/shared';
import { fetchGithubUserWithEmail } from '../lib/github';
import { getRuleMetadata, getRulesByCategory, getAllRuleIds, type RuleCategory } from '../lib/rules/registry';

/**
 * Accept requests from either the primary console origin (CONSOLE_URL)
 * or the Cloudflare Pages deployment origin (CONSOLE_PAGES_URL). The CORS layer
 * in api-entry.ts already allows both origins; the CSRF guards must match.
 */
function isAllowedOrigin(origin: string | undefined, env: Env): boolean {
  if (!origin) return false;
  if (origin === env.CONSOLE_URL) return true;
  if (env.CONSOLE_PAGES_URL) {
    try {
      if (origin === new URL(env.CONSOLE_PAGES_URL).origin) return true;
    } catch {
      /* malformed CONSOLE_PAGES_URL — treat as disallowed */
    }
  }
  return false;
}

// ─── Shared key-minting helper ────────────────────────────────────────────────

export class MintConsoleKeyError extends Error {
  constructor(
    public readonly kind: 'd1_failed',
    public readonly status: number,
    message: string,
    public readonly errBody?: unknown,
  ) {
    super(message);
    this.name = 'MintConsoleKeyError';
  }
}

/**
 * Mints a Sphyr console API key for `userId` with display name `keyName`.
 * D1-only: generates key_id via crypto.randomUUID() and signingSecret via
 * generateSigningSecret(); assembles credential = `sphyr_v1_${keyId}.${signingSecret}`;
 * stores AES-256-GCM encrypted signingSecret in console_keys.hmac_secret; returns the
 * single credential for one-time delivery to the user.
 *
 * Used by:
 *  - POST /v1/console/keys (user-initiated key creation)
 *  - POST /v1/console/device/approve (RFC 8628 device flow approval, CRE)
 *
 * Same business logic for both paths so device-flow users get the same signup bonus
 * and the same compensating-transaction guarantees (D1 row delete on failure).
 */
// eslint-disable-next-line max-lines-per-function -- D1-only create + TOCTOU guard + D1 batch + compensation are a single atomic mint operation
async function mintConsoleKey<V extends { request_id: string }>(
  c: Context<{ Bindings: Env; Variables: V }>,
  params: { userId: string; keyName: string },
): Promise<{ keyId: string; credential: string; is_first_key: boolean }> {
  const { userId, keyName } = params;
  const request_id = c.get('request_id');

  // Check first-key (signup-bonus eligibility) — same logic as POST /keys
  const keyCount = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM console_keys WHERE user_id = ? AND revoked_at IS NULL',
  )
    .bind(userId)
    .first<{ cnt: number }>();
  let isFirstKey = (keyCount?.cnt ?? 0) === 0;

  // D1-only key creation: generate key_id and signing secret locally.
  // No Unkey fetch required — all auth data is stored in console_keys.hmac_secret.
  const keyId = crypto.randomUUID();
  const signingSecret = generateSigningSecret(); // raw 64-hex — confidential half of the credential
  const credential = `sphyr_v1_${keyId}.${signingSecret}`;
  const now = Date.now();

  // ORPHAN-FIX: encryptHmacSecret can throw DOMException if HMAC_ENCRYPTION_KEY is
  // malformed (wrong byte length, invalid Base64). Without this catch, we would
  // leave no orphan (no Unkey key was created), but we must still abort cleanly.
  let encryptedHmacSecret: string;
  try {
    encryptedHmacSecret = await encryptHmacSecret(signingSecret, buildKeyring(c.env));
  } catch (encErr) {
    log.error('console/keys.encrypt_failed', {
      request_id,
      keyId,
      error:
        encErr instanceof SphyrError
          ? encErr
          : new SphyrError('HMAC_ENCRYPT_FAILED', {
              caught: true,
              errName: encErr?.constructor?.name ?? 'UnknownError',
            }),
    });
    throw new MintConsoleKeyError('d1_failed', 500, 'HMAC encryption failed', encErr);
  }

  // TOCTOU guard for the signup bonus — same W-03 logic as POST /keys
  if (isFirstKey) {
    const existingBonus = await c.env.DB.prepare('SELECT 1 FROM credit_purchases WHERE user_id = ? AND source = ?')
      .bind(userId, 'signup_bonus')
      .first();
    if (existingBonus !== null) {
      isFirstKey = false;
    }
  }

  const stmts: D1PreparedStatement[] = [
    c.env.DB.prepare(
      'INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(keyId, userId, keyName, encryptedHmacSecret, now),
  ];

  if (isFirstKey) {
    const microBonus = toMicro(SIGNUP_BONUS_CREDITS);
    const expiresAt = now + MS_PER_YEAR;
    // read balance_before in application layer (same as POST /keys)
    const balanceBefore =
      (
        await c.env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
          .bind(userId)
          .first<{ balance: number }>()
      )?.balance ?? 0;
    const balanceAfter = balanceBefore + microBonus;
    stmts.push(
      c.env.DB.prepare(
        `INSERT INTO credit_purchases
           (id, user_id, source, amount_microcents, balance_remaining_microcents,
            purchased_at, expires_at, created_at)
         VALUES (?, ?, 'signup_bonus', ?, ?, ?, ?, ?)`,
      ).bind(generateId(), userId, microBonus, microBonus, now, expiresAt, now),
      c.env.DB.prepare(`UPDATE credit_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ?`).bind(
        microBonus,
        now,
        userId,
      ),
      c.env.DB.prepare(
        `INSERT INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, ?, ?, 'signup_bonus', ?)`,
      ).bind(generateId(), userId, microBonus, balanceAfter, now),
    );
  }

  try {
    await c.env.DB.batch(stmts);
  } catch (dbErr) {
    // AUTHZ-VULN-01: if a concurrent request already committed the signup_bonus row,
    // the UNIQUE index on credit_purchases(user_id) WHERE source='signup_bonus' fires.
    // In that case the key INSERT is in the same batch and also rolled back — retry
    // with just the console_keys INSERT (no bonus). D1-only: no Unkey key to revoke.
    const isSignupBonusRace =
      isFirstKey &&
      dbErr instanceof Error &&
      dbErr.message.includes('UNIQUE constraint failed') &&
      dbErr.message.includes('credit_purchases');
    if (isSignupBonusRace) {
      log.warn('console/keys.signup_bonus_race_resolved', { request_id, keyId });
      await c.env.DB.prepare(
        'INSERT INTO console_keys (key_id, user_id, name, hmac_secret, created_at) VALUES (?, ?, ?, ?, ?)',
      )
        .bind(keyId, userId, keyName, encryptedHmacSecret, now)
        .run();
      return { keyId, credential, is_first_key: false };
    }
    // All other D1 failures — compensate by deleting the partially inserted row (if any).
    // D1-only: no Unkey key to revoke.
    try {
      await c.env.DB.prepare('DELETE FROM console_keys WHERE key_id = ?').bind(keyId).run();
    } catch {
      /* best-effort compensation */
    }
    log.error('console/keys.d1_batch_failed', {
      request_id,
      keyId,
      error:
        dbErr instanceof SphyrError
          ? dbErr
          : new SphyrError('CONSOLE_KEYS_D1_BATCH_FAILED', {
              caught: true,
              errName: dbErr?.constructor?.name ?? 'UnknownError',
            }),
    });
    throw new MintConsoleKeyError('d1_failed', 500, 'D1 batch failed', dbErr);
  }

  return { keyId, credential, is_first_key: isFirstKey };
}

const consoleRouter = new Hono<{ Bindings: Env; Variables: { console_user: ConsoleSession; request_id: string } }>();

// ─── OAuth next= parameter validation ───────────────────────────────────────

/**
 * Regex for same-origin path validation: permits path, query string, and fragment
 * characters commonly used in console URLs. Intentionally excludes `:` to block
 * protocol-relative references (`//evil.com` still blocked explicitly below).
 */
const NEXT_PATH_RE = /^\/[a-zA-Z0-9/_\-?&=%.]*$/;

/**
 * Maximum allowed length of a `next` path parameter (after URL-decoding).
 * Prevents KV state bloat and OAuth state parameter length abuse.

 */
const MAX_NEXT_PARAM_LENGTH = 256;

/**
 * Validates a `next` redirect path candidate for OAuth round-tripping.
 * Returns the path unchanged if it passes ALL checks; returns null otherwise.
 *
 * Checks:
 * 1. Truthy non-empty string.
 * 2. Length ≤ MAX_NEXT_PARAM_LENGTH (256 chars) — prevents KV bloat + DoS.
 * 3. Matches NEXT_PATH_RE — same-origin path chars only.
 * 4. Does NOT start with '//' — explicit guard against `//evil.com` bypass.
 *    Note: a naive `startsWith('/') && !includes('://')` check fails because `//evil.com`
 *    satisfies both conditions (no `://` literal). The explicit `!startsWith('//')` is required.
 * 5. Does NOT contain ':' — blocks `javascript:` and other protocol schemes.
 *
 * Called at BOTH store-time (/auth/github) AND use-time (/auth/callback) for defense-in-depth.
 */
function validateNextParam(next: string | null | undefined): string | null {
  if (!next || next.length === 0) return null;
  if (next.length > MAX_NEXT_PARAM_LENGTH) return null; // Length cap
  if (!NEXT_PATH_RE.test(next)) return null;
  if (next.startsWith('//')) return null; // Explicit // guard
  if (next.includes(':')) return null;
  return next;
}

// --- OAuth (no session required) ---

consoleRouter.get('/auth/github', async (c) => {
  // W-40: Per-IP rate limit — 20 requests/minute to bound KV write volume.
  const ip = getClientIp(c) ?? 'github_auth_no_ip';
  const ipRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:auth_github:${ip}`, 60, 20, undefined, true);
  if (!ipRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again later.'), 429);
  }

  const state = generateId();
  const fromParam = c.req.query('from');
  const fromCli = fromParam === 'cli';
  const fromDevice = fromParam === 'device';
  const rawPort = c.req.query('port') ?? '';
  // Server-side port range validation — reject malformed port values before storing in KV.
  // Empty port string is still allowed (CliAuthPage handles it client-side: 'cli:' state).
  if (fromCli && rawPort !== '') {
    const portNum = parseInt(rawPort, 10);
    if (!/^\d+$/.test(rawPort) || portNum < 1024 || portNum > 65535) {
      return c.json(errorResponse('INVALID_INPUT', 'Invalid port parameter'), 400);
    }
  }
  if (fromDevice) {
    const deviceCode = c.req.query('code') ?? '';
    if (!/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(deviceCode)) {
      return c.json(errorResponse('INVALID_INPUT', 'Invalid or missing device code'), 400);
    }
  }
  const cliPort = rawPort;
  const deviceCode = fromDevice ? (c.req.query('code') ?? '') : '';
  // Validate and store the ?next= redirect path if provided.
  // Invalid next values (open-redirect attempts, oversized strings) are silently dropped → fallback to '1'.
  const validatedNext = validateNextParam(c.req.query('next'));
  // Encoding approach: 'cli:{port}' or 'device:{code}' or 'next:{path}' carries context through OAuth round-trip.
  // Empty port string ('cli:') is allowed — CliAuthPage handles invalid/missing port client-side.
  // 4-way ternary: cli > device > next > default '1'.
  const stateValue = fromCli
    ? `cli:${cliPort}`
    : fromDevice
      ? `device:${deviceCode}`
      : validatedNext
        ? `next:${validatedNext}`
        : '1';
  // OAuth state CSRF cookie binding (RFC 6749 §10.12 + OAuth BCP §4.7).
  // KV value format is `${nonce}:${routingFlag}` where nonce is bound to the
  // sphyr_oauth_csrf cookie below. The callback validates constant-time equality
  // before accepting the OAuth code, defeating login-CSRF (session fixation).
  const nonce = generateId();
  await c.env.SESSIONS.put(`console:oauth_state:${state}`, `${nonce}:${stateValue}`, { expirationTtl: 600 });

  // All 3 flows (web, CLI, device) use a same-origin browser nav — cookies work for all.
  // Known limitation: concurrent OAuth flows will have the second cookie overwrite the first.
  // This is a UX issue (first callback fails), not a security gap.
  setCookie(c, 'sphyr_oauth_csrf', nonce, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax', // Capital L — matches 'Strict' convention at admin.ts:153
    path: '/v1/console/auth',
    maxAge: 600,
  });

  const githubUrl = new URL('https://github.com/login/oauth/authorize');
  githubUrl.searchParams.set('client_id', c.env.GITHUB_CLIENT_ID);
  githubUrl.searchParams.set('redirect_uri', `${c.env.CONSOLE_URL}/v1/console/auth/callback`);
  githubUrl.searchParams.set('scope', 'read:user user:email');
  githubUrl.searchParams.set('state', state);

  // setCookie writes to c.res.headers; we must build the Response on top of c.res
  // so the Set-Cookie header is preserved alongside Location + Cache-Control.
  c.header('Location', githubUrl.toString());
  c.header('Cache-Control', 'no-store');
  return c.body(null, 302);
});

// eslint-disable-next-line max-lines-per-function -- OAuth state validation + GitHub token exchange + find-or-create user + session creation are a single atomic login flow
consoleRouter.get('/auth/callback', async (c) => {
  const request_id = c.get('request_id');
  const code = c.req.query('code');
  const state = c.req.query('state');

  // Helper to clear the CSRF cookie before returning. Inlined here so every
  // exit path in this handler can clear the cookie consistently. The cookie is
  // single-use and must not survive past a callback regardless of outcome.
  const clearCsrfCookie = () => deleteCookie(c, 'sphyr_oauth_csrf', { path: '/v1/console/auth' });
  // Wrap Response.redirect so we don't lose the cookie-clear Set-Cookie header.
  // Hono's c.redirect() preserves headers set via c.header()/deleteCookie(); the bare
  // Response.redirect() static does not.
  const redirectWithCookieClear = (url: string) => {
    clearCsrfCookie();
    return c.redirect(url, 302);
  };

  if (!code || !state) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_INPUT', 'Missing code or state parameter'), 400);
  }

  // GitHub OAuth codes are alphanumeric in practice; RFC 6749 §4.1.2 leaves the value opaque.
  // Conservative: alphanumeric + _ + - (dot dropped per W-10).
  if (code.length > 512 || !/^[a-zA-Z0-9_-]+$/.test(code)) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_INPUT', 'Invalid code parameter'), 400);
  }

  // Cap state length before using it as a KV key suffix to prevent
  // oversized keys from being written to KV (max KV key length is 512 bytes).
  // State flows into KV key `console:oauth_state:${state}`; defense-in-depth charset check per RFC 6749 §10.12.
  if (!state || state.length > 256 || !/^[A-Za-z0-9_-]+$/.test(state)) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_REQUEST', 'Invalid OAuth state parameter'), 400);
  }

  // Read CSRF cookie for double-submit verification. The cookie was set in
  // auth/github with path=/v1/console/auth so it scopes to the callback. Missing
  // cookie is a 400 (not 403) because the request shape is invalid — the same-origin
  // browser nav should have included it. Logged for forensic visibility.
  const cookieNonce = getCookie(c, 'sphyr_oauth_csrf');
  if (!cookieNonce) {
    log.warn('console/auth.csrf_missing', { request_id });
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 400);
  }

  // Read and immediately delete from KV (single-use: delete BEFORE validation —
  // this is intentional per RFC 6749 §10.12, state is consumed on first encounter
  // regardless of outcome).
  const kvValue = await c.env.SESSIONS.get(`console:oauth_state:${state}`);
  await c.env.SESSIONS.delete(`console:oauth_state:${state}`);

  if (!kvValue) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 403);
  }

  // Parse the new `${nonce}:${routingFlag}` KV format. Preserves cli: and
  // device: colons in routingFlag by slicing only at the FIRST colon.
  const firstColon = kvValue.indexOf(':');
  if (firstColon === -1) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 400);
  }
  const storedNonce = kvValue.slice(0, firstColon);
  const routingFlag = kvValue.slice(firstColon + 1);

  // Constant-time nonce comparison to defeat login-CSRF (session fixation).
  // An attacker who captures a (state, code) pair cannot replay it without the
  // user-agent's HttpOnly CSRF cookie.
  if (!constantTimeEqual(cookieNonce, storedNonce)) {
    log.warn('console/auth.csrf_mismatch', { request_id });
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 400);
  }

  const fromCli = routingFlag.startsWith('cli:');
  const fromDevice = routingFlag.startsWith('device:');
  const fromNext = routingFlag.startsWith('next:');
  const cliPort = fromCli ? routingFlag.slice(4) : '';
  const deviceCode = fromDevice ? routingFlag.slice(7) : '';
  // Extract raw redirect path from 'next:' prefix (slice 5 chars = 'next:'.length)
  const nextRawPath = fromNext ? routingFlag.slice(5) : null;
  if (fromDevice && !/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(deviceCode)) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 403);
  }
  // Re-validate cliPort from KV state — initiation validates it, but defense-in-depth
  // requires re-checking after retrieval so KV tampering cannot inject arbitrary values.
  if (fromCli && cliPort !== '' && (!/^\d+$/.test(cliPort) || +cliPort < 1024 || +cliPort > 65535)) {
    clearCsrfCookie();
    return c.json(errorResponse('INVALID_STATE', 'OAuth state invalid or expired'), 403);
  }

  // Exchange code for access token
  const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: c.env.GITHUB_CLIENT_ID,
      client_secret: c.env.GITHUB_CLIENT_SECRET,
      code,
    }),
    signal: AbortSignal.timeout(10_000),
  });

  if (!tokenRes.ok) {
    log.error('console/auth.github_token_failed', { request_id, status: tokenRes.status });
    return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=github_failed`);
  }

  const tokenData = await tokenRes.json<{ access_token?: string; error?: string }>();
  if (!tokenData.access_token) {
    log.error('console/auth.github_token_error', {
      request_id,
      error: new SphyrError('CONSOLE_AUTH_GITHUB_TOKEN_ERROR', { caught: false }),
    });
    return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=github_failed`);
  }

  // Fetch GitHub user profile (includes primary verified email via user:email scope)
  let ghUser: Awaited<ReturnType<typeof fetchGithubUserWithEmail>>;
  try {
    ghUser = await fetchGithubUserWithEmail(tokenData.access_token);
  } catch {
    log.error('console/auth.github_user_api_failed', { request_id });
    return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=github_failed`);
  }

  // Find or create user in D1 (RESEARCH Pattern 8)
  // Check if user exists by github_id
  const existingUser = await c.env.DB.prepare('SELECT id FROM users WHERE github_id = ?')
    .bind(ghUser.id)
    .first<{ id: string }>();

  let userId: string;
  let oldSessionId: string | null = null;
  if (existingUser) {
    userId = existingUser.id;
    // Update github_login, github_name, github_email in case they changed
    await c.env.DB.prepare('UPDATE users SET github_login = ?, github_name = ?, github_email = ? WHERE id = ?')
      .bind(ghUser.login, ghUser.name, ghUser.email, userId)
      .run();
    // Read old session pointer — deletion deferred until AFTER new session is written (W-05).
    oldSessionId = await c.env.SESSIONS.get(`console:user_session_ptr:${userId}`);
  } else {
    // Note: We do NOT call createUser() here -- that function (in src/lib/db.ts)
    // auto-grants 1,000 credits on isNew===true. Credits must be granted
    // at first KEY creation, not at signup. See this insert-only path which creates
    // the user row and a zero-balance credit_balances row without any credit grant.
    // This is an intentional second code path for user creation (addresses review
    // concern: duplicate user-creation logic).

    // Signups are closed unless SIGNUPS_OPEN is exactly "true" (fail-closed when
    // unset). Checked before the rate limiter so a closed door does not consume
    // rate-limit budget, and before any write so no user or session is created.
    // Existing users never reach this branch and can still sign in.
    if (c.env.SIGNUPS_OPEN !== 'true') {
      log.info('console/auth.signup_refused_closed', { request_id });
      return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=signups_closed`);
    }

    // W-RL-01: Per-IP rate limit on new-user creation — 3/hr + 20/day.
    // Mitigates casual signup-bonus abuse ($0.20/account exposure).
    // Null-IP fallback shares one bucket to prevent header-omission bypass.
    // Fail-closed (last arg true) — consistent with existing /auth/github pattern.
    const ip = getClientIp(c) ?? 'console_new_user_no_ip';
    const rlHour = await checkWindowRateLimit(
      c.env.SESSION_GUARD,
      `console:user_create:${ip}`,
      3600,
      3,
      request_id,
      true,
    );
    if (!rlHour.allowed) {
      return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=rate_limited`);
    }
    const rlDay = await checkWindowRateLimit(
      c.env.SESSION_GUARD,
      `console:user_create_day:${ip}`,
      86400,
      20,
      request_id,
      true,
    );
    if (!rlDay.allowed) {
      return redirectWithCookieClear(`${c.env.CONSOLE_URL}/login?error=rate_limited`);
    }

    userId = generateId();
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO users (id, github_id, github_login, github_name, github_email, status, tier, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'active', 'free', ?, ?)`,
      ).bind(userId, ghUser.id, ghUser.login, ghUser.name, ghUser.email, now, now),
      c.env.DB.prepare(`INSERT INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(userId, now),
    ]);
  }

  // Create new session (CONSOLE-02: new session ID on every login)
  // ────────────────────────────────────────────────────────────────────────────
  // Session rotation: create-before-destroy ordering.
  //
  // KV operations (env.SESSIONS.*) are non-storage I/O in the Cloudflare runtime —
  // they go through the same fetch()-style pipeline as external HTTP calls.
  // Cloudflare's DO Input Gate ONLY blocks new incoming events while
  // ctx.storage.* operations are in progress, NOT during KV calls. Therefore:
  //
  //   - Wrapping these KV writes in a Durable Object RPC would NOT serialize
  //     concurrent rotations for the same userId (verified against Cloudflare
  //     docs https://developers.cloudflare.com/durable-objects/ — Input/Output
  //     Gates section, 2026-05-15).
  //   - The correct pattern for KV-without-CAS is create-before-destroy:
  //     write new state first, then delete old. A crash at any step leaves a
  //     valid (possibly orphaned) session record, never a missing one.
  //
  // The remaining race — concurrent logins for the same user producing pointer
  // drift — is benign: no code path reads console:user_session_ptr: outside
  // login itself (see src/lib/console-auth.ts middleware). Full transactional
  // rotation requires moving sessions into DO SQLite; tracked in Future Work.
  // ────────────────────────────────────────────────────────────────────────────
  const sessionId = generateId();
  const sessionCreatedAt = Date.now();
  const sessionData: ConsoleSession = {
    user_id: userId,
    github_id: ghUser.id,
    github_login: ghUser.login,
    // SEC-2026-0630-02: created_at drives the absolute cap; last_seen drives idle expiry.
    created_at: sessionCreatedAt,
    last_seen: sessionCreatedAt,
  };
  // Step 1: PUT new session record first (new state durable before switching pointer).
  // TTL = idle window (KV auto-evicts idle sessions); the absolute cap is enforced in
  // consoleSessionMiddleware via created_at. The rolling refresh resets this TTL on activity.
  await c.env.SESSIONS.put(`console:session:${sessionId}`, JSON.stringify(sessionData), {
    expirationTtl: CONSOLE_SESSION_TTL_SEC,
  });
  // Step 2: PUT new pointer (switchover — new session is now authoritative). The pointer
  // keeps the 7-day TTL (absolute cap) so it outlives an idle-evicted session for eviction lookups.
  await c.env.SESSIONS.put(`console:user_session_ptr:${userId}`, sessionId, { expirationTtl: 7 * SEC_PER_DAY });
  // Step 3: DELETE old session LAST (only after new state is durably written)
  if (oldSessionId) {
    await c.env.SESSIONS.delete(`console:session:${oldSessionId}`);
  }
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');
  log.info('console/auth.session_rotated', { request_id, user_id_hash, evicted: !!oldSessionId });

  // Redirect to console SPA
  // For 'next:' routing flag: re-validate the KV-stored path via validateNextParam at use-time
  // (defense-in-depth — catches //evil.com and oversized payloads even if KV was tampered with,
  // MEDIUM 3 + /).
  const validatedRedirectPath = fromNext ? validateNextParam(nextRawPath) : null;
  const redirectPath = fromCli
    ? `/cli-auth?port=${encodeURIComponent(cliPort)}`
    : fromDevice
      ? `/device?code=${encodeURIComponent(deviceCode)}`
      : (validatedRedirectPath ?? '/overview');
  // Clear the CSRF cookie alongside setting the session cookie. The existing
  // session cookie is built via buildSessionCookie() (exact format the middleware
  // and SPAs depend on). We append a literal expired Set-Cookie for the CSRF nonce
  // here rather than going through Hono's deleteCookie helper because the success
  // path returns a freshly-constructed Response (not c.res), so Hono's c.header()
  // state would otherwise be lost. The two Path values are intentionally distinct:
  // console_session is scoped to /v1/console; sphyr_oauth_csrf is scoped to
  // v1/console/auth (the only routes that consume it).
  const headers = new Headers({ Location: `${c.env.CONSOLE_URL}${redirectPath}` });
  headers.append('Set-Cookie', buildSessionCookie(sessionId));
  headers.append('Set-Cookie', 'sphyr_oauth_csrf=; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Path=/v1/console/auth');
  return new Response(null, { status: 302, headers });
});

// ─── POST /device/approve ─────────────────────────────────────────
// Approves an outstanding device authorization grant (RFC 8628) by minting an
// api_key + hmac_secret pair and writing them to the corresponding KV entry.
// The CLI's polling endpoint (/v1/device_auth/token) picks them up on next tick.
//
// PLACEMENT: registered BEFORE consoleSessionMiddleware so the CSRF check runs
// first and returns 403 without needing a session cookie. The handler validates
// the session cookie manually after the CSRF gate. This order matches the test
// assertions in tests/routes/device-auth.test.ts:
//   Test 1: no Origin, no cookie → 403 CSRF_REJECTED (CSRF fires before session)
//   Test 2: with Origin, no cookie → 401 UNAUTHENTICATED (session gate fires after CSRF)
//   Test 3+: with Origin + valid cookie → handler body executes
//
// SERVER-SIDE user_code format validation per Gemini/Cursor consensus MEDIUM review.
// The SPA performs client-side validation as UX, but a malicious caller can bypass
// the SPA entirely (curl, scripted attack). The server-side regex IS the security
// control; client-side validation is UX-only.
// eslint-disable-next-line max-lines-per-function -- CSRF + session + rate-limit + user_code + KV + mintConsoleKey are a single atomic approval operation
consoleRouter.post('/device/approve', async (c) => {
  const request_id = c.get('request_id');

  // CSRF guard — must run BEFORE session check so unauthenticated CSRF violations
  // return 403 (not 401). Matches ordering test in  stubs.
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    log.warn('console/device.csrf_rejected', { request_id });
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed', request_id), 403);
  }

  // Manual session validation (mirrors consoleSessionMiddleware — placed before use('/*',...))
  const cookieHeader = c.req.header('Cookie') ?? '';
  const sessionId = parseCookie(cookieHeader, 'console_session');
  if (!sessionId) {
    return c.json({ code: 'UNAUTHENTICATED', message: 'Missing session cookie' }, 401);
  }
  const rawSession = await c.env.SESSIONS.get(`console:session:${sessionId}`);
  if (!rawSession) {
    return c.json({ code: 'SESSION_EXPIRED', message: 'Session expired or invalid' }, 401);
  }
  let session: ConsoleSession;
  try {
    session = JSON.parse(rawSession) as ConsoleSession;
    if (!session.user_id || typeof session.user_id !== 'string') {
      return c.json({ code: 'SESSION_EXPIRED', message: 'Invalid session data' }, 401);
    }
  } catch {
    return c.json({ code: 'SESSION_EXPIRED', message: 'Invalid session data' }, 401);
  }

  // Per-IP rate limit (defense against stolen sessions used for bulk approval)
  const ip = getClientIp(c) ?? 'console_device_approve_no_ip';
  const ipRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:device_approve_ip:${ip}`,
    60,
    20,
    undefined,
    true,
  );
  if (!ipRl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many requests. Try again later.', request_id),
        retry_after_ms: ipRl.resetInMs,
      },
      429,
    );
  }

  // Per-user rate limit — reuse the keys-creation bucket (device approval is also a key-mint)
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:keys:${session.user_id}`,
    3600,
    10,
    undefined,
    true,
  );
  if (!rl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many key operations. Try again later.', request_id),
        retry_after_ms: rl.resetInMs,
      },
      429,
    );
  }

  // Parse + validate body
  let body: { user_code?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Invalid JSON body', request_id), 400);
  }
  const user_code = body.user_code;

  // ─── SERVER-SIDE user_code FORMAT VALIDATION (Gemini/Cursor consensus MEDIUM) ───
  // The SPA's client-side regex check is UX-only. A malicious caller
  // bypassing the SPA could POST any string. The server-side regex is the FIRST
  // gate at the trust boundary, BEFORE any KV interaction:
  //   1. Reject non-string entirely
  //   2. Apply the canonical regex /^[A-Z2-9]{4}-[A-Z2-9]{4}$/
  //   3. Defense-in-depth: explicitly reject ambiguous chars [01ILO] — this check
  //      is the actual gate; the regex above does NOT exclude I, L, O (they are in [A-Z]).
  //      The check below catches them before KV lookup.
  // Failure on any check returns 400 INVALID_USER_CODE with NO KV touch — this
  // bounds the KV abuse surface a malicious caller can cause.
  if (typeof user_code !== 'string' || !/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(user_code)) {
    log.warn('console/device.invalid_user_code_format', { request_id });
    return c.json(errorResponse('INVALID_USER_CODE', 'Invalid user_code format. Expected XXXX-XXXX.', request_id), 400);
  }
  // Defense-in-depth: explicitly reject any ambiguous chars even within the regex match.
  // The 31-char SAFE_ALPHABET in device-auth.ts excludes 0,1,I,L,O. If a developer ever
  // widens the regex by accident, this check catches the mismatch before KV lookup.
  if (/[01ILO]/.test(user_code)) {
    log.warn('console/device.user_code_ambiguous_chars', { request_id });
    return c.json(
      errorResponse('INVALID_USER_CODE', 'Invalid user_code: contains ambiguous characters.', request_id),
      400,
    );
  }

  // Reverse-index lookup: user_code → device_code
  const device_code = await c.env.SESSIONS.get(`device_user_code:${user_code}`);
  if (device_code === null) {
    return c.json(errorResponse('NOT_FOUND', 'Device code not found or expired.', request_id), 404);
  }

  const rawDevice = await c.env.SESSIONS.get(`device:${device_code}`);
  if (rawDevice === null) {
    // Reverse index existed but main entry expired — Pitfall 4 eventual consistency
    return c.json(errorResponse('NOT_FOUND', 'Device authorization expired. Restart device flow.', request_id), 404);
  }

  let state: {
    user_code: string;
    status: 'pending' | 'authorized' | 'denied';
    created_at: number;
    credential?: string;
  };
  try {
    const toDecode = rawDevice.startsWith('enc:') ? await decryptHmacSecret(rawDevice, buildKeyring(c.env)) : rawDevice;
    state = JSON.parse(toDecode) as {
      user_code: string;
      status: 'pending' | 'authorized' | 'denied';
      created_at: number;
      credential?: string;
    };
  } catch {
    log.warn('console/device.state_parse_failed', { request_id });
    return c.json(errorResponse('INVALID_STATE', 'Device authorization state is invalid or expired.', request_id), 400);
  }

  // Idempotent: if already authorized, return success without re-minting
  if (state.status === 'authorized') {
    return c.json({ success: true, already_authorized: true });
  }
  if (state.status === 'denied') {
    return c.json(errorResponse('ALREADY_DENIED', 'Device authorization already denied.', request_id), 409);
  }

  // Mint credential via the SHARED mintConsoleKey helper (D1-only).
  // Device-flow approval uses the SAME mint path as POST /keys, so device-flow users get
  // the SAME signup-bonus and compensating-transaction guarantees. No drift between
  // the two surfaces because the business logic lives in one place.
  const keyName = `device-flow-${user_code.slice(0, 4)}`;
  let minted: { keyId: string; credential: string; is_first_key: boolean };
  try {
    minted = await mintConsoleKey(c, { userId: session.user_id, keyName });
  } catch (err) {
    if (err instanceof MintConsoleKeyError) {
      // d1_failed — helper already compensated by deleting the D1 row
      log.error('console/device.d1_failed', {
        request_id,
        error:
          err instanceof SphyrError
            ? err
            : new SphyrError('CONSOLE_DEVICE_D1_FAILED', {
                caught: true,
                errName: err?.constructor?.name ?? 'UnknownError',
              }),
      });
      return c.json(
        errorResponse('INTERNAL_ERROR', 'Key creation failed during storage. Please try again.', request_id),
        500,
      );
    }
    throw err;
  }

  // Update KV entry: status='authorized' + single credential.
  // Gemini MEDIUM review: we chose the simpler one-shot KV delete in /token instead
  // of `claimed_at` check-and-set (see device-auth.ts task 1 inline comment).
  //
  // KV-write failure compensation: if KV.put() fails after a successful D1 INSERT,
  // the credentials are stranded. Compensate by removing the D1 row (D1-only path;
  // no Unkey key to revoke —).
  const updated = { ...state, status: 'authorized' as const, credential: minted.credential };
  try {
    // M-04 fix: encrypt the full authorized payload with AES-256-GCM before writing to KV.
    // A KV breach alone is insufficient — the attacker also needs HMAC_ENCRYPTION_KEY.
    // encryptHmacSecret() returns "enc:<base64url>" which decryptHmacSecret() reverses.
    // TTL reduced to 60s (12 CLI poll attempts at 5s/interval) to bound the exposure window.
    const encryptedPayload = await encryptHmacSecret(JSON.stringify(updated), buildKeyring(c.env));
    await c.env.SESSIONS.put(`device:${device_code}`, encryptedPayload, { expirationTtl: 60 });
  } catch (kvErr) {
    log.error('console/device.kv_put_failed_after_mint', {
      request_id,
      keyId: minted.keyId,
      error:
        kvErr instanceof SphyrError
          ? kvErr
          : new SphyrError('CONSOLE_DEVICE_KV_PUT_FAILED', {
              caught: true,
              errName: kvErr?.constructor?.name ?? 'UnknownError',
            }),
    });
    // Best-effort: remove the orphaned console_keys row (D1-only path)
    try {
      await c.env.DB.prepare('DELETE FROM console_keys WHERE key_id = ?').bind(minted.keyId).run();
    } catch {
      /* operator-visible via the log line above */
    }
    return c.json(
      errorResponse('INTERNAL_ERROR', 'Authorization failed. Please retry the device flow.', request_id),
      500,
    );
  }

  // pseudonymize session.user_id via saltedHash before logging the approval
  // audit event. Single inline await is acceptable here — it is the only log.* call in
  // this handler scope that references user identity.
  const user_id_hash = await saltedHash(session.user_id, c.env.LOG_SALT, 'user_id');
  log.info('console/device.approved', { request_id, user_id_hash });
  return c.json({ success: true });
});

// POST /logout — invalidate session server-side and clear cookie.
// Must be registered before the session middleware so expired/stolen sessions can still log out.
consoleRouter.post('/logout', async (c) => {
  const request_id = c.get('request_id') as string | undefined;
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('FORBIDDEN', 'Request origin not allowed'), 403);
  }
  const ip = getClientIp(c) ?? 'logout_no_ip';
  const rl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:logout:${ip}`, 60, 20, request_id, true);
  if (!rl.allowed) return c.json({ error: 'rate_limited' }, 429);
  const cookieHeader = c.req.header('Cookie') ?? '';
  const sessionId = parseCookie(cookieHeader, 'console_session');
  if (sessionId) {
    let raw: string | null = null;
    try {
      raw = await c.env.SESSIONS.get(`console:session:${sessionId}`);
    } catch (kvErr) {
      // KV outage — still clear the cookie below and emit a failure log.
      // The session key is not deleted; a KV outage makes deletion impossible. It will TTL out.
      log.error('console/auth.logout_kv_get_failed', {
        request_id,
        error:
          kvErr instanceof SphyrError
            ? kvErr
            : new SphyrError('LOGOUT_KV_GET_ERROR', {
                caught: true,
                errName: kvErr?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
    if (raw) {
      try {
        const session = JSON.parse(raw) as ConsoleSession;
        // Defense-in-depth: validate user_id shape before using it as a KV key suffix.
        if (typeof session.user_id === 'string' && session.user_id.length > 0) {
          const user_id_hash = await saltedHash(session.user_id, c.env.LOG_SALT, 'user_id');
          log.info('console/auth.session_logout', { request_id, user_id_hash });
          try {
            await Promise.all([
              c.env.SESSIONS.delete(`console:session:${sessionId}`),
              c.env.SESSIONS.delete(`console:user_session_ptr:${session.user_id}`),
            ]);
          } catch {
            // KV delete failed (rare; CF KV deletes are idempotent) — keys will TTL out.
          }
        } else {
          log.warn('console/auth.logout_invalid_session_shape', { request_id });
          await c.env.SESSIONS.delete(`console:session:${sessionId}`);
        }
      } catch {
        // Corrupt JSON — still delete the session key.
        log.warn('console/auth.logout_corrupt_session_record', { request_id });
        await c.env.SESSIONS.delete(`console:session:${sessionId}`);
      }
    }
  }
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': clearSessionCookie(),
    },
  });
});

// ─── Product entitlement helper ──────────────────────────
// Pure function — call AFTER ownership check Pitfall 5.
function isProductEnabled(productsEnabled: string, product: string): boolean {
  return productsEnabled
    .split(',')
    .map((s) => s.trim())
    .includes(product);
}

// --- Protected routes (session middleware) ---
// consoleSessionMiddleware applied to all remaining routes
consoleRouter.use('/*', consoleSessionMiddleware);

consoleRouter.get('/me', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  // Fetch github_login, github_name, github_email from D1
  const user = await c.env.DB.prepare('SELECT github_login, github_name, github_email FROM users WHERE id = ?')
    .bind(session.user_id)
    .first<{ github_login: string; github_name: string | null; github_email: string | null }>();
  return c.json({
    user_id: session.user_id,
    github_id: session.github_id,
    github_login: user?.github_login ?? session.github_login,
    github_name: user?.github_name ?? null,
    github_email: user?.github_email ?? null,
    avatar_url: `https://avatars.githubusercontent.com/u/${session.github_id}`,
    is_operator: isConsoleOperator(c.env, session.github_id),
  });
});

// --- Balance (CONSOLE-07 auth pattern) ---

consoleRouter.get('/balance', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const now = Date.now();
  const db = c.env.DB;
  const userId = session.user_id;
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');

  // Main balance row and 3 health queries run as a single D1 batch — concurrent execution MEDIUM 8
  const [balRow, blockRow, nearCapRow, silentRow] = await Promise.all([
    db
      .prepare(
        `SELECT balance,
              (SELECT COALESCE(SUM(amount_microcents), 0) FROM credit_purchases WHERE user_id = ?) AS total_purchased,
              (SELECT MIN(expires_at) FROM credit_purchases
               WHERE user_id = ? AND expires_at < ? AND balance_remaining_microcents > 0) AS nearest_expiry_at
       FROM credit_balances WHERE user_id = ?`,
      )
      .bind(userId, userId, now + MS_PER_30_DAYS, userId)
      .first<{ balance: number; total_purchased: number; nearest_expiry_at: number | null }>(),
    // Health query A: count blocked requests in last 24h
    db
      .prepare(
        `SELECT COUNT(*) AS block_count FROM request_logs WHERE user_id_hash = ? AND outcome != 'ALLOWED' AND created_at >= ?`,
      )
      .bind(user_id_hash, now - 86_400_000)
      .first<{ block_count: number }>(),
    // Health query B: count keys approaching spend cap (>= 80% used)
    db
      .prepare(
        `SELECT COUNT(*) AS near_cap_keys
       FROM key_flags kf
       JOIN console_keys ck ON ck.key_id = kf.key_id
       WHERE ck.user_id = ? AND kf.spend_limit_credits > 0 AND (kf.spend_used_credits * 1.0) / kf.spend_limit_credits >= 0.8`,
      )
      .bind(userId)
      .first<{ near_cap_keys: number }>(),
    // Health query C: count silent keys (had activity, but not used in 14–30 days)
    db
      .prepare(
        `SELECT COUNT(DISTINCT ck.key_id) AS silent_keys
       FROM console_keys ck
       JOIN request_logs rl ON rl.key_id = ck.key_id
       WHERE ck.user_id = ? AND ck.revoked_at IS NULL
         AND rl.created_at >= ? AND rl.created_at <= ?`,
      )
      .bind(userId, now - 30 * 86_400_000, now - 14 * 86_400_000)
      .first<{ silent_keys: number }>(),
  ]);

  const blockCount = blockRow?.block_count ?? 0;
  const nearCapKeys = nearCapRow?.near_cap_keys ?? 0;
  const silentKeys = silentRow?.silent_keys ?? 0;

  if (!balRow) {
    return c.json({
      balance: 0,
      total_purchased: 0,
      nearest_expiry_at: null,
      health: {
        all_clear: true,
        block_count: 0,
        period: '24h',
        balance_pct: 0,
        near_cap_keys: 0,
        silent_keys: 0,
        top_signal: null,
      },
    });
  }

  const balancePct = balRow.total_purchased > 0 ? Math.round((balRow.balance / balRow.total_purchased) * 100) : 0;
  // top_signal priority: blocks > near_cap > silent_key > low_credits > null
  const topSignal: string | null =
    blockCount > 0
      ? 'blocks'
      : nearCapKeys > 0
        ? 'near_cap'
        : silentKeys > 0
          ? 'silent_key'
          : balancePct < 20
            ? 'low_credits'
            : null;
  const allClear = blockCount === 0 && nearCapKeys === 0 && silentKeys === 0 && balancePct >= 20;

  return c.json({
    balance: fromMicro(balRow.balance),
    total_purchased: fromMicro(balRow.total_purchased),
    nearest_expiry_at: balRow.nearest_expiry_at ?? null,
    health: {
      all_clear: allClear,
      block_count: blockCount,
      period: '24h',
      balance_pct: balancePct,
      near_cap_keys: nearCapKeys,
      silent_keys: silentKeys,
      top_signal: topSignal,
    },
  });
});

// --- Key status for CLI onboarding ---
// Must be registered BEFORE /keys/:keyId to avoid route ambiguity

consoleRouter.get('/keys/status', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const keyCount = await c.env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM console_keys WHERE user_id = ? AND revoked_at IS NULL',
  )
    .bind(session.user_id)
    .first<{ cnt: number }>();
  return c.json({
    has_keys: (keyCount?.cnt ?? 0) > 0,
    active_count: keyCount?.cnt ?? 0,
  });
});

// --- Key CRUD ---

consoleRouter.get('/keys', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const sinceMs24h = Date.now() - 86_400_000;
  const { results } = await c.env.DB.prepare(
    `SELECT ck.key_id, ck.name, ck.created_at, ck.revoked_at,
            COUNT(rl.id) AS requests,
            CAST(MAX(rl.created_at) / 86400000 AS INTEGER) * 86400000 AS last_used,
            COALESCE(SUM(CASE WHEN rl.created_at >= ? AND rl.outcome != 'ALLOWED' THEN 1 ELSE 0 END), 0) AS blocked_24h,
            COALESCE(COUNT(CASE WHEN rl.created_at >= ? THEN 1 END), 0) AS requests_24h,
            COALESCE(kf.dry_run, 0) AS dry_run,
            COALESCE(kf.products_enabled, 'gateway') AS products_enabled,
            COALESCE(kf.inbound_safety_mode, 'BLOCK') AS inbound_safety_mode,
            COALESCE(kf.tool_drift_mode, 'LOG') AS tool_drift_mode,
            kf.spend_limit_credits,
            COALESCE(kf.spend_used_credits, 0) AS spend_used_credits,
            kf.destination_allowlist,
            COALESCE(kf.destination_allowlist_mode, 'ENFORCE') AS destination_allowlist_mode
     FROM console_keys ck
     LEFT JOIN request_logs rl ON rl.key_id = ck.key_id
     LEFT JOIN key_flags kf ON kf.key_id = ck.key_id
     WHERE ck.user_id = ?
     GROUP BY ck.key_id
     ORDER BY ck.revoked_at IS NOT NULL ASC, ck.created_at DESC`,
  )
    .bind(sinceMs24h, sinceMs24h, session.user_id)
    .all<{
      key_id: string;
      name: string;
      created_at: number;
      revoked_at: number | null;
      requests: number;
      last_used: number | null;
      blocked_24h: number;
      requests_24h: number;
      dry_run: number;
      products_enabled: string;
      inbound_safety_mode: string;
      tool_drift_mode: string;
      spend_limit_credits: number | null;
      spend_used_credits: number;
      destination_allowlist: string | null;
      destination_allowlist_mode: string;
    }>();
  return c.json({
    keys: (results ?? []).map((r) => ({
      ...r,
      dry_run: r.dry_run === 1,
      spend_cap_credits: r.spend_limit_credits !== null ? fromMicro(r.spend_limit_credits) : null,
      spend_used_credits: fromMicro(r.spend_used_credits),
      destination_allowlist: allowlistForResponse(r.destination_allowlist),
      destination_allowlist_mode: r.destination_allowlist_mode === 'MONITOR' ? 'MONITOR' : 'ENFORCE',
    })),
  });
});

/**
 * Stored allowlist JSON → API shape. null = no allowlist; an array = allowlist on
 * (possibly empty = deny all). An unreadable stored value is reported as an empty
 * list: that is how the gateway treats it (deny all), so the console shows the
 * effective policy and saving from that state repairs the row.
 */
function allowlistForResponse(stored: string | null): string[] | null {
  const decoded = decodeDestinationAllowlist(stored);
  if (decoded.state === 'off') return null;
  return decoded.state === 'on' ? decoded.entries : [];
}

const CreateKeySchema = z.object({ name: z.string().trim().min(1).max(100) });

consoleRouter.post('/keys', async (c) => {
  const request_id = c.get('request_id');
  const session = c.get('console_user') as ConsoleSession;

  // CSRF — reject requests not from the production console origin
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  // Hourly rate limit for key operations — 10/hour per user_id
  const keysRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:keys:${session.user_id}`,
    3600,
    10,
    undefined,
    true,
  );
  if (!keysRl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many key operations. Try again later.', request_id),
        retry_after_ms: keysRl.resetInMs,
      },
      429,
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Invalid JSON body'), 400);
  }
  const parsed = CreateKeySchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json(errorResponse('INVALID_INPUT', parsed.error.issues[0]?.message ?? 'Invalid key name'), 400);
  }

  const keyName = parsed.data.name;

  // Delegate to shared mintConsoleKey() helper (D1-only).
  // The helper encapsulates: first-key check → D1 batch (console_keys + optional
  // signup-bonus rows) → compensating D1 row delete on failure. Same business logic
  // as POST /device/approve so device-flow users get the same signup bonus without drift.
  let minted: { keyId: string; credential: string; is_first_key: boolean };
  try {
    minted = await mintConsoleKey(c, { userId: session.user_id, keyName });
  } catch (err) {
    if (err instanceof MintConsoleKeyError) {
      // d1_failed — helper already compensated by deleting the D1 row
      return c.json(errorResponse('INTERNAL_ERROR', 'Key creation failed during storage. Please try again.'), 500);
    }
    throw err;
  }

  // Fail-loud audit emission: await before c.json so a D1 failure returns 500
  // instead of silently succeeding (fail-loud).
  // Payload explicitly excludes minted.key and minted.hmac_secret (secret exclusion).
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'key.created',
    target_type: 'key',
    target_id: minted.keyId,
    target_label: keyName,
    ip: getClientIp(c) ?? null,
    payload: {
      name: keyName,
      products_enabled: 'gateway,trace',
      inbound_safety_mode: 'BLOCK',
      dry_run: false,
      tool_drift_mode: 'LOG',
    },
  });

  return c.json(
    {
      key_id: minted.keyId,
      credential: minted.credential, // one-time delivery of sphyr_v1_<keyId>.<signingSecret>
      name: keyName,
      is_first_key: minted.is_first_key,
    },
    201,
  );
});

consoleRouter.delete('/keys/:keyId', async (c) => {
  const request_id = c.get('request_id');
  const session = c.get('console_user') as ConsoleSession;
  const keyId = c.req.param('keyId');

  // CSRF — reject requests not from the production console origin
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  // Hourly rate limit for key operations — 10/hour per user_id
  // Keys create + revoke share the same 'console:keys:{user_id}' bucket (combined limit)
  const keysRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:keys:${session.user_id}`,
    3600,
    10,
    undefined,
    true,
  );
  if (!keysRl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many key operations. Try again later.', request_id),
        retry_after_ms: keysRl.resetInMs,
      },
      429,
    );
  }

  // Verify ownership (CONSOLE-05: horizontal privilege escalation prevention)
  // SELECT extended to include name for target_label denormalization in audit row.
  const key = await c.env.DB.prepare('SELECT user_id, revoked_at, name FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ user_id: string; revoked_at: number | null; name: string | null }>();

  if (!key || key.user_id !== session.user_id) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found'), 404);
  }
  if (key.revoked_at) {
    return c.json(errorResponse('ALREADY_REVOKED', 'Key is already revoked'), 409);
  }

  // Revoke via pauseKey, called by cancelKey (gateway-enforced revocation).
  // pauseKey writes paused_keys row + KV 'key_paused:{keyId}' so the gateway blocks
  // the key on the next request without any Unkey call.
  // cancelKey pauses first, then signs the cancellation record (fail-open: null).
  const now = Date.now();
  const cancellation = await cancelKey(c.env, {
    keyId,
    userId: session.user_id,
    pausedBy: 'console',
    reason: 'user_revoked',
    action: 'revoke',
  });

  // Mark revoked in D1
  await c.env.DB.prepare('UPDATE console_keys SET revoked_at = ?, revoked_by = ? WHERE key_id = ?')
    .bind(now, 'user', keyId)
    .run();

  // Fail-loud audit emission: await before c.json so a D1 failure returns 500
  // instead of silently succeeding (fail-loud).
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'key.revoked',
    target_type: 'key',
    target_id: keyId,
    target_label: key.name ?? null,
    ip: getClientIp(c) ?? null,
    payload: { name: key.name ?? null },
  });

  // The signed cancellation record (key, keys issued under it, time); null when none was signed.
  return c.json({ ok: true, cancellation });
});

// PATCH /keys/:keyId/flags — update spend cap, audit mode, safety mode
// eslint-disable-next-line max-lines-per-function -- CSRF + ownership SELECT + 5-field validation + updateKeyFlags + bustSession + diff computation + audit emit share the currentKey + patch closure; splitting fragments the diff computation over all 5 fields
consoleRouter.patch('/keys/:keyId/flags', async (c) => {
  const session = c.get('console_user');
  const keyId = c.req.param('keyId');

  // CSRF
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  // Extended ownership SELECT: includes current flag values for diff computation.
  // LEFT JOIN key_flags to capture current flag state before updateKeyFlags() mutates it.
  // id, key_id, user_id, created_at, updated_at, revoked_at are NOT projected — they are
  // never included in diff arrays.
  const currentKey = await c.env.DB.prepare(
    `SELECT ck.key_id, ck.name,
            COALESCE(kf.dry_run, 0) AS dry_run,
            COALESCE(kf.inbound_safety_mode, 'BLOCK') AS inbound_safety_mode,
            kf.products_enabled,
            COALESCE(kf.tool_drift_mode, 'LOG') AS tool_drift_mode,
            kf.spend_limit_credits,
            kf.destination_allowlist,
            COALESCE(kf.destination_allowlist_mode, 'ENFORCE') AS destination_allowlist_mode
     FROM console_keys ck
     LEFT JOIN key_flags kf ON kf.key_id = ck.key_id
     WHERE ck.key_id = ? AND ck.user_id = ? AND ck.revoked_at IS NULL`,
  )
    .bind(keyId, session.user_id)
    .first<{
      key_id: string;
      name: string;
      dry_run: number;
      inbound_safety_mode: string;
      products_enabled: string | null;
      tool_drift_mode: string;
      spend_limit_credits: number | null;
      destination_allowlist: string | null;
      destination_allowlist_mode: string;
    }>();

  if (!currentKey) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found'), 404);
  }

  // Parse + validate body
  let body: {
    spend_cap_credits?: number | null;
    dry_run?: boolean;
    inbound_safety_mode?: InboundSafetyMode;
    products_enabled?: string;
    tool_drift_mode?: 'LOG' | 'BLOCK';
    destination_allowlist?: unknown;
    destination_allowlist_mode?: DestinationAllowlistMode;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }

  const { spend_cap_credits, dry_run, inbound_safety_mode, products_enabled, tool_drift_mode } = body;
  const { destination_allowlist, destination_allowlist_mode } = body;
  const hasAtLeastOneField =
    spend_cap_credits !== undefined ||
    dry_run !== undefined ||
    inbound_safety_mode !== undefined ||
    products_enabled !== undefined ||
    tool_drift_mode !== undefined ||
    destination_allowlist !== undefined ||
    destination_allowlist_mode !== undefined;

  if (!hasAtLeastOneField) {
    return c.json(
      errorResponse(
        'INVALID_REQUEST',
        'At least one field required: spend_cap_credits, dry_run, inbound_safety_mode, products_enabled, tool_drift_mode, destination_allowlist, destination_allowlist_mode',
      ),
      400,
    );
  }

  if (inbound_safety_mode !== undefined) {
    const modeResult = InboundSafetyModeSchema.safeParse(inbound_safety_mode);
    if (!modeResult.success) {
      return c.json(errorResponse('INVALID_INPUT', modeResult.error.issues[0]?.message ?? 'Invalid input'), 400);
    }
  }

  if (tool_drift_mode !== undefined && tool_drift_mode !== 'LOG' && tool_drift_mode !== 'BLOCK') {
    return c.json(errorResponse('INVALID_INPUT', 'tool_drift_mode must be LOG or BLOCK'), 400);
  }

  if (products_enabled !== undefined) {
    const parts = products_enabled
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const allowed = new Set(['gateway', 'trace']);
    if (parts.length === 0 || parts.some((p) => !allowed.has(p))) {
      return c.json(
        errorResponse('INVALID_INPUT', 'products_enabled must be a comma-separated subset of gateway,trace'),
        400,
      );
    }
  }

  if (spend_cap_credits !== undefined && spend_cap_credits !== null) {
    if (!Number.isFinite(spend_cap_credits) || !Number.isInteger(spend_cap_credits) || spend_cap_credits < 0) {
      return c.json(errorResponse('INVALID_REQUEST', 'spend_cap_credits must be a non-negative integer'), 400);
    }
  }

  // destination_allowlist: null removes the allowlist; an array replaces it after
  // validation + canonicalization. `allowlistJson` is what gets stored and cached:
  // undefined = field not in this patch, null = remove, string = canonical JSON.
  let allowlistJson: string | null | undefined;
  if (destination_allowlist === null) {
    allowlistJson = null;
  } else if (destination_allowlist !== undefined) {
    const parsedAllowlist = parseDestinationAllowlist(destination_allowlist);
    if (!parsedAllowlist.ok) {
      return c.json(errorResponse('INVALID_INPUT', parsedAllowlist.error), 400);
    }
    allowlistJson = JSON.stringify(parsedAllowlist.entries);
  }

  if (destination_allowlist_mode !== undefined && !DESTINATION_ALLOWLIST_MODES.includes(destination_allowlist_mode)) {
    return c.json(errorResponse('INVALID_INPUT', 'destination_allowlist_mode must be ENFORCE or MONITOR'), 400);
  }

  const updateFlagsStmt = await updateKeyFlags(
    c.env.DB,
    keyId,
    {
      ...(spend_cap_credits !== undefined ? { spend_cap_credits } : {}),
      ...(dry_run !== undefined ? { dry_run } : {}),
      ...(inbound_safety_mode !== undefined ? { inbound_safety_mode } : {}),
      ...(products_enabled !== undefined ? { products_enabled } : {}),
      ...(tool_drift_mode !== undefined ? { tool_drift_mode } : {}),
      ...(allowlistJson !== undefined ? { destination_allowlist: allowlistJson } : {}),
      ...(destination_allowlist_mode !== undefined ? { destination_allowlist_mode } : {}),
    },
    session.user_id,
  );
  if (updateFlagsStmt) await updateFlagsStmt.run();

  // After a successful D1 write, bust the KV-cached agent session so live MCP
  // sessions see updated flags immediately (no audit_sess staleness).
  // Non-fatal — a KV outage MUST NOT roll back the committed D1 write.
  // Mirrors the pattern at src/routes/admin/keys.ts lines 341-349.
  await bustAllSessionsForKey(
    c.env,
    keyId,
    (sess) => {
      if (dry_run !== undefined) sess.dry_run = dry_run;
      if (inbound_safety_mode !== undefined) sess.inbound_safety_mode = inbound_safety_mode;
      if (products_enabled !== undefined) sess.products_enabled = products_enabled;
      if (tool_drift_mode !== undefined) sess.tool_drift_mode = tool_drift_mode;
      // Live sessions must pick up an allowlist change at once: a host removed from
      // the list has to stop working now, not at the next session renewal.
      if (allowlistJson !== undefined) sess.destination_allowlist = allowlistJson ?? undefined;
      if (destination_allowlist_mode !== undefined) {
        sess.destination_allowlist_mode = destination_allowlist_mode === 'MONITOR' ? 'MONITOR' : undefined;
      }
    },
    'console.flags_patch_sess_bust_failed',
  ).catch(() => {});

  // Diff computation against pre-patch currentKey values.
  // Only the 5 user-mutable flag fields are enumerated explicitly — never via for/in or
  // Object.keys(patch) — so identity/timestamp fields (id, key_id, user_id, created_at,
  // updated_at, revoked_at) are excluded by construction.
  const diff: Array<{ field: string; old: unknown; new: unknown }> = [];
  if (dry_run !== undefined && dry_run !== Boolean(currentKey.dry_run)) {
    diff.push({ field: 'dry_run', old: Boolean(currentKey.dry_run), new: dry_run });
  }
  if (inbound_safety_mode !== undefined && inbound_safety_mode !== currentKey.inbound_safety_mode) {
    diff.push({ field: 'inbound_safety_mode', old: currentKey.inbound_safety_mode, new: inbound_safety_mode });
  }
  if (products_enabled !== undefined && products_enabled !== (currentKey.products_enabled ?? null)) {
    diff.push({ field: 'products_enabled', old: currentKey.products_enabled ?? null, new: products_enabled });
  }
  if (tool_drift_mode !== undefined && tool_drift_mode !== currentKey.tool_drift_mode) {
    diff.push({ field: 'tool_drift_mode', old: currentKey.tool_drift_mode, new: tool_drift_mode });
  }
  if (spend_cap_credits !== undefined) {
    const oldCredits = currentKey.spend_limit_credits === null ? null : fromMicro(currentKey.spend_limit_credits);
    if (spend_cap_credits !== oldCredits) {
      diff.push({ field: 'spend_cap_credits', old: oldCredits, new: spend_cap_credits });
    }
  }
  if (allowlistJson !== undefined && allowlistJson !== currentKey.destination_allowlist) {
    diff.push({
      field: 'destination_allowlist',
      old: allowlistForResponse(currentKey.destination_allowlist),
      new: allowlistForResponse(allowlistJson),
    });
  }
  if (
    destination_allowlist_mode !== undefined &&
    destination_allowlist_mode !== currentKey.destination_allowlist_mode
  ) {
    diff.push({
      field: 'destination_allowlist_mode',
      old: currentKey.destination_allowlist_mode,
      new: destination_allowlist_mode,
    });
  }

  // No-op detection — skip audit emission if no fields actually changed.
  if (diff.length === 0) {
    return c.json({ ok: true });
  }

  // Fail-loud audit emission: await before c.json so a D1 failure returns 500
  // instead of silently succeeding (fail-loud).
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'key.flags_patched',
    target_type: 'key',
    target_id: keyId,
    target_label: currentKey.name,
    ip: getClientIp(c) ?? null,
    payload: { diff },
  });

  return c.json({ ok: true });
});

// --- Error Intelligence — operator-only console read API ---
// error_issues is platform-scoped (no user_id): it describes errors across every
// tenant. Only GitHub accounts listed in CONSOLE_OPERATOR_GITHUB_IDS may read or
// triage it; everyone else gets 404, as if the route did not exist. The status
// param is a single value; 'all' maps to no status filter.

/** True when the signed-in console user is a listed operator. */
export function isConsoleOperator(env: Env, githubId: number | string | undefined): boolean {
  if (githubId === undefined || githubId === null) return false;
  const ids = (env.CONSOLE_OPERATOR_GITHUB_IDS ?? '')
    .split(',')
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  return ids.includes(String(githubId));
}

const requireConsoleOperator: MiddlewareHandler<{
  Bindings: Env;
  Variables: { console_user: ConsoleSession; request_id: string };
}> = async (c, next) => {
  const session = c.get('console_user') as ConsoleSession;
  if (!isConsoleOperator(c.env, session?.github_id)) {
    return c.json(errorResponse('NOT_FOUND', 'Not found'), 404);
  }
  await next();
};
consoleRouter.use('/issues', requireConsoleOperator);
consoleRouter.use('/issues/*', requireConsoleOperator);

const ISSUE_STATUSES = new Set(['open', 'ignored', 'resolved']);

// GET /issues — list error issues for a single status, ordered by sort.
consoleRouter.get('/issues', async (c) => {
  const statusParam = c.req.query('status');
  const sort = c.req.query('sort') === 'recency' ? 'recency' : 'frequency';
  // Status param semantics
  //   - absent           → 'open' (Open is the default active view on load)
  //   - 'open'|'ignored'|'resolved' → filters to exactly that status
  //   - 'all'            → show-all sentinel; listErrorIssues omits WHERE status
  //                        so every status returns in one list. 'all' is NOT a
  //                        literal status value — it routes to the helper's
  //                        dedicated show-all branch.
  const status = statusParam ?? 'open';
  const issues = await listErrorIssues(c.env.DB, { status, limit: 50, sort });
  return c.json({ issues });
});

// GET /issues/:fingerprint — single issue detail (404 on miss).
consoleRouter.get('/issues/:fingerprint', async (c) => {
  const fingerprint = c.req.param('fingerprint');
  const issue = await getErrorIssue(c.env.DB, fingerprint);
  if (!issue) {
    return c.json(errorResponse('NOT_FOUND', 'Issue not found'), 404);
  }
  return c.json({ issue });
});

// PATCH /issues/:fingerprint/status — triage status mutation (CSRF + validation).
consoleRouter.patch('/issues/:fingerprint/status', async (c) => {
  const fingerprint = c.req.param('fingerprint');

  // CSRF guard — mirrors PATCH /keys/:keyId/flags.
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  let body: { status?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }

  if (typeof body.status !== 'string' || !ISSUE_STATUSES.has(body.status)) {
    return c.json(errorResponse('INVALID_REQUEST', 'status must be one of: open, ignored, resolved'), 400);
  }

  const { success } = await updateErrorIssueStatus(
    c.env.DB,
    fingerprint,
    body.status as 'open' | 'ignored' | 'resolved',
  );
  if (!success) {
    return c.json(errorResponse('NOT_FOUND', 'Issue not found'), 404);
  }
  return c.json({ ok: true });
});

// --- Webhooks ---

// Slack Incoming Webhook URL regex (locked Constraint).
// Matches: https://hooks.slack.com/services/T<uppercase_alphanum>/B<uppercase_alphanum>/<alphanum>
const SLACK_URL_RE = /^https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+$/;

// Legacy event-subscription isolation:
// The events array in POST /webhooks accepts ONLY the original 5 SUBSCRIBABLE_EVENTS values.
// The 3 additions exist solely for the notification_rules.trigger_type CHECK constraint
// they are NOT subscribable via the legacy console_webhooks.events multiselect. Plans 04/05/06
// enforce this at API / consumer / UI layers to prevent double-delivery.
const LEGACY_SUBSCRIBABLE_EVENTS = new Set<string>([
  'HONEYTOKEN',
  'ENTROPY_BLOCKED',
  'KEY_PAUSED',
  'LOW_BALANCE',
  'KEY_BUDGET_EXCEEDED',
]);

// GET /webhooks — list registered webhook endpoints for this user
consoleRouter.get('/webhooks', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const webhooks = await listWebhooks(c.env.DB, session.user_id);
  return c.json({ webhooks });
});

// POST /webhooks — register a new endpoint
consoleRouter.post('/webhooks', async (c) => {
  const session = c.get('console_user');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  let body: { url?: string; events?: string[]; kind?: string; label?: string | null };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }

  const { url, events } = body;

  if (!url || !url.startsWith('https://')) {
    return c.json(errorResponse('INVALID_REQUEST', 'url must be a valid https:// URL'), 400);
  }

  if (!(await isWebhookUrlSafe(url, c.env))) {
    return c.json(errorResponse('INVALID_REQUEST', 'url must be a publicly reachable HTTPS endpoint'), 400);
  }

  // kind + label validation
  if (body.kind !== undefined && body.kind !== 'webhook' && body.kind !== 'slack') {
    return c.json(errorResponse('INVALID_REQUEST', 'Kind must be "webhook" or "slack".'), 400);
  }
  const kind: 'webhook' | 'slack' = body.kind === 'slack' ? 'slack' : 'webhook';

  const label: string | null = typeof body.label === 'string' && body.label.length > 0 ? body.label : null;
  if (label !== null && label.length > 60) {
    return c.json(errorResponse('INVALID_REQUEST', 'Label must be 60 characters or fewer.'), 400);
  }

  // Slack URL regex check (locked Constraint)
  if (kind === 'slack' && !SLACK_URL_RE.test(url)) {
    return c.json(
      errorResponse(
        'INVALID_REQUEST',
        'Slack URL must match the Incoming Webhooks format (hooks.slack.com/services/T.../B.../...).',
      ),
      400,
    );
  }

  if (!Array.isArray(events) || events.length === 0) {
    return c.json(errorResponse('INVALID_REQUEST', 'events must be a non-empty array'), 400);
  }

  // Legacy event-subscription isolation:
  // The events array accepts ONLY the original 5 values. The 3 new trigger types
  // (BLOCK_RATE_SPIKE, FIRST_BLOCK_OF_DAY, CREDIT_EXPIRY_WARNING) are NOT subscribable via
  // the legacy events fan-out — they must be configured via /notifications/rules instead.
  for (const e of events) {
    if (!LEGACY_SUBSCRIBABLE_EVENTS.has(e as string)) {
      return c.json(
        errorResponse(
          'INVALID_REQUEST',
          `Event '${e}' is not subscribable via the events field. BLOCK_RATE_SPIKE / FIRST_BLOCK_OF_DAY / CREDIT_EXPIRY_WARNING are configured via /v1/console/notifications/rules instead.`,
        ),
        400,
      );
    }
  }

  // Validate against full SUBSCRIBABLE_EVENTS for any other unknown events not caught above
  const validEvents = new Set<string>(SUBSCRIBABLE_EVENTS);
  const invalid = events.filter((e) => !validEvents.has(e));
  if (invalid.length > 0) {
    return c.json(
      errorResponse(
        'INVALID_REQUEST',
        `Unknown events: ${invalid.join(', ')}. Valid: ${Array.from(LEGACY_SUBSCRIBABLE_EVENTS).join(', ')}`,
      ),
      400,
    );
  }

  const webhookCount = await c.env.DB.prepare('SELECT COUNT(*) as cnt FROM console_webhooks WHERE user_id = ?')
    .bind(session.user_id)
    .first<{ cnt: number }>();
  if ((webhookCount?.cnt ?? 0) >= 10) {
    return c.json(errorResponse('LIMIT_EXCEEDED', 'Webhook endpoint limit reached (max 10 per user).'), 400);
  }

  const { webhook, secret } = await createWebhook(
    c.env.DB,
    session.user_id,
    url,
    events as WebhookEvent[],
    buildKeyring(c.env),
    kind,
    label,
  );

  // Fail-loud audit emission: await before c.json so a D1 failure returns 500
  // instead of silently succeeding (fail-loud).
  // url_host only — full URL is NEVER written to audit payload (mitigation).
  let urlHost: string | null = null;
  try {
    urlHost = new URL(url).hostname;
  } catch {
    urlHost = null;
  }
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'channel.created',
    target_type: 'channel',
    target_id: webhook.id,
    target_label: label,
    ip: getClientIp(c) ?? null,
    payload: { kind, label, url_host: urlHost },
  });

  // NOTE: secret returned once — never included in GET /webhooks responses
  return c.json({ webhook, secret }, 201);
});

// DELETE /webhooks/:webhookId — remove an endpoint
consoleRouter.delete('/webhooks/:webhookId', async (c) => {
  const session = c.get('console_user');
  const webhookId = c.req.param('webhookId');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  const deleted = await deleteWebhook(c.env.DB, webhookId, session.user_id);
  if (!deleted) {
    return c.json(errorResponse('NOT_FOUND', 'Webhook not found'), 404);
  }

  // Fail-loud audit emission: await before c.json.
  // label/kind captured via RETURNING in deleteWebhook — atomic, no TOCTOU (T-132-Toctou-01).
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'channel.deleted',
    target_type: 'channel',
    target_id: webhookId,
    target_label: deleted.label ?? null,
    ip: getClientIp(c) ?? null,
    payload: { label: deleted.label ?? null, kind: deleted.kind },
  });

  return c.json({ ok: true });
});

// POST /webhooks/:webhookId/test — send a test payload
consoleRouter.post('/webhooks/:webhookId/test', async (c) => {
  const session = c.get('console_user');
  const webhookId = c.req.param('webhookId');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  // W-39: Per-user rate limit — 10 test deliveries/hour to bound outbound fetch volume.
  const testRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:wh_test:${session.user_id}`, 3600, 10);
  if (!testRl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many webhook test requests. Try again later.'),
        retry_after_ms: testRl.resetInMs,
      },
      429,
    );
  }

  const webhook = await getWebhookForDelivery(c.env.DB, webhookId, session.user_id, buildKeyring(c.env));
  if (!webhook) {
    return c.json(errorResponse('NOT_FOUND', 'Webhook not found'), 404);
  }

  // Re-validate before fetching — defence-in-depth against URLs that passed
  // registration checks but were mutated or seeded via a DB bypass. The returned
  // resolveOverride pins the fetch to the DoH-validated IP (REVIEW.md W-1 —
  // DNS-rebinding TOCTOU between check and connect).
  const urlSafety = await checkWebhookUrlSafety(webhook.url, c.env);
  if (!urlSafety.safe) {
    return c.json(errorResponse('INVALID_REQUEST', 'Webhook URL is not a safe destination'), 400);
  }

  const payload = JSON.stringify({ event: 'TEST', timestamp: Date.now(), test: true });
  const signature = await signHmac(payload, webhook.secret);
  let statusCode: number | null = null;
  try {
    const resp = await fetch(webhook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sphyr-Event': 'TEST',
        'X-Sphyr-Signature': signature,
      },
      body: payload,
      signal: AbortSignal.timeout(5000),
      // Never follow redirects — a 301 to an internal address would escape SSRF
      // protection because the redirect target is resolved fresh.
      redirect: 'manual',
      // Pin the TCP connection to the DoH-validated IP; hostname preserved for
      // TLS SNI and the Host header (same mechanism as 11-proxy.ts).
      ...(urlSafety.resolveOverride ? { cf: { resolveOverride: urlSafety.resolveOverride } } : {}),
    });
    statusCode = resp.status;
  } catch {
    statusCode = null;
  }

  await recordDelivery(c.env.DB, webhookId, 'TEST', statusCode);
  return c.json({ ok: true, status_code: statusCode });
});

// POST /webhooks/:webhookId/rotate — rotate the signing secret for a webhook endpoint
consoleRouter.post('/webhooks/:webhookId/rotate', async (c) => {
  const session = c.get('console_user');
  const webhookId = c.req.param('webhookId');
  const request_id = c.get('request_id');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed', request_id), 403);
  }

  // Rate limit: 10 rotations per hour per user (fail-closed — secret exposure path)
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:webhooks_rotate:${session.user_id}`,
    3600,
    10,
    request_id,
    true,
  );
  if (!rl.allowed) {
    return c.json(
      {
        ...errorResponse(
          'RATE_LIMITED',
          'Too many rotations. Retry after ' + Math.ceil(rl.resetInMs / 1000) + 's.',
          request_id,
        ),
        retry_after_ms: rl.resetInMs,
      },
      429,
    );
  }

  const newSecret = await rotateWebhookSecret(c.env.DB, webhookId, session.user_id, buildKeyring(c.env));
  if (!newSecret) {
    return c.json(errorResponse('NOT_FOUND', 'Webhook not found', request_id), 404);
  }

  // Fetch webhook label for target_label denormalization (post-rotation; ownership already confirmed by rotateWebhookSecret).
  const labelRow = await c.env.DB.prepare('SELECT label FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(webhookId, session.user_id)
    .first<{ label: string | null }>();
  const rotatedAt = new Date().toISOString();

  // Fail-loud audit emission: await before c.json.
  // CRITICAL: newSecret MUST NOT appear in payload — sentinel pattern enforces this.
  // The sentinel {field: 'secret_rotated', old: null, new: null} is the SPEC Req 4 marker.
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'channel.secret_rotated',
    target_type: 'channel',
    target_id: webhookId,
    target_label: labelRow?.label ?? null,
    ip: getClientIp(c) ?? null,
    payload: { diff: [{ field: 'secret_rotated', old: null, new: null }], rotated_at: rotatedAt },
  });

  return c.json({ secret: newSecret, rotated_at: rotatedAt });
});

// --- Notification Rules ---

/**
 * Validates trigger/field combinations per the trigger table.
 * Returns {ok: true} on valid, {ok: false, error: string} on invalid.
 * Validation applies to POST (isPatch=false). PATCH (isPatch=true) does shape-only checks.
 */
function validateRuleBody(
  body: Record<string, unknown>,
  isPatch: boolean,
): { ok: true } | { ok: false; error: string } {
  if (!isPatch) {
    // POST requires trigger_type
    if (typeof body.trigger_type !== 'string') {
      return { ok: false, error: 'trigger_type is required.' };
    }
    // trigger_type must be a known value
    const validTriggers = new Set([
      'HONEYTOKEN',
      'ENTROPY_BLOCKED',
      'KEY_PAUSED',
      'LOW_BALANCE',
      'KEY_BUDGET_EXCEEDED',
      'BLOCK_RATE_SPIKE',
      'FIRST_BLOCK_OF_DAY',
      'CREDIT_EXPIRY_WARNING',
    ]);
    if (!validTriggers.has(body.trigger_type)) {
      return { ok: false, error: `trigger_type '${body.trigger_type}' is not valid.` };
    }

    const trigger = body.trigger_type as string;

    // BLOCK_RATE_SPIKE: threshold_value + window_seconds required
    if (trigger === 'BLOCK_RATE_SPIKE') {
      if (body.threshold_value === undefined || body.threshold_value === null) {
        return { ok: false, error: 'threshold_value is required for BLOCK_RATE_SPIKE trigger.' };
      }
      if (body.window_seconds === undefined || body.window_seconds === null) {
        return { ok: false, error: 'window_seconds is required for BLOCK_RATE_SPIKE trigger.' };
      }
    }

    // CREDIT_EXPIRY_WARNING: threshold_value required
    if (trigger === 'CREDIT_EXPIRY_WARNING') {
      if (body.threshold_value === undefined || body.threshold_value === null) {
        return { ok: false, error: 'threshold_value is required for CREDIT_EXPIRY_WARNING trigger.' };
      }
    }

    // LOW_BALANCE: threshold_value required
    if (trigger === 'LOW_BALANCE') {
      if (body.threshold_value === undefined || body.threshold_value === null) {
        return { ok: false, error: 'threshold_value is required for LOW_BALANCE trigger.' };
      }
    }

    // KEY_BUDGET_EXCEEDED: threshold_value required, must be 1-99 (percentage)
    if (trigger === 'KEY_BUDGET_EXCEEDED') {
      if (body.threshold_value === undefined || body.threshold_value === null) {
        return { ok: false, error: 'threshold_value is required for KEY_BUDGET_EXCEEDED trigger (1–99 percent).' };
      }
      const tv = Number(body.threshold_value);
      if (!Number.isInteger(tv) || tv < 1 || tv > 99) {
        return {
          ok: false,
          error: 'threshold_value for KEY_BUDGET_EXCEEDED must be an integer between 1 and 99 (percent).',
        };
      }
    }
  } else {
    // PATCH: only shape validation (no trigger_type allowed in patch body)
    if (body.active !== undefined && body.active !== 0 && body.active !== 1) {
      return { ok: false, error: 'active must be 0 or 1.' };
    }
    if (
      body.dedup_window_seconds !== undefined &&
      (typeof body.dedup_window_seconds !== 'number' || body.dedup_window_seconds < 1)
    ) {
      return { ok: false, error: 'dedup_window_seconds must be a positive integer.' };
    }
  }
  return { ok: true };
}

// GET /notifications/rules — list caller's rules enriched with channel metadata (no URL, no secret)
consoleRouter.get('/notifications/rules', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');

  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }

  const rules = await listNotificationRules(c.env.DB, session.user_id);

  // Enrich each rule with channel metadata (id, label, kind, url_host) — no full URL, no secret
  const channels = await listWebhooks(c.env.DB, session.user_id);
  const channelIds = new Set(rules.map((r) => r.channel_id));
  const channelsById = new Map(channels.filter((ch) => channelIds.has(ch.id)).map((ch) => [ch.id, ch]));

  const enriched = rules.map((r) => {
    const ch = channelsById.get(r.channel_id);
    return {
      ...r,
      channel: ch ? { id: ch.id, label: ch.label, kind: ch.kind, url_host: new URL(ch.url).host } : null,
    };
  });

  return c.json({ rules: enriched });
});

// POST /notifications/rules — create a new notification rule
consoleRouter.post('/notifications/rules', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  const writeRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:notif_rules_write:${session.user_id}`,
    60,
    20,
    request_id,
  );
  if (!writeRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.', request_id), 429);
  }

  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }

  const validation = validateRuleBody(body, false);
  if (!validation.ok) {
    return c.json(errorResponse('INVALID_REQUEST', validation.error), 400);
  }

  if (typeof body.channel_id !== 'string') {
    return c.json(errorResponse('INVALID_REQUEST', 'channel_id is required.'), 400);
  }

  const rule = await createNotificationRule(c.env.DB, session.user_id, {
    channel_id: body.channel_id,
    trigger_type: body.trigger_type as WebhookEvent,
    key_id: typeof body.key_id === 'string' ? body.key_id : null,
    threshold_value: typeof body.threshold_value === 'number' ? body.threshold_value : null,
    window_seconds: typeof body.window_seconds === 'number' ? body.window_seconds : null,
    dedup_window_seconds: typeof body.dedup_window_seconds === 'number' ? body.dedup_window_seconds : undefined,
  });

  if (!rule) {
    return c.json(errorResponse('NOT_FOUND', 'Channel not found or you do not have access.'), 404);
  }

  // KV write-through: refresh the cached rule bundle after D1 success.
  // Fail-open — KV outage must NOT roll back the D1 write.
  try {
    const allRules = await getAllActiveRulesForUser(c.env.DB, session.user_id);
    await c.env.SESSIONS.put(`notif_rules:${session.user_id}`, JSON.stringify(allRules), { expirationTtl: 300 });
  } catch {
    /* KV outage must not roll back D1 write */
  }

  // Look up the channel label for the payload (rule.channel_id is validated above by createNotificationRule).
  // Ownership re-check is not needed: the FK constraint and createNotificationRule ownership gate already enforced it.
  const channelRowForAudit = await c.env.DB.prepare('SELECT label FROM console_webhooks WHERE id = ? AND user_id = ?')
    .bind(rule.channel_id, session.user_id)
    .first<{ label: string | null }>();

  // Fail-loud audit emission: await before c.json.
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'rule.created',
    target_type: 'rule',
    target_id: rule.id,
    target_label: rule.trigger_type,
    ip: getClientIp(c) ?? null,
    payload: {
      trigger_type: rule.trigger_type,
      key_id: rule.key_id ?? null,
      threshold_value: rule.threshold_value ?? null,
      window_seconds: rule.window_seconds ?? null,
      channel_label: channelRowForAudit?.label ?? null,
    },
  });

  return c.json({ rule }, 201);
});

// PATCH /notifications/rules/:ruleId — update mutable fields on an existing rule
// eslint-disable-next-line max-lines-per-function -- CSRF + rate-limit + JSON parse + field validation + D1 mutation + audit emit are a single sequential mutation flow; splitting fragments the session/request_id closure
consoleRouter.patch('/notifications/rules/:ruleId', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const ruleId = c.req.param('ruleId');
  const request_id = c.get('request_id');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  const writeRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:notif_rules_write:${session.user_id}`,
    60,
    20,
    request_id,
  );
  if (!writeRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.', request_id), 429);
  }

  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }

  const validation = validateRuleBody(body, true);
  if (!validation.ok) {
    return c.json(errorResponse('INVALID_REQUEST', validation.error), 400);
  }

  const patchBody: Partial<{
    active: 0 | 1;
    threshold_value: number | null;
    window_seconds: number | null;
    dedup_window_seconds: number;
    channel_id: string;
  }> = {};

  if (body.active !== undefined) patchBody.active = body.active as 0 | 1;
  if ('threshold_value' in body)
    patchBody.threshold_value = typeof body.threshold_value === 'number' ? body.threshold_value : null;
  if ('window_seconds' in body)
    patchBody.window_seconds = typeof body.window_seconds === 'number' ? body.window_seconds : null;
  if (body.dedup_window_seconds !== undefined) patchBody.dedup_window_seconds = body.dedup_window_seconds as number;
  if (typeof body.channel_id === 'string') patchBody.channel_id = body.channel_id;

  // Pre-patch SELECT to capture current mutable field values for diff computation.
  // helper is unchanged; diff is computed here in the route handler.
  const currentRule = await c.env.DB.prepare(
    'SELECT id, active, threshold_value, window_seconds, dedup_window_seconds, channel_id FROM notification_rules WHERE id = ? AND user_id = ?',
  )
    .bind(ruleId, session.user_id)
    .first<{
      id: string;
      active: number;
      threshold_value: number | null;
      window_seconds: number | null;
      dedup_window_seconds: number | null;
      channel_id: string;
    }>();
  if (!currentRule) {
    return c.json(errorResponse('NOT_FOUND', 'Rule not found'), 404);
  }

  const rule = await patchNotificationRule(c.env.DB, session.user_id, ruleId, patchBody);
  if (!rule) {
    return c.json(errorResponse('NOT_FOUND', 'Rule not found'), 404);
  }

  // Diff computation — enumerate only the 5 mutable fields explicitly.
  // id, user_id, created_at, last_fired_at, trigger_type are NEVER referenced — excluded by construction.
  const diff: Array<{ field: string; old: unknown; new: unknown }> = [];
  if (patchBody.active !== undefined && Boolean(patchBody.active) !== Boolean(currentRule.active)) {
    diff.push({ field: 'active', old: Boolean(currentRule.active), new: Boolean(patchBody.active) });
  }
  if ('threshold_value' in patchBody && patchBody.threshold_value !== currentRule.threshold_value) {
    diff.push({ field: 'threshold_value', old: currentRule.threshold_value, new: patchBody.threshold_value });
  }
  if ('window_seconds' in patchBody && patchBody.window_seconds !== currentRule.window_seconds) {
    diff.push({ field: 'window_seconds', old: currentRule.window_seconds, new: patchBody.window_seconds });
  }
  if (
    patchBody.dedup_window_seconds !== undefined &&
    patchBody.dedup_window_seconds !== currentRule.dedup_window_seconds
  ) {
    diff.push({
      field: 'dedup_window_seconds',
      old: currentRule.dedup_window_seconds,
      new: patchBody.dedup_window_seconds,
    });
  }
  if (patchBody.channel_id !== undefined && patchBody.channel_id !== currentRule.channel_id) {
    diff.push({ field: 'channel_id', old: currentRule.channel_id, new: patchBody.channel_id });
  }

  // KV write-through: fail-open
  try {
    const allRules = await getAllActiveRulesForUser(c.env.DB, session.user_id);
    await c.env.SESSIONS.put(`notif_rules:${session.user_id}`, JSON.stringify(allRules), { expirationTtl: 300 });
  } catch {
    /* KV outage must not roll back D1 write */
  }

  // No-op detection — skip audit emission when no fields actually changed.
  if (diff.length === 0) {
    return c.json({ rule });
  }

  // Fail-loud audit emission: await before c.json.
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'rule.patched',
    target_type: 'rule',
    target_id: ruleId,
    target_label: rule.trigger_type,
    ip: getClientIp(c) ?? null,
    payload: { diff },
  });

  return c.json({ rule });
});

// DELETE /notifications/rules/:ruleId — remove a notification rule (ownership-gated)
consoleRouter.delete('/notifications/rules/:ruleId', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const ruleId = c.req.param('ruleId');
  const request_id = c.get('request_id');

  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  const writeRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:notif_rules_write:${session.user_id}`,
    60,
    20,
    request_id,
  );
  if (!writeRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.', request_id), 429);
  }

  const deleted = await deleteNotificationRule(c.env.DB, session.user_id, ruleId);
  if (!deleted) {
    return c.json(errorResponse('NOT_FOUND', 'Rule not found'), 404);
  }

  // KV write-through: fail-open
  try {
    const allRules = await getAllActiveRulesForUser(c.env.DB, session.user_id);
    await c.env.SESSIONS.put(`notif_rules:${session.user_id}`, JSON.stringify(allRules), { expirationTtl: 300 });
  } catch {
    /* KV outage must not roll back D1 write */
  }

  // Look up channel label for audit payload enrichment.
  // No ownership re-check: the rule's channel_id FK was validated at creation time.
  const deletedChannelRow = await c.env.DB.prepare('SELECT label FROM console_webhooks WHERE id = ?')
    .bind(deleted.channel_id)
    .first<{ label: string | null }>();

  // Fail-loud audit emission: await before c.json.
  // trigger_type and channel_label captured via RETURNING — atomic, no TOCTOU (T-132-Toctou-01).
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: 'rule.deleted',
    target_type: 'rule',
    target_id: ruleId,
    target_label: deleted.trigger_type,
    ip: getClientIp(c) ?? null,
    payload: { trigger_type: deleted.trigger_type, channel_label: deletedChannelRow?.label ?? null },
  });

  return c.json({ ok: true });
});

// --- GET /v1/console/privacy — read the authenticated owner's privacy_mode flag ---

consoleRouter.get('/privacy', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);

  const row = await c.env.DB.prepare('SELECT privacy_mode FROM users WHERE id = ? LIMIT 1')
    .bind(session.user_id)
    .first<{ privacy_mode: number }>();
  return c.json({ privacy_mode: (row?.privacy_mode ?? 0) === 1 });
});

// --- PATCH /v1/console/privacy — toggle privacy mode for the authenticated owner ---
// Guards applied in order: CSRF → rate-limit → input validation → idempotent state transition.
// CSRF gate (isAllowedOrigin) must fire before any mutation.
// Dedicated console:privacy_write rate-limit bucket (10/hour) caps repeated full-table scrubs.
// WHERE binds session.user_id — never a body field (V4 access control).
// privacy_mode must be strictly boolean (V5 input validation).
// emitConsoleAudit on state transition — audit trail for both directions.
consoleRouter.patch('/privacy', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');

  // 1. CSRF guard — must fire before any mutation (SEC-01..05 parity)
  const origin = c.req.header('Origin');
  if (!isAllowedOrigin(origin, c.env)) {
    return c.json(errorResponse('CSRF_REJECTED', 'Request origin not allowed'), 403);
  }

  // 2. Write rate-limit on a dedicated tight bucket (10/hour — privacy toggle
  //    is far more destructive than notif rules' 20/min; tight per-hour ceiling)
  const writeRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:privacy_write:${session.user_id}`,
    3600,
    10,
    request_id,
  );
  if (!writeRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.', request_id), 429);
  }

  // 3. Input validation — privacy_mode must be strictly boolean (V5)
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_JSON', 'Request body must be JSON'), 400);
  }
  if (typeof body.privacy_mode !== 'boolean') {
    return c.json(errorResponse('INVALID_INPUT', 'privacy_mode must be a boolean'), 400);
  }
  const enabled = body.privacy_mode as boolean;

  // 4. Read current state — idempotent state-transition semantics
  const currentRow = await c.env.DB.prepare('SELECT privacy_mode FROM users WHERE id = ? LIMIT 1')
    .bind(session.user_id)
    .first<{ privacy_mode: number }>();
  const current = (currentRow?.privacy_mode ?? 0) === 1;

  // 5. Idempotent no-op: if state is already what was requested, return { ok: true } immediately
  //    (no UPDATE, no scrub, no audit row — cross-AI review MEDIUM, Cursor)
  if (enabled === current) {
    return c.json({ ok: true });
  }

  // 6. State transition — UPDATE binds session.user_id (V4 access control)
  await c.env.DB.prepare('UPDATE users SET privacy_mode = ? WHERE id = ?')
    .bind(enabled ? 1 : 0, session.user_id)
    .run();

  // 7. When enabling: call the canonical scrub helper to NULL dest columns account-wide
  //    (DRY — do NOT hand-roll inline scrub SQL)
  if (enabled) {
    await scrubDestColumnsForUser(c.env.DB, session.user_id);
  }

  // 8. Emit audit log on state transition both directions
  await emitConsoleAudit(c.env.DB, {
    actor: session.user_id,
    action_type: enabled ? 'account.privacy_mode_enabled' : 'account.privacy_mode_disabled',
    target_type: 'account',
    target_id: session.user_id,
    target_label: null,
    ip: getClientIp(c) ?? null,
    payload: { privacy_mode: enabled },
  });

  return c.json({ ok: true });
});

// --- GET /v1/console/activity — filterable audit event list for the authenticated user ---

// CURSOR CONTRACT (STATELESS ACCEPTANCE): cursor encodes only (created_at, id), NOT filter hash.
// When filters do not change between paginated calls: deterministic and stable.
// When filters change mid-pagination: may produce duplicates or skips — UI resets cursor
// on filter change. API callers changing filters mid-pagination should also reset cursor.
// See:.

// eslint-disable-next-line max-lines-per-function -- single-route handler: rate-limit check, period parsing, action_type/target_type allowlist validation, filter binding, query construction, cursor encoding share the session/handler closure; splitting fragments parameter binding
consoleRouter.get('/activity', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');

  // Rate limit FIRST — 60 req / 60 sec per user, fail-open for read path.
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `console:activity:${session.user_id}`,
    60,
    60,
    request_id,
    false,
  );
  if (!rl.allowed) {
    return c.json(
      {
        ...errorResponse(
          'RATE_LIMITED',
          'Too many requests. Retry after ' + Math.ceil(rl.resetInMs / 1000) + 's.',
          request_id,
        ),
        retry_after_ms: rl.resetInMs,
      },
      429,
    );
  }

  // ── Parse and validate query parameters ──────────────────────────────────
  const periodRaw = c.req.query('period');
  const period = periodRaw ?? '7d';
  const fromParam = c.req.query('from');
  const toParam = c.req.query('to');

  // Validate period value
  const VALID_AUDIT_PERIODS: Record<string, number> = {
    '24h': 86_400_000,
    '7d': 604_800_000,
    '30d': 2_592_000_000,
    '90d': 7_776_000_000,
  };
  if (!VALID_AUDIT_PERIODS[period]) {
    return c.json(errorResponse('INVALID_REQUEST', `unknown period: ${period}`, request_id), 400);
  }

  // period and from/to are mutually exclusive — explicit period + any from/to → 400
  if (periodRaw && (fromParam || toParam)) {
    return c.json(errorResponse('INVALID_REQUEST', 'period and from/to are mutually exclusive', request_id), 400);
  }

  // Validate action_type allowlist
  const actionTypes = c.req.queries('action_type') ?? [];
  for (const at of actionTypes) {
    if (!(CONSOLE_ACTION_TYPES as readonly string[]).includes(at)) {
      return c.json(errorResponse('INVALID_REQUEST', `unknown action_type: ${at}`, request_id), 400);
    }
  }

  // Validate target_type allowlist
  const targetTypes = c.req.queries('target_type') ?? [];
  for (const tt of targetTypes) {
    if (!(CONSOLE_TARGET_TYPES as readonly string[]).includes(tt)) {
      return c.json(errorResponse('INVALID_REQUEST', `unknown target_type: ${tt}`, request_id), 400);
    }
  }

  const targetId = c.req.query('target_id') ?? null;

  // Validate limit — default 50, max 200; limit > 200 returns 400
  const limitRaw = parseInt(c.req.query('limit') ?? '50', 10);
  if (Number.isNaN(limitRaw) || !Number.isFinite(limitRaw)) {
    return c.json(errorResponse('INVALID_REQUEST', 'limit must be an integer', request_id), 400);
  }
  if (limitRaw > 200) {
    return c.json(errorResponse('INVALID_REQUEST', 'limit must be <= 200', request_id), 400);
  }
  if (limitRaw < 1) {
    return c.json(errorResponse('INVALID_REQUEST', 'limit must be >= 1', request_id), 400);
  }
  const limit = limitRaw;

  const cursorParam = c.req.query('cursor');

  // ── Compute time window ──────────────────────────────────────────────────
  let sinceMs: number;
  let untilMs: number | null = null;

  if (fromParam || toParam) {
    sinceMs = fromParam ? new Date(fromParam).getTime() : Date.now() - VALID_AUDIT_PERIODS['7d']!;
    untilMs = toParam ? new Date(toParam).getTime() : null;
    if (!Number.isFinite(sinceMs) || (untilMs !== null && !Number.isFinite(untilMs))) {
      return c.json(errorResponse('INVALID_REQUEST', 'Invalid from/to timestamp', request_id), 400);
    }
  } else {
    sinceMs = Date.now() - VALID_AUDIT_PERIODS[period]!;
  }

  // ── Decode cursor ─
  let cursorDecoded: { ts: number; key: string } | null = null;
  if (cursorParam) {
    cursorDecoded = decodeCursor(cursorParam);
    if (!cursorDecoded) {
      return c.json(errorResponse('INVALID_REQUEST', 'malformed cursor', request_id), 400);
    }
  }

  // ── Build SQL with ownership + filters ───────────────────────────────────
  // Base query: ownership enforced via WHERE cal.user_id = ? (mitigated)
  // Stable sort tie-breaker: ORDER BY cal.created_at DESC, cal.id DESC
  // Live JOINs for actor enrichment and target_current_label
  let sql = `
    SELECT cal.id, cal.action_type, cal.target_type, cal.target_id, cal.target_label,
           cal.ip, cal.payload, cal.created_at,
           u.github_login, u.github_id,
           COALESCE(ck.name, cw.label, NULL) AS target_current_label
    FROM console_audit_log cal
    JOIN users u ON u.id = cal.user_id
    LEFT JOIN console_keys ck ON ck.key_id = cal.target_id AND cal.target_type = 'key'
    LEFT JOIN console_webhooks cw ON cw.id = cal.target_id AND cal.target_type = 'channel'
    WHERE cal.user_id = ? AND cal.created_at >= ?
  `;
  const bindings: unknown[] = [session.user_id, sinceMs];

  if (untilMs !== null) {
    sql += ' AND cal.created_at <= ?';
    bindings.push(untilMs);
  }

  if (actionTypes.length > 0) {
    sql += ` AND cal.action_type IN (${actionTypes.map(() => '?').join(',')})`;
    bindings.push(...actionTypes);
  }

  if (targetTypes.length > 0) {
    sql += ` AND cal.target_type IN (${targetTypes.map(() => '?').join(',')})`;
    bindings.push(...targetTypes);
  }

  if (targetId !== null) {
    sql += ' AND cal.target_id = ?';
    bindings.push(targetId);
  }

  // Cursor keyset predicate: newest-first, DESC/DESC — advance past (ts, id) pair
  if (cursorDecoded) {
    sql += ' AND (cal.created_at < ? OR (cal.created_at = ? AND cal.id < ?))';
    bindings.push(cursorDecoded.ts, cursorDecoded.ts, cursorDecoded.key);
  }

  // Stable sort tie-breaker: ORDER BY cal.created_at DESC, cal.id DESC
  sql += ' ORDER BY cal.created_at DESC, cal.id DESC LIMIT ?';
  bindings.push(limit);

  // ── Execute query ────────────────────────────────────────────────────────
  const { results } = await c.env.DB.prepare(sql)
    .bind(...bindings)
    .all<{
      id: string;
      action_type: string;
      target_type: string;
      target_id: string | null;
      target_label: string | null;
      ip: string | null;
      payload: string;
      created_at: number;
      github_login: string;
      github_id: number;
      target_current_label: string | null;
    }>();

  const rows = results ?? [];

  // ── Build response ───────────────────────────────────────────────────────
  const events = rows.map((row) => {
    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(row.payload) as Record<string, unknown>;
    } catch {
      log.warn('console/activity.payload_parse_error', { id: row.id });
    }
    return {
      id: row.id,
      action_type: row.action_type,
      target_type: row.target_type,
      target_id: row.target_id,
      target_label: row.target_label,
      target_current_label: row.target_current_label,
      ip: row.ip,
      payload,
      created_at: row.created_at,
      actor: {
        github_login: row.github_login,
        avatar_url: 'https://avatars.githubusercontent.com/u/' + row.github_id,
      },
    };
  });

  // Build next_cursor: if results.length === limit, more pages exist
  let next_cursor: string | null = null;
  if (events.length === limit) {
    const last = events[events.length - 1]!;
    next_cursor = encodeCursor(last.created_at, last.id);
  }

  return c.json({ events, next_cursor });
});

// --- Chart data ---

consoleRouter.get('/keys/:keyId/chart', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const keyId = c.req.param('keyId');

  // Verify ownership
  const key = await c.env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ user_id: string }>();
  if (!key || key.user_id !== session.user_id) {
    return c.json(errorResponse('NOT_FOUND', 'Key not found'), 404);
  }

  const cutoff = Date.now() - 7 * 86_400_000;
  const { results } = await c.env.DB.prepare(
    `SELECT strftime('%Y-%m-%d', created_at / 1000, 'unixepoch') AS day,
            COUNT(*) AS requests
     FROM request_logs
     WHERE key_id = ? AND created_at > ?
     GROUP BY day ORDER BY day ASC`,
  )
    .bind(keyId, cutoff)
    .all<{ day: string; requests: number }>();

  return c.json({ days: results ?? [] });
});

// ─── GET /keys/:keyId/trace/sessions ─────────
consoleRouter.get('/keys/:keyId/trace/sessions', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  const keyId = c.req.param('keyId');
  const key = await c.env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ user_id: string }>();
  if (!key || key.user_id !== session.user_id) return c.json(errorResponse('NOT_FOUND', 'Key not found'), 404);
  const flags = await getKeyFlags(c.env.DB, keyId);
  if (!isProductEnabled(flags.products_enabled, 'trace')) {
    return c.json(errorResponse('PRODUCT_NOT_ENABLED', 'trace access not enabled for this key', request_id), 403);
  }
  const { results } = await c.env.DB.prepare(
    `SELECT sess_token_hash,
            MAX(agent_id)                                         AS agent_id,
            COUNT(*)                                              AS request_count,
            SUM(CASE WHEN outcome != 'ALLOWED' THEN 1 ELSE 0 END) AS blocked_count,
            MAX(risk_score)                                       AS max_risk_score,
            MIN(created_at)                                       AS started_at,
            MAX(created_at)                                       AS last_seen_at
     FROM request_logs
     WHERE key_id = ?
       AND sess_token_hash IS NOT NULL
     GROUP BY sess_token_hash
     ORDER BY MAX(created_at) DESC
     LIMIT 50`,
  )
    .bind(keyId)
    .all<{
      sess_token_hash: string;
      agent_id: string | null;
      request_count: number;
      blocked_count: number;
      max_risk_score: number;
      started_at: number;
      last_seen_at: number;
    }>();

  // per-session top-3 dest_hosts by request frequency (ties broken by recency).
  // Scoped to the sessions actually returned above: an unbounded GROUP BY over
  // the key's full retention window returned one row per (session, host) pair — thousands
  // of rows for busy keys, risking D1 response-size limits. The IN(...) bound plus
  // ROW_NUMBER() <= 3 caps the result at 3 hosts × 50 sessions = 150 rows exactly;
  // LIMIT 150 is belt-and-suspenders. Rows arrive frequency-first per session.
  const sessionRows = results ?? [];
  const hostMap = new Map<string, string[]>();
  if (sessionRows.length > 0) {
    const placeholders = sessionRows.map(() => '?').join(',');
    const { results: hostRows } = await c.env.DB.prepare(
      `SELECT sess_token_hash, dest_host
       FROM (
         SELECT sess_token_hash, dest_host,
                ROW_NUMBER() OVER (
                  PARTITION BY sess_token_hash
                  ORDER BY COUNT(*) DESC, MAX(created_at) DESC
                ) AS rn
         FROM request_logs
         WHERE key_id = ? AND sess_token_hash IN (${placeholders}) AND dest_host IS NOT NULL
         GROUP BY sess_token_hash, dest_host
       )
       WHERE rn <= 3
       ORDER BY sess_token_hash, rn
       LIMIT 150`,
    )
      .bind(keyId, ...sessionRows.map((r) => r.sess_token_hash))
      .all<{ sess_token_hash: string; dest_host: string }>();

    for (const row of hostRows ?? []) {
      const list = hostMap.get(row.sess_token_hash);
      if (list === undefined) {
        hostMap.set(row.sess_token_hash, [row.dest_host]);
      } else {
        list.push(row.dest_host);
      }
    }
  }

  const sessions = sessionRows.map((row) => ({
    ...row,
    dest_hosts: hostMap.get(row.sess_token_hash) ?? [],
  }));
  return c.json({ sessions });
});

// ─── GET /keys/:keyId/trace/sessions/:sessionHash ─────────
consoleRouter.get('/keys/:keyId/trace/sessions/:sessionHash', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  const keyId = c.req.param('keyId');
  const key = await c.env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ?')
    .bind(keyId)
    .first<{ user_id: string }>();
  if (!key || key.user_id !== session.user_id) return c.json(errorResponse('NOT_FOUND', 'Key not found'), 404);
  const flags = await getKeyFlags(c.env.DB, keyId);
  if (!isProductEnabled(flags.products_enabled, 'trace')) {
    return c.json(errorResponse('PRODUCT_NOT_ENABLED', 'trace access not enabled for this key', request_id), 403);
  }
  const sessionHash = c.req.param('sessionHash');
  if (!sessionHash || sessionHash.length === 0 || sessionHash.length > 128) {
    return c.json(errorResponse('INVALID_INPUT', 'Malformed session hash'), 400);
  }
  const { results: rows } = await c.env.DB.prepare(
    `SELECT id, method, category, outcome, risk_score, rationale, trace_id, created_at, rule_id, dest_host, dest_path
     FROM request_logs
     WHERE key_id = ? AND sess_token_hash = ?
     ORDER BY created_at ASC
     LIMIT 500`,
  )
    .bind(keyId, sessionHash)
    .all<{
      id: string;
      method: string;
      category: string;
      outcome: string;
      risk_score: number;
      rationale: string | null;
      trace_id: string | null;
      created_at: number;
      rule_id: string | null;
      dest_host: string | null;
      dest_path: string | null;
    }>();

  // Batched similar-blocks count query (blocking outcomes only — per Cursor HIGH finding).
  // ONE query for all rule_ids in the registry; reduces per-row to O(1) map lookup.
  // COUNT query is scoped by key_id already verified by the ownership check above.
  // Includes ALL rows in the 24h window (including the current session). Per-row enrichment
  // subtracts 1 when the row itself is BLOCKING (it's included in the count). Non-blocking
  // rows are not in the BLOCKED/DRY_RUN_BLOCKED count, so no subtraction is needed.
  const allRuleIds = getAllRuleIds();
  const since24h = Date.now() - 86_400_000;
  const ruleIdPlaceholders = allRuleIds.map(() => '?').join(', ');
  const { results: countResults } = await c.env.DB.prepare(
    `SELECT rule_id, COUNT(*) as cnt FROM request_logs
     WHERE key_id = ? AND rule_id IN (${ruleIdPlaceholders})
     AND created_at >= ? AND outcome IN ('BLOCKED', 'DRY_RUN_BLOCKED')
     GROUP BY rule_id`,
  )
    .bind(keyId, ...allRuleIds, since24h)
    .all<{ rule_id: string; cnt: number }>();

  const countsByRule: Record<string, number> = {};
  for (const r of countResults ?? []) countsByRule[r.rule_id] = r.cnt;

  const enriched = (rows ?? []).map((row) => {
    const meta = row.rule_id ? getRuleMetadata(row.rule_id) : null;
    const analytics_bucket = meta?.category ?? null;
    let similar_blocks_count: number | null = null;
    if (analytics_bucket !== null) {
      const peerRuleIds = getRulesByCategory(analytics_bucket);
      const totalInCategory = peerRuleIds.reduce((s, rid) => s + (countsByRule[rid] ?? 0), 0);
      const isBlockingRow = row.outcome === 'BLOCKED' || row.outcome === 'DRY_RUN_BLOCKED';
      similar_blocks_count = isBlockingRow ? Math.max(0, totalInCategory - 1) : totalInCategory;
    }
    return {
      ...row,
      rule_name: meta?.name ?? null,
      docs_url: meta?.docs_url ?? null,
      analytics_bucket,
      key_id: keyId,
      similar_blocks_count,
    };
  });

  return c.json({ requests: enriched });
});

// --- Cross-key Trace endpoints ---

/**
 * outcome=BLOCKED synonym expansion:
 * Passing outcome=BLOCKED as a single URL param expands server-side to ALL 6 non-ALLOWED
 * outcome codes. This is the documented API synonym — callers should use outcome=BLOCKED
 * rather than sending 6 individual outcome params to avoid URL bloat.
 */
const OUTCOME_BLOCKED_SYNONYM_CODES: readonly string[] = [
  'BLOCKED',
  'DRY_RUN_BLOCKED',
  'ERR_BLOCK',
  'HONEYTOKEN',
  'QUOTA_EXCEEDED',
  'FORMAT_ERROR',
];

/** All 7 valid raw outcome codes. Used for validation in the cross-key endpoint. */
const ALL_OUTCOME_CODES: readonly string[] = [
  'ALLOWED',
  'BLOCKED',
  'DRY_RUN_BLOCKED',
  'ERR_BLOCK',
  'HONEYTOKEN',
  'QUOTA_EXCEEDED',
  'FORMAT_ERROR',
];

const MAX_TRACE_SESSIONS_LIMIT = 200;
const DEFAULT_TRACE_SESSIONS_LIMIT = 50;

/**
 * GET /v1/console/trace/sessions
 *
 * Returns cross-key sessions for the authenticated user. Accepts the full filter vocabulary:
 *   - period (1h|24h|7d|30d) or from/to ISO timestamps
 *   - key (repeatable) — narrows to specific key_id values
 *   - outcome (repeatable) — raw outcome codes OR the synonym 'BLOCKED' which expands to 6 non-ALLOWED codes
 *   - category (repeatable) — analytics bucket names translated to outcome codes via OUTCOME_CATEGORY
 *   - risk_gte (integer 0-100) — filters by MAX(risk_score) per session
 *   - limit (default 50, max 200)
 * - cursor — compound (created_at, session_hash) cursor for stable keyset pagination
 *
 * Ownership enforced via user_id_hash = hashUserId(session.user_id) in WHERE clause.
 * Rate limited via checkWindowRateLimit('console:read:${user_id}', 60, 60).
 *
 */
// eslint-disable-next-line max-lines-per-function -- sequential auth+rate-limit+param-parsing+outcome-synonym-expansion+sql-building+compound-cursor-encoding; splitting fragments the closure over session, request_id, and dynamic WHERE/HAVING clause binding order
consoleRouter.get('/trace/sessions', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);

  // ── Parse query parameters ──────────────────────────────────────────────────
  const periodParam = c.req.query('period') ?? '24h';
  const fromParam = c.req.query('from');
  const toParam = c.req.query('to');

  if ((fromParam || toParam) && c.req.query('period')) {
    return c.json(errorResponse('INVALID_INPUT', 'Cannot use period and from/to simultaneously'), 400);
  }

  const VALID_PERIODS: Record<string, number> = {
    '1h': 3_600_000,
    '24h': 86_400_000,
    '7d': 604_800_000,
    '30d': 2_592_000_000,
  };

  let sinceMs: number;
  let untilMs: number = Date.now();

  if (fromParam || toParam) {
    sinceMs = fromParam ? new Date(fromParam).getTime() : Date.now() - 86_400_000;
    untilMs = toParam ? new Date(toParam).getTime() : Date.now();
    if (!Number.isFinite(sinceMs) || !Number.isFinite(untilMs)) {
      return c.json(errorResponse('INVALID_INPUT', 'Invalid from/to timestamp'), 400);
    }
  } else {
    const windowMs = VALID_PERIODS[periodParam] ?? VALID_PERIODS['24h']!;
    sinceMs = Date.now() - windowMs;
  }

  const keyParams = c.req.queries('key') ?? [];
  const outcomeParams = c.req.queries('outcome') ?? [];
  const categoryParams = c.req.queries('category') ?? [];

  const riskGteRaw = c.req.query('risk_gte');
  let riskGte: number | null = null;
  if (riskGteRaw !== undefined && riskGteRaw !== null) {
    riskGte = parseInt(riskGteRaw, 10);
    if (!Number.isFinite(riskGte) || riskGte < 0 || riskGte > 100) {
      return c.json(errorResponse('INVALID_INPUT', 'risk_gte must be an integer 0-100'), 400);
    }
  }

  const limitRaw = c.req.query('limit');
  const limit = limitRaw !== undefined ? parseInt(limitRaw, 10) : DEFAULT_TRACE_SESSIONS_LIMIT;
  if (!Number.isFinite(limit) || limit < 1 || limit > MAX_TRACE_SESSIONS_LIMIT) {
    return c.json(errorResponse('INVALID_INPUT', `limit must be 1-${MAX_TRACE_SESSIONS_LIMIT}`), 400);
  }

  const cursorParam = c.req.query('cursor');

  // ── outcome synonym expansion ──────────────────────────
  // If outcome=BLOCKED is the sole unique value, expand to all 6 non-ALLOWED codes.
  // If both outcome=BLOCKED and other raw values are present, union the expanded set.
  let effectiveOutcomes: string[] | null = null;
  if (outcomeParams.length > 0) {
    const outcomeSet = new Set<string>();
    for (const o of outcomeParams) {
      if (o === 'BLOCKED') {
        // synonym — expand to all 6 non-ALLOWED codes
        for (const code of OUTCOME_BLOCKED_SYNONYM_CODES) outcomeSet.add(code);
      } else if (ALL_OUTCOME_CODES.includes(o)) {
        outcomeSet.add(o);
      } else {
        return c.json(errorResponse('INVALID_INPUT', `Unknown outcome value: ${o}`), 400);
      }
    }
    effectiveOutcomes = [...outcomeSet];
  }

  // ── category → rule_id translation (uses registry) ───────────
  // OUTCOME_CATEGORY reverse-map targeted fine-grained codes (SSRF_BLOCKED etc.) that are
  // not stored in request_logs.outcome; rule_id column is the correct join.
  const VALID_CATEGORIES = ['rate_budget', 'auth_session', 'ssrf_url', 'exfiltration', 'inbound_safety'];
  let categoryRuleIds: string[] | null = null;
  if (categoryParams.length > 0) {
    const ruleIdSet = new Set<string>();
    for (const cat of categoryParams) {
      if (!VALID_CATEGORIES.includes(cat)) {
        return c.json(errorResponse('INVALID_INPUT', `Unknown category: ${cat}`), 400);
      }
      for (const id of getRulesByCategory(cat as RuleCategory)) ruleIdSet.add(id);
    }
    categoryRuleIds = [...ruleIdSet];
  }

  // outcome and category are independent dimensions; no intersection needed
  const finalOutcomes: string[] | null = effectiveOutcomes;

  // ── user_id_hash for ownership ──────────────────────────────────────────
  const user_id_hash = await saltedHash(session.user_id, c.env.LOG_SALT, 'user_id');

  // ── Build dynamic SQL ────────────────────────────────────────────────────
  const whereClauses: string[] = ['rl.user_id_hash = ?', 'rl.created_at >= ?', 'rl.sess_token_hash IS NOT NULL'];
  const whereBinds: unknown[] = [user_id_hash, sinceMs];

  if (fromParam || toParam) {
    whereClauses.push('rl.created_at <= ?');
    whereBinds.push(untilMs);
  }

  // key filter — narrows within the caller's user_id_hash scope (no separate ownership check needed)
  if (keyParams.length > 0) {
    const dedupKeys = [...new Set(keyParams)];
    whereClauses.push(`rl.key_id IN (${dedupKeys.map(() => '?').join(',')})`);
    whereBinds.push(...dedupKeys);
  }

  // outcome filter
  if (finalOutcomes !== null && finalOutcomes.length > 0) {
    whereClauses.push(`rl.outcome IN (${finalOutcomes.map(() => '?').join(',')})`);
    whereBinds.push(...finalOutcomes);
  }

  // category filter — rule_id column; if rule set is empty, silently returns no rows
  if (categoryRuleIds !== null && categoryRuleIds.length > 0) {
    whereClauses.push(`rl.rule_id IN (${categoryRuleIds.map(() => '?').join(',')})`);
    whereBinds.push(...categoryRuleIds);
  }

  // ── Cursor decoding (— compound cursor) ──────────────────
  const havingClauses: string[] = [];
  const havingBinds: unknown[] = [];

  if (cursorParam) {
    const decoded = decodeCursor(cursorParam);
    if (decoded !== null) {
      // Compound keyset predicate: advance past (ts, hash) in DESC/ASC order
      havingClauses.push('(MAX(rl.created_at) < ? OR (MAX(rl.created_at) = ? AND rl.sess_token_hash > ?))');
      havingBinds.push(decoded.ts, decoded.ts, decoded.key);
    }
    // Malformed cursor treated as "start from beginning" (lenient — keeps clients resilient)
  }

  if (riskGte !== null) {
    havingClauses.push('MAX(rl.risk_score) >= ?');
    havingBinds.push(riskGte);
  }

  const whereStr = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const havingStr = havingClauses.length > 0 ? `HAVING ${havingClauses.join(' AND ')}` : '';

  const sql = `
    SELECT rl.sess_token_hash AS sess_token_hash,
           rl.key_id AS key_id,
           MAX(rl.agent_id) AS agent_id,
           COUNT(*) AS request_count,
           SUM(CASE WHEN rl.outcome != 'ALLOWED' THEN 1 ELSE 0 END) AS blocked_count,
           MAX(rl.risk_score) AS max_risk_score,
           MIN(rl.created_at) AS started_at,
           MAX(rl.created_at) AS last_seen_at
    FROM request_logs rl
    ${whereStr}
    GROUP BY rl.sess_token_hash, rl.key_id
    ${havingStr}
    ORDER BY MAX(rl.created_at) DESC, rl.sess_token_hash ASC
    LIMIT ?
  `;

  const allBinds = [...whereBinds, ...havingBinds, limit + 1];
  const { results } = await c.env.DB.prepare(sql)
    .bind(...allBinds)
    .all<{
      sess_token_hash: string;
      key_id: string;
      agent_id: string | null;
      request_count: number;
      blocked_count: number;
      max_risk_score: number;
      started_at: number;
      last_seen_at: number;
    }>();

  const rows = results ?? [];
  let next_cursor: string | null = null;

  if (rows.length > limit) {
    const lastRow = rows[limit - 1]!;
    next_cursor = encodeCursor(lastRow.last_seen_at, lastRow.sess_token_hash);
    rows.splice(limit);
  }

  // Cross-key dest_hosts aggregation — composite (sess_token_hash, key_id) key prevents
  // destination lists from merging across a multi-key owner's keys (cross-AI review HIGH Cursor).
  // Adapted from the per-key hostMap pattern but corrected for cross-key grouping:
  //   (a) Scopes by rl.user_id_hash (not a single key_id) — same owner scope as the main query.
  //   (b) PARTITIONs BY sess_token_hash, key_id (composite session identity, not sess_token_hash alone).
  //   (c) hostMap keyed on composite `${sess_token_hash}:${key_id}` — two keys sharing a
  //       sess_token_hash get separate, correct destination lists with no merge or cross-attribution.
  // ROW_NUMBER() <= 3 cap and frequency-then-recency ordering mirror the per-key analog.
  const crossKeyHostMap = new Map<string, string[]>();
  if (rows.length > 0) {
    const sessHashPlaceholders = rows.map(() => '?').join(', ');
    const sessHashBinds: unknown[] = [user_id_hash, ...rows.map((r) => r.sess_token_hash)];
    // Scope by user_id_hash (owner scope, same as the main query) and the returned sess_token_hash values.
    // PARTITION BY sess_token_hash, key_id ensures composite-key isolation.
    // JavaScript post-filters to the exact (sess_token_hash, key_id) pairs returned above —
    // safe because user_id_hash guarantees rows belong to this owner.
    const { results: crossHostRows } = await c.env.DB.prepare(
      `SELECT sess_token_hash, key_id, dest_host
       FROM (
         SELECT sess_token_hash, key_id, dest_host,
                ROW_NUMBER() OVER (
                  PARTITION BY sess_token_hash, key_id
                  ORDER BY COUNT(*) DESC, MAX(created_at) DESC
                ) AS rn
         FROM request_logs
         WHERE user_id_hash = ? AND sess_token_hash IN (${sessHashPlaceholders}) AND dest_host IS NOT NULL
         GROUP BY sess_token_hash, key_id, dest_host
       )
       WHERE rn <= 3
       ORDER BY sess_token_hash, key_id, rn
       LIMIT ${rows.length * 3}`,
    )
      .bind(...sessHashBinds)
      .all<{ sess_token_hash: string; key_id: string; dest_host: string }>();

    // Build a Set of valid (sess_token_hash, key_id) composite keys from the main query result
    const validComposites = new Set(rows.map((r) => `${r.sess_token_hash}:${r.key_id}`));
    for (const row of crossHostRows ?? []) {
      const compositeKey = `${row.sess_token_hash}:${row.key_id}`;
      // Post-filter: only include rows whose (sess_token_hash, key_id) pair was returned above
      if (!validComposites.has(compositeKey)) continue;
      const list = crossKeyHostMap.get(compositeKey);
      if (list === undefined) {
        crossKeyHostMap.set(compositeKey, [row.dest_host]);
      } else {
        list.push(row.dest_host);
      }
    }
  }

  const sessionsWithDest = rows.map((row) => ({
    ...row,
    dest_hosts: crossKeyHostMap.get(`${row.sess_token_hash}:${row.key_id}`) ?? [],
  }));

  // Best-effort audit emission via waitUntil — failures must NOT degrade the trace response.
  // Build active filters: only include non-default values in the payload.
  const activeFilters: Record<string, unknown> = {};
  if (keyParams.length > 0) activeFilters['keys'] = keyParams;
  if (finalOutcomes !== null && finalOutcomes.length > 0) activeFilters['outcomes'] = finalOutcomes;
  if (categoryParams.length > 0) activeFilters['categories'] = categoryParams;
  if (riskGte !== null) activeFilters['risk_gte'] = riskGte;

  // Critical ordering (RESEARCH Pattern 3): capture c.json result FIRST, then schedule waitUntil, then return.
  const traceSessionsResult = c.json({ sessions: sessionsWithDest, next_cursor });
  // Guard: executionCtx may be unavailable in test environments — best-effort only.
  try {
    c.executionCtx.waitUntil(
      emitConsoleAudit(c.env.DB, {
        actor: session.user_id,
        action_type: 'trace.sessions_listed',
        target_type: 'trace',
        target_id: null,
        target_label: null,
        ip: getClientIp(c) ?? null,
        payload: { filters: activeFilters },
      }).catch((err: unknown) => {
        log.warn('console/audit.trace_sessions_listed_failed', {
          error: err instanceof SphyrError ? err : new SphyrError('AUDIT_EMIT_FAILED', { cause: String(err) }),
        });
      }),
    );
  } catch (err: unknown) {
    log.warn('console/audit.trace_sessions_listed_failed', {
      error: err instanceof SphyrError ? err : new SphyrError('AUDIT_EMIT_FAILED', { cause: String(err) }),
    });
  }
  return traceSessionsResult;
});

/**
 * GET /v1/console/trace/sessions/:sessionHash
 *
 * Returns all requests within a session identified by sessionHash, cross-key.
 * Ownership enforced via JOIN on console_keys (ck.user_id = session.user_id).
 * Returns 404 (not 403) for unowned/missing hashes to avoid leaking existence.
 * Rate limited via checkWindowRateLimit('console:read:${user_id}', 60, 60).
 */
consoleRouter.get('/trace/sessions/:sessionHash', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);

  const sessionHash = c.req.param('sessionHash');
  if (!sessionHash || sessionHash.length === 0 || sessionHash.length > 128) {
    return c.json(errorResponse('INVALID_INPUT', 'Malformed session hash'), 400);
  }

  const user_id_hash = await saltedHash(session.user_id, c.env.LOG_SALT, 'user_id');

  const { results } = await c.env.DB.prepare(
    `SELECT rl.id, rl.method, rl.category, rl.outcome, rl.risk_score, rl.rationale, rl.trace_id, rl.created_at, rl.rule_id, rl.key_id, rl.dest_host, rl.dest_path
     FROM request_logs rl
     JOIN console_keys ck ON ck.key_id = rl.key_id AND ck.user_id = ?
     WHERE rl.sess_token_hash = ? AND rl.user_id_hash = ?
     ORDER BY rl.created_at ASC LIMIT 500`,
  )
    .bind(session.user_id, sessionHash, user_id_hash)
    .all<{
      id: string;
      method: string;
      category: string;
      outcome: string;
      risk_score: number;
      rationale: string | null;
      trace_id: string | null;
      created_at: number;
      rule_id: string | null;
      key_id: string;
      dest_host: string | null;
      dest_path: string | null;
    }>();

  if (!results || results.length === 0) {
    return c.json(errorResponse('NOT_FOUND', 'Session not found'), 404);
  }

  // Batched similar-blocks count query per (key_id, rule_id) — blocking outcomes only.
  // Uses uniqueKeyIds derived from ownership-verified session results (mitigation).
  // ONE query across all unique keys and all registered rule_ids; per-row lookup is O(1).
  // Includes ALL rows in the 24h window per key (no session exclusion). Per-row enrichment
  // subtracts 1 when the row itself is BLOCKING (it's included in the count). Non-blocking
  // rows are not in the BLOCKED/DRY_RUN_BLOCKED count so no subtraction is needed.
  const uniqueKeyIds = Array.from(new Set(results.map((r) => r.key_id)));
  const allRuleIds = getAllRuleIds();
  const since24h = Date.now() - 86_400_000;
  const keyPlaceholders = uniqueKeyIds.map(() => '?').join(', ');
  const ruleIdPlaceholders = allRuleIds.map(() => '?').join(', ');
  const { results: countResults } = await c.env.DB.prepare(
    `SELECT rl.key_id, rl.rule_id, COUNT(*) as cnt FROM request_logs rl
     WHERE rl.key_id IN (${keyPlaceholders}) AND rl.rule_id IN (${ruleIdPlaceholders})
     AND rl.created_at >= ? AND rl.outcome IN ('BLOCKED', 'DRY_RUN_BLOCKED')
     GROUP BY rl.key_id, rl.rule_id`,
  )
    .bind(...uniqueKeyIds, ...allRuleIds, since24h)
    .all<{ key_id: string; rule_id: string; cnt: number }>();

  const countsByKeyAndRule: Record<string, Record<string, number>> = {};
  for (const r of countResults ?? []) {
    (countsByKeyAndRule[r.key_id] ??= {})[r.rule_id] = r.cnt;
  }

  const enriched = results.map((row) => {
    const meta = row.rule_id ? getRuleMetadata(row.rule_id) : null;
    const analytics_bucket = meta?.category ?? null;
    let similar_blocks_count: number | null = null;
    if (analytics_bucket !== null) {
      const peerRuleIds = getRulesByCategory(analytics_bucket);
      const totalInCategory = peerRuleIds.reduce((s, rid) => s + (countsByKeyAndRule[row.key_id]?.[rid] ?? 0), 0);
      const isBlockingRow = row.outcome === 'BLOCKED' || row.outcome === 'DRY_RUN_BLOCKED';
      similar_blocks_count = isBlockingRow ? Math.max(0, totalInCategory - 1) : totalInCategory;
    }
    return {
      ...row,
      rule_name: meta?.name ?? null,
      docs_url: meta?.docs_url ?? null,
      analytics_bucket,
      similar_blocks_count,
    };
  });

  // Best-effort audit emission via waitUntil — failures must NOT degrade the trace response.
  // Only emit on success path (after the 200 response is computed). 404 path does not emit.
  // Critical ordering (RESEARCH Pattern 3): capture c.json result FIRST, then schedule waitUntil.
  const traceSessionResult = c.json({ requests: enriched });
  // Guard: executionCtx may be unavailable in test environments — best-effort only.
  try {
    c.executionCtx.waitUntil(
      emitConsoleAudit(c.env.DB, {
        actor: session.user_id,
        action_type: 'trace.session_viewed',
        target_type: 'session',
        target_id: sessionHash,
        target_label: null,
        ip: getClientIp(c) ?? null,
        payload: { session_hash: sessionHash },
      }).catch((err: unknown) => {
        log.warn('console/audit.trace_session_viewed_failed', {
          error: err instanceof SphyrError ? err : new SphyrError('AUDIT_EMIT_FAILED', { cause: String(err) }),
        });
      }),
    );
  } catch (err: unknown) {
    log.warn('console/audit.trace_session_viewed_failed', {
      error: err instanceof SphyrError ? err : new SphyrError('AUDIT_EMIT_FAILED', { cause: String(err) }),
    });
  }
  return traceSessionResult;
});

// --- Analytics ---

// Error code → category mapping
const OUTCOME_CATEGORY: Record<string, keyof AnalyticsByCategory> = {
  RATE_LIMITED: 'rate_budget',
  HOURLY_BUDGET_EXCEEDED: 'rate_budget',
  KEY_BUDGET_EXCEEDED: 'rate_budget',
  INSUFFICIENT_CREDITS: 'rate_budget',
  SIG_INVALID: 'auth_session',
  SIG_EXPIRED: 'auth_session',
  SESS_IP_MISMATCH: 'auth_session',
  SESS_INVALID: 'auth_session',
  AUTH_FAILED: 'auth_session',
  SSRF_BLOCKED: 'ssrf_url',
  DOMAIN_BANNED: 'ssrf_url',
  DESTINATION_NOT_ALLOWED: 'ssrf_url',
  REDIRECT_BLOCKED: 'ssrf_url',
  HTTPS_REQUIRED: 'ssrf_url',
  INVALID_URL: 'ssrf_url',
  DNS_FAILED: 'ssrf_url',
  ENTROPY_BLOCKED: 'exfiltration',
  REGISTERED_SECRET_BLOCKED: 'exfiltration',
  HEADER_COLLISION: 'exfiltration',
  HEADER_INVALID: 'exfiltration',
  INBOUND_SAFETY_BLOCKED: 'inbound_safety',
  HONEYTOKEN: 'inbound_safety',
};

interface AnalyticsByCategory {
  rate_budget: number;
  auth_session: number;
  ssrf_url: number;
  exfiltration: number;
  inbound_safety: number;
}

// ─── Analytics helpers ────────────────────────────────────────────────────────

type ByDayRow = { day: string; outcome: string; cnt: number };
type OutcomeRow = { outcome: string; day: string; cnt: number };
type CreditRow = { day: string; total_microcents: number };
type BalRow = { balance: number };
type RecentEventRow = {
  key_name: string;
  method: string;
  category: string;
  outcome: string;
  risk_score: number;
  rationale: string | null;
  created_at: number;
  session_hash: string | null;
  key_id: string;
};
type PriorOutcomeRow = { outcome: string; cnt: number };

async function batchAnalyticsQueries(
  db: D1Database,
  userId: string,
  user_id_hash: string,
  sinceMs: number,
  keyId: string | null,
  windowMs: number = 86_400_000,
): Promise<{
  byDayRows: ByDayRow[];
  outcomeRows: OutcomeRow[];
  creditRows: CreditRow[];
  balance: number;
  recentEventRows: RecentEventRow[];
  priorRequests: { total_passed: number; total_blocked: number };
}> {
  const kCond = keyId ? ' AND key_id = ?' : '';
  //  CONTRACT step: user_id_hash is now the sole identifier for request_logs.
  // Bind order: user_id_hash, sinceMs, [keyId if present].
  const bindSingle = (stmt: D1PreparedStatement) =>
    keyId ? stmt.bind(user_id_hash, sinceMs, keyId) : stmt.bind(user_id_hash, sinceMs);

  // Prior period bounds: the window immediately before the current window
  const priorSinceMs = sinceMs - windowMs;
  const priorUntilMs = sinceMs;

  const [r1, r2, r3, r4, r5, r6] = await db.batch([
    bindSingle(
      db.prepare(
        `SELECT strftime('%Y-%m-%d', created_at / 1000, 'unixepoch') AS day, outcome, COUNT(*) AS cnt
       FROM request_logs WHERE user_id_hash = ? AND created_at >= ?${kCond}
       GROUP BY day, outcome ORDER BY day ASC`,
      ),
    ),
    bindSingle(
      db.prepare(
        `SELECT outcome, strftime('%Y-%m-%d', created_at / 1000, 'unixepoch') AS day, COUNT(*) AS cnt
       FROM request_logs WHERE user_id_hash = ? AND created_at >= ? AND outcome != 'ALLOWED'${kCond}
       GROUP BY outcome, day ORDER BY outcome, day ASC`,
      ),
    ),
    bindSingle(
      db.prepare(
        `SELECT strftime('%Y-%m-%d', created_at / 1000, 'unixepoch') AS day, SUM(credits_used) AS total_microcents
       FROM request_logs WHERE user_id_hash = ? AND created_at >= ?${kCond}
       GROUP BY day ORDER BY day ASC`,
      ),
    ),
    db.prepare('SELECT balance FROM credit_balances WHERE user_id = ?').bind(userId),
    // 5th query: recent non-ALLOWED events user-wide (NOT filtered by keyId — per Pitfall 4)
    // AND ck.user_id = ? added as defense-in-depth ownership check on the JOIN
    // r5: adds sess_token_hash (as session_hash) and rl.key_id for filter-aware Investigate links
    db
      .prepare(
        `SELECT ck.name AS key_name, rl.method, rl.category, rl.outcome,
             rl.risk_score, rl.rationale, rl.created_at,
             rl.sess_token_hash AS session_hash, rl.key_id AS key_id
       FROM request_logs rl
       JOIN console_keys ck ON ck.key_id = rl.key_id AND ck.user_id = ?
       WHERE rl.user_id_hash = ? AND rl.outcome != 'ALLOWED' AND rl.created_at >= ?
       ORDER BY rl.created_at DESC LIMIT 20`,
      )
      .bind(userId, user_id_hash, sinceMs),
    // 6th query: prior-period outcome counts for trend deltas
    keyId
      ? db
          .prepare(
            `SELECT outcome, COUNT(*) AS cnt FROM request_logs
           WHERE user_id_hash = ? AND created_at >= ? AND created_at < ? AND key_id = ?
           GROUP BY outcome`,
          )
          .bind(user_id_hash, priorSinceMs, priorUntilMs, keyId)
      : db
          .prepare(
            `SELECT outcome, COUNT(*) AS cnt FROM request_logs
           WHERE user_id_hash = ? AND created_at >= ? AND created_at < ?
           GROUP BY outcome`,
          )
          .bind(user_id_hash, priorSinceMs, priorUntilMs),
  ]);

  // Compute prior_requests from r6 rows
  let priorPassed = 0;
  let priorBlocked = 0;
  for (const row of (r6!.results ?? []) as PriorOutcomeRow[]) {
    if (row.outcome === 'ALLOWED') {
      priorPassed += row.cnt;
    } else {
      priorBlocked += row.cnt;
    }
  }

  return {
    byDayRows: (r1!.results ?? []) as ByDayRow[],
    outcomeRows: (r2!.results ?? []) as OutcomeRow[],
    creditRows: (r3!.results ?? []) as CreditRow[],
    balance: ((r4!.results ?? []) as BalRow[])[0]?.balance ?? 0,
    recentEventRows: (r5!.results ?? []) as RecentEventRow[],
    priorRequests: { total_passed: priorPassed, total_blocked: priorBlocked },
  };
}

function buildRequestsSection(rows: ByDayRow[]) {
  const dayMap = new Map<string, { passed: number; blocked: number }>();
  let totalPassed = 0,
    totalBlocked = 0;
  for (const row of rows) {
    if (!dayMap.has(row.day)) dayMap.set(row.day, { passed: 0, blocked: 0 });
    const e = dayMap.get(row.day)!;
    if (row.outcome === 'ALLOWED') {
      e.passed += row.cnt;
      totalPassed += row.cnt;
    } else {
      e.blocked += row.cnt;
      totalBlocked += row.cnt;
    }
  }
  const total = totalPassed + totalBlocked;
  return {
    by_day: [...dayMap.entries()].map(([date, v]) => ({ date, ...v })),
    total_passed: totalPassed,
    total_blocked: totalBlocked,
    block_rate: total > 0 ? totalBlocked / total : 0,
  };
}

function buildBlocksSection(rows: OutcomeRow[], allDays: string[]) {
  const categories: AnalyticsByCategory = {
    rate_budget: 0,
    auth_session: 0,
    ssrf_url: 0,
    exfiltration: 0,
    inbound_safety: 0,
  };
  const totals = new Map<string, number>();
  const byDay = new Map<string, Map<string, number>>();
  for (const row of rows) {
    const cat = OUTCOME_CATEGORY[row.outcome];
    if (cat) categories[cat] += row.cnt;
    totals.set(row.outcome, (totals.get(row.outcome) ?? 0) + row.cnt);
    if (!byDay.has(row.outcome)) byDay.set(row.outcome, new Map());
    byDay.get(row.outcome)!.set(row.day, row.cnt);
  }
  const topCodes = [...totals.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([code, codeTotal]) => ({
      code,
      total: codeTotal,
      by_day: allDays.map((d) => byDay.get(code)?.get(d) ?? 0),
    }));
  return { categories, topCodes };
}

function buildCreditSection(rows: CreditRow[], balanceMicrocents: number) {
  const by_day = rows.map((r) => ({
    date: r.day,
    credits_used: Math.round(fromMicro(r.total_microcents)),
  }));
  const avg_per_day =
    by_day.length > 0 ? Math.round(by_day.reduce((s, r) => s + r.credits_used, 0) / by_day.length) : 0;
  const balanceCredits = Math.round(fromMicro(balanceMicrocents));
  const projected_depletion =
    avg_per_day > 0
      ? new Date(Date.now() + (balanceCredits / avg_per_day) * 86_400_000).toISOString().slice(0, 10)
      : null;
  return { by_day, avg_per_day, projected_depletion };
}

async function fetchAeLatency(env: Env): Promise<{ p50: number; p95: number; p99: number } | null> {
  const aeToken = (env as Env & { CF_AE_READ_TOKEN?: string; CF_ACCOUNT_ID?: string }).CF_AE_READ_TOKEN;
  const acctId = (env as Env & { CF_ACCOUNT_ID?: string }).CF_ACCOUNT_ID;
  if (!aeToken || !acctId) return null;
  try {
    const aeRes = await fetch(`https://api.cloudflare.com/client/v4/accounts/${acctId}/analytics_engine/sql`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aeToken}`, 'Content-Type': 'text/plain' },
      body: `SELECT
          quantileExactWeighted(0.5)(double1,  _sample_interval) AS p50,
          quantileExactWeighted(0.95)(double1, _sample_interval) AS p95,
          quantileExactWeighted(0.99)(double1, _sample_interval) AS p99
          FROM pipeline_latency WHERE timestamp > NOW() - INTERVAL '1' HOUR`,
    });
    if (!aeRes.ok) return null;
    const aeData = await aeRes.json<{ data: [{ p50: number; p95: number; p99: number }] }>();
    const row = aeData.data?.[0];
    return row ? { p50: Math.round(row.p50), p95: Math.round(row.p95), p99: Math.round(row.p99) } : null;
  } catch {
    return null;
  }
}

// GET /analytics
consoleRouter.get('/analytics', async (c) => {
  const session = c.get('console_user') as ConsoleSession;
  const request_id = c.get('request_id');
  const readRl = await checkWindowRateLimit(c.env.SESSION_GUARD, `console:read:${session.user_id}`, 60, 60, request_id);
  if (!readRl.allowed) {
    return c.json(errorResponse('RATE_LIMITED', 'Too many requests. Try again shortly.'), 429);
  }
  const userId = session.user_id;
  const periodParam = c.req.query('period') ?? '7d';
  const keyIdParam = c.req.query('key_id') ?? null;
  const periodDays = periodParam === '30d' ? 30 : periodParam === '24h' ? 1 : 7;
  const windowMs = periodDays * 86_400_000;
  const sinceMs = Date.now() - windowMs;

  if (keyIdParam) {
    const owns = await c.env.DB.prepare(
      'SELECT key_id FROM console_keys WHERE key_id = ? AND user_id = ? AND revoked_at IS NULL',
    )
      .bind(keyIdParam, userId)
      .first();
    if (!owns) return c.json(errorResponse('FORBIDDEN', 'Key not found or not owned by you'), 403);
  }

  // hash the userId for request_logs filter queries in batchAnalyticsQueries.
  const user_id_hash = await saltedHash(userId, c.env.LOG_SALT, 'user_id');

  const [{ byDayRows, outcomeRows, creditRows, balance, recentEventRows, priorRequests }, latency] = await Promise.all([
    batchAnalyticsQueries(c.env.DB, userId, user_id_hash, sinceMs, keyIdParam, windowMs),
    fetchAeLatency(c.env),
  ]);

  const requests = buildRequestsSection(byDayRows);
  const allDays = requests.by_day.map((d) => d.date);
  const { categories, topCodes } = buildBlocksSection(outcomeRows, allDays);
  const credit_velocity = buildCreditSection(creditRows, balance);

  return c.json({
    period: periodParam,
    requests,
    latency,
    blocks_by_category: categories,
    error_code_trend: topCodes,
    credit_velocity,
    recent_events: recentEventRows.map((e) => ({
      key_name: e.key_name,
      method: e.method,
      category: e.category,
      outcome: e.outcome,
      risk_score: e.risk_score,
      rationale: e.rationale,
      created_at: e.created_at,
      session_hash: e.session_hash,
      key_id: e.key_id,
    })),
    prior_requests: priorRequests,
  });
});


export { consoleRouter };
export default consoleRouter;
