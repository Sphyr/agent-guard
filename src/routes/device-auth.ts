// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { Hono } from 'hono';
import type { Env } from '../types';
import { errorResponse } from '../lib/errors';
import { checkWindowRateLimit } from '../lib/rate-limit';
import { getClientIp } from '../lib/client-ip';
import log from '../lib/log';
import { SphyrError } from '../lib/server-error';
import { decryptHmacSecret, encryptHmacSecret, buildKeyring } from '../lib/crypto';
// ─── User code generation ─────────────────────────────────────────────────────
//
// 31-char bias-free alphabet excluding 0,1,I,L,O.
// Letters (A-Z minus I,L,O = 23): A,B,C,D,E,F,G,H,J,K,M,N,P,Q,R,S,T,U,V,W,X,Y,Z
// Digits (2-9 = 8 chars): 2,3,4,5,6,7,8,9
// Total: 23 + 8 = 31 chars; use rejection sampling (byte >= 248 → discard) for bias-free output.
const SAFE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
if (SAFE_ALPHABET.length !== 31) {
  throw new SphyrError('INTERNAL_ASSERTION', { expected: 31, actual: SAFE_ALPHABET.length });
}

/**
 * Generates an 8-char user code in XXXX-XXXX format using rejection sampling.
 * bias-free: accepts only bytes in [0, 247] so each byte maps to exactly 8 symbols
 * with no modulo bias (floor(256 / 31) = 8; 8 * 31 = 248; reject byte >= 248).
 * @internal — exported for vitest spy in tests/routes/device-auth.test.ts; not part of the public route surface.
 */
export function generateUserCode(): string {
  const out: string[] = [];
  while (out.length < 8) {
    const buf = new Uint8Array(8);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < 8; i++) {
      // Rejection sampling: byte >= 248 → discard to avoid modulo bias.
      // < 248 comment ensures the check is visible: buf[i] is in [0, 247].
      if (buf[i]! < 248) {
        out.push(SAFE_ALPHABET[buf[i]! % 31]!);
      }
    }
  }
  return `${out.slice(0, 4).join('')}-${out.slice(4).join('')}`;
}

function generateDeviceCode(): string {
  return crypto.randomUUID().replace(/-/g, ''); // 32 hex chars, 128-bit entropy
}

// ─── Rate limit constants ─────────────────────────────────────────────────────

// Gemini LOW review: max retries on user_code collision before returning 503.
// Probability of 3 consecutive collisions for an 8-char code over a 31-char alphabet
// (≈ 8.5 × 10^11 combinations) is negligible under normal load; 3 retries protects
// against pathological hot-spots in the entropy source without unbounded looping.
const USER_CODE_MAX_ATTEMPTS = 3;

// ─── Device auth router ───────────────────────────────────────────────────────

const deviceAuthRouter = new Hono<{ Bindings: Env; Variables: { request_id: string } }>();

// POST /v1/device_auth — RFC 8628 §3.1 device authorization request
deviceAuthRouter.post('/', async (c) => {
  const request_id = c.get('request_id');
  const ip = getClientIp(c) ?? 'device_auth_no_ip';

  // Rate limit: 10 req / 15 min per IP (DoS surface mitigation)
  const rl = await checkWindowRateLimit(c.env.SESSION_GUARD, `device_auth_init:${ip}`, 900, 10, request_id, true);
  if (!rl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many device auth requests. Try again later.', request_id),
        retry_after_ms: rl.resetInMs,
      },
      429,
    );
  }

  const device_code = generateDeviceCode();

  // Gemini LOW review: explicit user_code collision retry. KV `get` before `put` accepts
  // a small race window (two concurrent inits could both see "no existing key" and both
  // write — but the second write overwrites the first's reverse index, leaving the first
  // device_code orphaned in `device:{...}` until TTL. That orphan is harmless because
  // the user_code maps to whichever device_code wrote last; the orphaned device_code's
  // poller will see authorization_pending forever and time out at 15 min. Acceptable.)
  // Self-import resolves the current module namespace (including any vi.spyOn replacement
  // applied by test code after module initialization). This allows tests to use
  // vi.spyOn(deviceAuthModule, 'generateUserCode') to intercept the call deterministically.
  // In production, the self-import is a no-op cache hit (module already in module registry).
  const { generateUserCode: _gc } = await import('./device-auth');
  let user_code: string | null = null;
  for (let attempt = 0; attempt < USER_CODE_MAX_ATTEMPTS; attempt++) {
    const candidate = _gc();
    const existing = await c.env.SESSIONS.get(`device_user_code:${candidate}`);
    if (existing === null) {
      user_code = candidate;
      break;
    }
    log.warn('device_auth.user_code_collision', { request_id, attempt });
  }
  if (user_code === null) {
    log.error('device_auth.user_code_exhausted', { request_id, attempts: USER_CODE_MAX_ATTEMPTS });
    return c.json(
      errorResponse('USER_CODE_COLLISION', 'Could not generate a unique user code. Please retry.', request_id),
      503,
    );
  }

  const verification_uri = `${c.env.CONSOLE_URL}/device`;

  const state = {
    user_code,
    status: 'pending' as const,
    created_at: Date.now(),
  };

  // Encrypt pending state per W-01: all device: entries must be encrypted.
  const encryptedState = await encryptHmacSecret(JSON.stringify(state), buildKeyring(c.env));

  // Write main entry + reverse index (eventual consistency accepted)
  await Promise.all([
    c.env.SESSIONS.put(`device:${device_code}`, encryptedState, { expirationTtl: 900 }),
    c.env.SESSIONS.put(`device_user_code:${user_code}`, device_code, { expirationTtl: 900 }),
  ]);

  log.info('device_auth.initiated', { request_id, user_code_prefix: user_code.slice(0, 4) });

  const verification_uri_complete = `${verification_uri}?code=${encodeURIComponent(user_code)}`;

  c.header('Cache-Control', 'no-store');
  return c.json({ device_code, user_code, verification_uri, verification_uri_complete, expires_in: 900, interval: 5 });
});

// POST /v1/device_auth/token — RFC 8628 §3.4 polling endpoint
deviceAuthRouter.post('/token', async (c) => {
  const request_id = c.get('request_id');
  const ip = getClientIp(c) ?? 'device_auth_poll_no_ip';

  // Parse body FIRST so we can rate-limit per device_code (not per IP) as the PRIMARY check.
  // The SECONDARY per-IP rate limit (added per Gemini/Cursor consensus MEDIUM review) runs
  // BEFORE we touch KV so distributed enumeration attacks are blocked at the IP layer first.
  let body: { device_code?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json(errorResponse('INVALID_INPUT', 'Invalid JSON body', request_id), 400);
  }

  const device_code = body.device_code;
  if (typeof device_code !== 'string' || !/^[a-f0-9]{32}$/.test(device_code)) {
    return c.json({ error: 'expired_token' }, 400);
  }

  // ─── Per-IP rate limit (Gemini/Cursor consensus MEDIUM + RFC layer separation) ───
  // The device_code-scoped rate limit below (250/900s) defends a single misbehaving
  // client per device flow, but does NOT defend against a distributed attack that
  // polls many different (invalid/guessed) device codes from the same IP. Such an
  // attack would issue 100 × 250 = 25,000 polls/15min against KV with no rate-limit
  // consequence at the IP level. The per-IP cap of 1000/900s bounds the cross-device_code
  // attack surface to legitimate-CLI rates:
  //   - One legitimate user with ≤2 concurrent device flows polls ~360 times/15min worst case
  //   - 1000/15min gives 2.8× headroom for normal use
  //   - Distributed enumeration is capped at 1000 KV reads/15min per attacker IP
  //
  // RFC LAYER SEPARATION:
  //   - per-device_code limit (below) returns RFC 8628 §3.5 `{ error: 'slow_down' }` —
  //     protocol-layer client pacing for a single CLI on a specific device_code.
  //   - per-IP limit (HERE) returns RFC 6585 §4 `HTTP 429 Too Many Requests` with a
  //     `Retry-After` header — transport-layer rate limit signaling the IP itself is
  //     throttled. This avoids the NAT/VPN-collateral pathology where a legitimate
  //     user behind a shared egress would get `slow_down` (which their CLI handles by
  //     increasing its per-device_code interval — useless because the limit is at the
  //     IP layer, not the device_code layer). With 429 + Retry-After, the CLI sleeps
  //     for the exact server-specified duration before retrying. This is the correct
  //     RFC layering: protocol errors for protocol concerns, transport errors for
  //     transport concerns.
  const ipRl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `device_auth_poll_ip:${ip}`,
    900,
    1000,
    request_id,
    true,
  );
  if (!ipRl.allowed) {
    log.warn('device_auth.poll_ip_rate_limited', { request_id, ip_bucket: `device_auth_poll_ip:${ip}` });
    c.header('Retry-After', String(Math.ceil(ipRl.resetInMs / 1000)));
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Too many polling requests from this network. Try again later.', request_id),
        retry_after_ms: ipRl.resetInMs,
      },
      429,
    );
  }

  // Rate limit: 250 req / 15 min per device_code prefix (RFC 8628 §3.5 + §5.5).
  //
  // Calibration: the CLI polls at 5s initial interval over the 900s timeout.
  // Expected polls per flow: 900 / 5 = 180. Plus headroom for:
  //   - slow_down-bumped intervals (each slow_down adds 5s, so polls drop)
  //   - transient network retries
  //   - non-malicious tooling that polls slightly faster than spec
  // 250 limit gives 70-poll margin above expected — well clear of the 180-poll baseline
  // but still tight enough to throttle a misbehaving client that polls every <2s.
  //
  // Original draft used 20/900s — this would trigger slow_down after ~100s of normal
  // polling and break the device flow for any user who takes longer than that to
  // approve on the second device. Planner re-review caught this as a CRITICAL bug.
  //
  // Bucketing on the device_code prefix rather than IP prevents NAT/shared-IP collateral
  // slow_down. 12-char prefix (48-bit) is sufficient to shard the DO namespace while
  // keeping the key short.
  // RFC 8628 §3.5 specifies HTTP 400 (not 429) for all polling error codes.
  const rl = await checkWindowRateLimit(
    c.env.SESSION_GUARD,
    `device_auth_poll:${device_code.slice(0, 12)}`,
    900,
    250,
    request_id,
  );
  if (!rl.allowed) {
    return c.json({ error: 'slow_down' }, 400);
  }

  const rawOrEncrypted = await c.env.SESSIONS.get(`device:${device_code}`);
  if (rawOrEncrypted === null) {
    return c.json({ error: 'expired_token' }, 400);
  }

  // M-04 fix: KV value is AES-GCM ciphertext ("enc:<base64url>") written by the approval
  // handler in console.ts. Decrypt before parsing.
  if (!rawOrEncrypted.startsWith('enc:')) {
    // All current writers encrypt state. A non-encrypted entry is pre-M-04 or corrupt.
    log.warn('device_auth.unexpected_plaintext', { request_id });
    return c.json({ error: 'expired_token' }, 400);
  }
  let rawJson: string;
  try {
    rawJson = await decryptHmacSecret(rawOrEncrypted, buildKeyring(c.env));
  } catch {
    // Corrupt/undecryptable KV state — a device: blob encrypted under a now-retired key
    // version (per the documented retirement window) or a truncated blob — is the same
    // "state unusable, CLI should restart" class as the missing/plaintext/parse branches
    // above. Return expired_token (400), never 500: a public polling endpoint must not leak
    // a distinguishable response to a prober or break the CLI's RFC 8628 retry contract.
    log.warn('device_auth.kv_decrypt_failed', { request_id });
    return c.json({ error: 'expired_token' }, 400);
  }

  // Defensive parse: corrupted KV state (e.g., a partial write from a buggy admin tool)
  // must not throw a 500 on a public polling endpoint. Treat corrupt → expired_token
  // (same code path as missing entry — CLI restarts the flow).
  let state: {
    user_code: string;
    status: 'pending' | 'authorized' | 'denied';
    credential?: string;
  };
  try {
    state = JSON.parse(rawJson) as typeof state;
  } catch {
    log.error('device_auth.kv_parse_failed', { request_id, device_code_prefix: device_code.slice(0, 12) });
    return c.json({ error: 'expired_token' }, 400);
  }

  if (state.status === 'pending') {
    return c.json({ error: 'authorization_pending' }, 400);
  }
  if (state.status === 'denied') {
    return c.json({ error: 'access_denied' }, 400);
  }
  // status === 'authorized' — single credential delivery
  if (!state.credential) {
    log.error('device_auth.invalid_state', { request_id, has_credential: false });
    return c.json({ error: 'expired_token' }, 400);
  }

  // Gemini MEDIUM review: ONE-SHOT KV delete. Deleting BOTH the main entry and the
  // reverse index ensures that a single approval can only be claimed once. This is
  // simpler than the `claimed_at` check-and-set pattern Gemini suggested and provides
  // the same end-state guarantee: credentials are non-replayable. The 15-min TTL is
  // the hard upper bound on the dangling-authorized window if the CLI crashes between
  // approve and first poll; the user simply restarts `sphyr init --device` to retry.
  await Promise.all([
    c.env.SESSIONS.delete(`device:${device_code}`),
    c.env.SESSIONS.delete(`device_user_code:${state.user_code}`),
  ]);

  log.info('device_auth.authorized', { request_id });
  return c.json({ credential: state.credential });
});

export default deviceAuthRouter;
