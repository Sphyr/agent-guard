// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { constantTimeEqual } from './crypto';
import { makeErr } from '../mcp/utils/errors';
import type { Env } from '../types';

export type AuthResult = { ok: true } | { ok: false; code: 'RATE_LIMITED' | 'UNAUTHORIZED'; message: string };

/**
 * Validates an admin cookie session with IP binding.
 *
 * Session values are stored as JSON: `{ "ip": "<CF-Connecting-IP>" }`.
 * A legacy bare `"valid"` string is always rejected — requires re-login so
 * the session is re-issued with IP binding.
 *
 * If the stored IP is null (CF-Connecting-IP was absent at login time), the
 * session is rejected. In Cloudflare production CF-Connecting-IP is
 * always present, so session.ip is never null in well-formed sessions.
 *
 * @param storedValue  Raw KV string for `admin_sess:{sessionId}`.
 * @param requestIp    CF-Connecting-IP from the current request, or null.
 */
export function checkAdminSession(storedValue: string, requestIp: string | null): boolean {
  // Reject legacy sessions stored as bare 'valid' — they have no IP binding.
  if (storedValue === 'valid') return false;
  let session: { ip: string | null };
  try {
    session = JSON.parse(storedValue) as { ip: string | null };
  } catch {
    return false;
  }
  // If the stored IP is null (absent at login time), the session is invalid.
  // In Cloudflare production, CF-Connecting-IP is always present, so session.ip is never
  // null. A null-IP session indicates a bypass attempt or a deployment misconfiguration.
  if (session.ip === null) return false;
  // Production: enforce exact IP match.
  return session.ip === requestIp;
}

/** Convert a failed AuthResult into a structured MCP error response. */
export function authResultToMcpError(result: Extract<AuthResult, { ok: false }>) {
  return makeErr(result.code, result.message);
}

const ADMIN_FAIL_KEY_PREFIX = 'admin_fail:';
const RL_MAX = 5; // per-IP threshold
const RL_GLOBAL_MAX = 10; // total-failures-across-all-IPs threshold
const RL_TTL_SEC = 15 * 60; // 15 minutes

export async function checkAdminAuth(
  adminKey: string,
  ip: string,
  env: Env,
  channel: 'dashboard' | 'mcp' | 'cron' = 'dashboard',
  request_id?: string,
): Promise<AuthResult> {
  const rlKey = `${ADMIN_FAIL_KEY_PREFIX}${ip}`;
  const globalKey = `${ADMIN_FAIL_KEY_PREFIX}__global_${channel}__`;

  // A self-hosted gateway may run without the admin Worker, and so without ADMIN_GUARD.
  // The failed-attempt throttle lives in that Durable Object, so without it admin
  // sign-in is refused outright, even with the right key: no throttle, no sign-in.
  if (!env.ADMIN_GUARD) {
    return {
      ok: false,
      code: 'UNAUTHORIZED',
      message: 'Admin sign-in is not configured on this deployment.',
    };
  }

  const authPassed = constantTimeEqual(adminKey ?? '', env.ADMIN_KEY_ID);

  // M-20: ADMIN_GUARD is a local binding in the admin Worker and a cross-script
  // binding in the API Worker when both are deployed (checked above).
  const stub = env.ADMIN_GUARD.get(env.ADMIN_GUARD.idFromName('admin-guard'));
  if (!authPassed) {
    const { blocked } = await stub.checkAndIncrement(rlKey, globalKey, RL_MAX, RL_GLOBAL_MAX, RL_TTL_SEC, request_id);
    if (blocked) {
      return {
        ok: false,
        code: 'RATE_LIMITED',
        message: 'Too many failed attempts. Try again in 15 minutes.',
      };
    }
    return {
      ok: false,
      code: 'UNAUTHORIZED',
      message: 'Unauthorized. Valid admin credentials required.',
    };
  }

  // Success — clear per-IP counter. Global counter expires via TTL naturally;
  // resetting it on success would let an attacker who knows the key clear the
  // lockout signal for future brute-force rounds from new IPs.
  await stub.resetIp(rlKey);
  return { ok: true };
}

/**
 * Returns true if the admin key has sufficient entropy (>= 32 bytes).
 * A shorter key cannot provide adequate security for endpoints that control
 * emergency_stop and key revocation.
 */
export function checkAdminKeyEntropy(adminKeyId: string): boolean {
  const byteLen = new TextEncoder().encode(adminKeyId ?? '').length;
  return byteLen >= 32;
}
