// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { routePath as honoRoutePath } from 'hono/route';
import type { Context } from 'hono';
import log from './log';
import { SphyrError } from './server-error';
import { scrubPii } from './pii';
import { upsertErrorIssue } from './db/error-intel';
import { dispatchOpsAlert } from './alert';
import { ERR } from '../mcp/utils/errors';
import type { Env } from '../types';

// ─── Error Intelligence Capture (fail-open) ──────────────────────────────────
// captureIssue is the shared entry point invoked from BOTH workers' onError
// handlers via ctx.waitUntil(). It computes a route-normalized SHA-256
// fingerprint over an ALLOWLIST-normalized error_code, upserts the error_issues
// row, stores the server-minted sample_request_id, and increments an Analytics
// Engine self-health counter if anything fails.
//
// Two hard invariants (T-145-05/06/07/08):
//   1. It MUST NOT throw — it is called via ctx.waitUntil(), so a rejected
//      Promise would surface as an unhandled rejection. A top-level try/catch
//      mirrors src/lib/alert.ts's fail-open discipline.
//   2. It MUST NOT persist free-text. The error's free-text fields are NEVER
//      read; error_code is normalized to the ERR allowlist ∪ {'UNHANDLED_ERROR'}
//      sentinel BEFORE it enters the fingerprint or the row; the normalized
//      route is the matched Hono route pattern (no path params / query /
//      credentials) and is additionally passed through scrubPii() as
//      defense-in-depth.

// The closed allowlist of valid error codes, built once at module scope.
// SphyrError.code is typed `string`, and ~55 call sites pass free-form literals,
// so any candidate code is UNTRUSTED until it passes this membership check.
// 'UNHANDLED_ERROR' is an allowed internal sentinel even though it is NOT an ERR
// member (there is no ERR.UNHANDLED_ERROR).
const ERR_CODES = new Set<string>(Object.values(ERR));

const UNHANDLED = 'UNHANDLED_ERROR';

/**
 * Normalizes the captured error to an allowlisted error_code.
 *
 * Non-SphyrError → 'UNHANDLED_ERROR'. A SphyrError whose `.code` is in the ERR
 * allowlist persists that exact code; any free-form / injected code (e.g.
 * 'IGNORE PREVIOUS INSTRUCTIONS …') collapses to 'UNHANDLED_ERROR' — closing the
 * Agentjacking / free-text injection vector at the source.
 */
function normalizeErrorCode(err: unknown): string {
  const candidate = err instanceof SphyrError ? err.code : UNHANDLED;
  return ERR_CODES.has(candidate) ? candidate : UNHANDLED;
}

/**
 * Returns the matched Hono route pattern (e.g. '/v1/keys/:id'), NOT the raw URL.
 * Param routes collapse to one pattern → bounded fingerprint cardinality
 * Uses the `hono/route` helper — NEVER the deprecated request-level
 * routePath getter. Returns 'unknown' on no-match or any throw.
 */
function normalizeRoute(c: Context): string {
  try {
    const pattern = honoRoutePath(c); // returns "" when no route matched
    return pattern || 'unknown';
  } catch {
    return 'unknown'; // c.req.matchResult unavailable in some test contexts
  }
}

/** SHA-256 hex of `error_code | normalized_route | worker`. Deterministic for identical inputs. */
async function computeFingerprint(
  errorCode: string,
  normalizedRoute: string,
  worker: 'api' | 'admin',
): Promise<string> {
  const input = `${errorCode}|${normalizedRoute}|${worker}`;
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Capture an unhandled exception into error_issues. FAIL-OPEN — never throws.
 *
 * Called as `c.executionCtx.waitUntil(captureIssue(c.env, err, c, 'api'))` from
 * both onError handlers. The 500 is returned by the caller BEFORE this resolves;
 * capture is fire-and-forget and never blocks or delays the response.
 */
export async function captureIssue(env: Env, err: unknown, c: Context, worker: 'api' | 'admin'): Promise<void> {
  try {
    // (1) Allowlist-normalize the error_code BEFORE it touches the fingerprint or row.
    const errorCode = normalizeErrorCode(err);

    // (2) Matched route pattern (no params / query / credentials); scrubPii as
    // defense-in-depth even though it is already server-controlled.
    const normalizedRoute = scrubPii(normalizeRoute(c));

    // (3) Deterministic fingerprint over the allowlisted code + route + worker.
    const fingerprint = await computeFingerprint(errorCode, normalizedRoute, worker);

    // (4) Server-minted request id (never PII).
    const requestId = c.get('request_id') ?? null;

    // (5) Atomic upsert. ErrorFingerprint.route binds to the normalized_route column.
    // The upsert (in db/error-intel.ts) owns the last_alerted_count watermark and
    // returns firstSighting + the volume threshold crossed (via a guarded CAS), so
    // captureIssue never re-reads the watermark.
    const { firstSighting, count, first_seen, thresholdCrossed } = await upsertErrorIssue(
      env.DB,
      { hash: fingerprint, code: errorCode, route: normalizedRoute, worker, requestId },
      Date.now(),
    );

    // (6) Wave 3 ALERT: dispatch a first-sighting (NEW_ERROR_ISSUE) or a
    // volume-threshold (ERROR_THRESHOLD) ops alert. Goes to OPS_WEBHOOK_URL ONLY —
    // never the security ALERT_WEBHOOK_URL. Guarded on env.OPS_WEBHOOK_URL so the
    // code is dormant-safe until the secret is provisioned. Still inside the
    // top-level try/catch, so a dispatch throw can never surface (fail-open).
    if (env.OPS_WEBHOOK_URL && (firstSighting || thresholdCrossed !== null)) {
      await dispatchOpsAlert(env.OPS_WEBHOOK_URL, {
        event: firstSighting ? 'NEW_ERROR_ISSUE' : 'ERROR_THRESHOLD',
        error_code: errorCode,
        route: normalizedRoute,
        worker,
        count,
        // first_seen comes from the upsert RETURNING row, NOT Date.now().
        first_seen: new Date(first_seen).toISOString(),
        app_name: env.APP_NAME,
      });
    }
  } catch (e) {
    // Fail-open: log via the inline SphyrError-wrapping idiom (mirrors
    // alert.ts:111-114 / 145-PATTERNS.md:66-68 — NOT a toSphyr helper, and
    // 'UNHANDLED_ERROR' is a string literal, not ERR.UNHANDLED_ERROR).
    log.warn('error_intel.capture_failed', {
      error:
        e instanceof SphyrError
          ? e
          : new SphyrError('UNHANDLED_ERROR', { caught: true, errName: e?.constructor?.name ?? 'UnknownError' }),
    });
    // EI-12 self-health: make tracker failures observable. Never throws.
    try {
      env.ANALYTICS?.writeDataPoint({ blobs: ['error_intel_drop'], doubles: [1] });
    } catch {
      /* AE write must never surface */
    }
  }
}
