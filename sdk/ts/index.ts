// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// Root package entry point — re-exports the full public SDK surface so that
// `import { SphyrClient, SphyrError } from '@sphyr/sdk'` resolves correctly.

export { SphyrClient, parseCredential } from './client.js';
export type { SphyrCallInput } from './client.js';

export {
  SphyrError,
  SphyrAuthError,
  SphyrRateLimitError,
  SphyrSecurityError,
  SphyrDriftError,
  SphyrNetworkError,
  SphyrBillingError,
  SphyrConfigError,
  SphyrRequestError,
  DegradedModeError,
  makeSphyrError,
} from './errors.js';
export type {
  ActionCode,
  ActionRecord,
  ActionRecordPayload,
  Cancellation,
  CancellationPayload,
  DenialProof,
  DenialProofPayload,
} from './errors.js';
export type { SphyrRemediation } from './types.js';
export {
  verifyDenialProofLocally,
  verifyRecordLocally,
  verifyCancellationLocally,
  cancellationIdOf,
  listKeyActivity,
} from './verify.js';
export type { VerifyResult, RecordVerifyResult, CancellationVerifyResult, KeyActivity } from './verify.js';
export { buildRunBundle, verifyRunBundle, RUN_BUNDLE_FORMAT, RUN_BUNDLE_VERSION } from './run-bundle.js';
export type { RunBundle, RunBundleProblem, RunBundleResult, RunBundleSummary, TrustedKeys } from './run-bundle.js';

import { SphyrClient } from './client.js';
import { SPHYR_ORIGINAL_FETCH, SPHYR_ORIGINAL_AXIOS_ADAPTER, tryRequireAxios } from './instrument.js';

/**
 * Per-library instrumentation status returned by autoInstrument().
 */
export interface LibStatus {
  /** 'patched' when the library was found and its adapter replaced; 'not_installed' when the library is absent. */
  status: 'patched' | 'not_installed';
  /** Optional human-readable detail for edge cases (e.g. patching error). */
  reason?: string;
}

/**
 * Structured per-library patch report returned by autoInstrument().
 * Use report.fetch.status and report.axios.status to confirm which HTTP libraries are patched.
 */
export interface PatchReport {
  fetch: LibStatus;
  axios: LibStatus;
}

/**
 * One-line Sphyr setup: creates a SphyrClient and patches globalThis.fetch +
 * axios.defaults.adapter so every outbound HTTP call is signed, scanned,
 * and audited automatically.
 *
 * Mirrors the sentry_sdk.init() pattern. Returns a PatchReport describing
 * which HTTP libraries were patched. To keep a client
 * reference for teardown, construct SphyrClient directly and call instrument().
 *
 * **Breaking change from pre-v0.27.0:** this function previously returned
 * a SphyrClient. It now returns a PatchReport. Callers that did
 * `const client = autoInstrument(...)` and then called client methods must
 * use `new SphyrClient({ ... })` + `client.instrument()` instead.
 *
 * @example
 *   import { autoInstrument } from '@sphyr/sdk';
 *   const report = autoInstrument({
 *     credential: process.env.SPHYR_CREDENTIAL!,
 *   });
 *   // report.fetch.status === 'patched'
 *   // Every fetch() call is now signed automatically.
 *
 * Fail-closed by default: if the Sphyr gateway is unreachable, instrumented requests
 * throw SphyrNetworkError rather than leaving unscreened. Pass `failClosed: false` to
 * prioritize app uptime over strict enforcement (logs an UNGUARDED warning, passes through).
 */
export function autoInstrument(
  options: {
    /**
     * Optional — single sphyr_v1_<keyId>.<signingSecret> credential.
     * Falls back to SPHYR_CREDENTIAL env var, then ~/.sphyr/config.json (`sphyr login`).
     */
    credential?: string;
    mcpUrl?: string;
    failClosed?: boolean;
    /**
     * When true (default), kick off the session handshake in the background so the first
     * instrumented request skips the cold-start round-trip. Skipped automatically when
     * instrumentation is already active. Set false to defer the handshake to the first call.
     */
    prewarm?: boolean;
    /**
     * Pin gateway traffic to a single HTTP/2 connection (default true) so concurrent requests
     * share one egress IP and cannot trip the server's session-IP binding on NAT/CGNAT hosts.
     * Node ≥ 20 + https only. Set false to opt out.
     */
    pinConnection?: boolean;
  } = {},
): PatchReport {
  // warn if instrumentation is already active so silent credential-rotation
  // bugs are detectable. The sentinel check mirrors patchFetch() idempotency guard.
  const g = globalThis as unknown as Record<symbol, unknown>;
  const alreadyActive = g[SPHYR_ORIGINAL_FETCH] !== undefined || g[SPHYR_ORIGINAL_AXIOS_ADAPTER] !== undefined;
  if (alreadyActive) {
    console.warn(
      '[sphyr] autoInstrument() called while instrumentation is already active. ' +
        'New credentials ignored — call uninstrument() first if you need to re-instrument.',
    );
  }
  // Credential resolves inside SphyrClient (arg > SPHYR_CREDENTIAL env > ~/.sphyr/config.json),
  // so `autoInstrument()` with no arguments works after `npx sphyr login`.
  const client = new SphyrClient({
    credential: options.credential,
    mcpUrl: options.mcpUrl,
    ...(options.pinConnection !== undefined ? { pinConnection: options.pinConnection } : {}),
  });
  // Fail-closed by default (security posture); caller may opt into fail-open.
  client.instrument({ failClosed: options.failClosed ?? true });

  // Prewarm the handshake in the background (default on). Skipped when instrumentation was
  // already active — re-instrumenting ignores the new credentials, so warming would be moot.
  // prewarm() never rejects, so the fire-and-forget `void` is safe and does not block the
  // synchronous PatchReport return below.
  if ((options.prewarm ?? true) && !alreadyActive) void client.prewarm();

  // Query sentinel state to build PatchReport.
  const fetchPatched = g[SPHYR_ORIGINAL_FETCH] !== undefined;
  const axiosInstalled = !!tryRequireAxios();
  const axiosPatched = g[SPHYR_ORIGINAL_AXIOS_ADAPTER] !== undefined;

  return {
    fetch: { status: fetchPatched ? 'patched' : 'not_installed' },
    axios: { status: axiosInstalled && axiosPatched ? 'patched' : 'not_installed' },
  };
}
