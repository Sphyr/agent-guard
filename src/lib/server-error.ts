// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Server-side structured error.
 *
 * Minimal by design: server-internal errors carry only a stable `code` and
 * optional structured `context`. Client-facing fields (`retryable`, `requestId`,
 * `docsUrl`, `remediationAction`, `denialProof`) belong on `errorResponse()`
 * outputs, NOT on thrown instances.
 *
 * The structured logger in src/lib/log.ts reads ONLY `.code` + `.context` —
 * NEVER `.message`. This closes the Error.stack / err.message PII leakage gap
 * documented inline at the call site.
 *
 * Usage:
 *   throw new SphyrError(ERR.FETCH_ERROR, { status: res.status, url });
 *   throw new SphyrError('INVALID_OPERATION', { field: 'enabled' });
 */
export class SphyrError extends Error {
  readonly code: string;
  /**
   * Values MUST be flat (primitives only: string, number, boolean, null).
   * Do NOT nest objects — the logger's depth-bounded PII scrubber (MAX_SCRUB_DEPTH
   * in log.ts) may not reach deeply nested string values.
   */
  readonly context?: Record<string, unknown>;

  constructor(code: string, context?: Record<string, unknown>) {
    super(code); // message = code; logger NEVER reads .message — only .code + .context
    this.name = 'SphyrError';
    this.code = code;
    this.context = context;
  }
}
