// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * @security Standard error codes for autocomplete and type safety.
 * Codes should usually not be changed, but structuring is allowed for pre-launch refinements.
 */
export const ERR = {
  SESS_INVALID: 'SESS_INVALID',
  SESS_IP_MISMATCH: 'SESS_IP_MISMATCH',
  SIG_INVALID: 'SIG_INVALID',
  SIG_EXPIRED: 'SIG_EXPIRED',
  SIG_PROCESSING_ERROR: 'SIG_PROCESSING_ERROR',
  RATE_LIMITED: 'RATE_LIMITED',
  GLOBAL_PAUSE: 'GLOBAL_PAUSE',
  SSRF_BLOCKED: 'SSRF_BLOCKED',
  INVALID_URL: 'INVALID_URL',
  HTTPS_REQUIRED: 'HTTPS_REQUIRED',
  PORT_NOT_ALLOWED: 'PORT_NOT_ALLOWED',
  DOMAIN_BANNED: 'DOMAIN_BANNED',
  DESTINATION_NOT_ALLOWED: 'DESTINATION_NOT_ALLOWED',
  DNS_FAILED: 'DNS_FAILED',
  HONEYTOKEN: 'HONEYTOKEN',
  DB_OVERLOAD: 'DB_OVERLOAD',
  FETCH_ERROR: 'FETCH_ERROR',
  REDIRECT_BLOCKED: 'REDIRECT_BLOCKED',
  INSUFFICIENT_CREDITS: 'INSUFFICIENT_CREDITS',
  HEADER_COLLISION: 'HEADER_COLLISION',
  HEADER_INVALID: 'HEADER_INVALID',
  AUTH_FAILED: 'AUTH_FAILED',
  KEY_PAUSED: 'KEY_PAUSED',
  /** A key and its parent belong to different users (admin_set_key_lineage, audit_sess). */
  LINEAGE_CROSS_USER: 'LINEAGE_CROSS_USER',
  /** A skill label was given for a key with no parent (admin_set_key_lineage). */
  SKILL_ON_ROOT_KEY: 'SKILL_ON_ROOT_KEY',
  ENTROPY_BLOCKED: 'ENTROPY_BLOCKED',
  REGISTERED_SECRET_BLOCKED: 'REGISTERED_SECRET_BLOCKED',
  KEY_BUDGET_EXCEEDED: 'KEY_BUDGET_EXCEEDED',
  SESSION_CREATE_FAILED: 'SESSION_CREATE_FAILED',
  FAIL_SAFE_EXHAUSTED: 'FAIL_SAFE_EXHAUSTED',
  HOURLY_BUDGET_EXCEEDED: 'HOURLY_BUDGET_EXCEEDED',
  INBOUND_SAFETY_BLOCKED: 'INBOUND_SAFETY_BLOCKED',
  CONFIG_MISSING: 'CONFIG_MISSING',
  IDEMPOTENCY_CONFLICT: 'IDEMPOTENCY_CONFLICT',
} as const;

export type ErrorCode = (typeof ERR)[keyof typeof ERR];

/**
 * Codes whose errors are safe and meaningful to retry (transient / reset-window-bound).
 * makeErr() computes `retryable = RETRYABLE_CODES.has(code)` automatically
 * callers never pass `retryable`. Single source of truth for retry classification.
 *
 * Industry-standards note: typed as `ReadonlySet<string>` so consumers cannot mutate the
 * classification at runtime. The Set is constructed once at module load (Cloudflare Workers
 * isolates re-use module-level constants for the lifetime of the isolate, which is
 * effectively immutable per request).
 */
export const RETRYABLE_CODES: ReadonlySet<string> = new Set<string>([
  ERR.RATE_LIMITED,
  ERR.DB_OVERLOAD,
  ERR.FETCH_ERROR,
  ERR.SESSION_CREATE_FAILED,
  ERR.FAIL_SAFE_EXHAUSTED,
  ERR.GLOBAL_PAUSE,
  'UPSTREAM_ERROR',
]);

/**
 * Standard action codes for agent self-healing/remediation.
 */
export type ActionCode =
  | 'REAUTHENTICATE'
  | 'RESIGN'
  | 'CLEAN_BODY'
  | 'BACKOFF'
  | 'TOPUP'
  | 'RETRY_WITH_URL'
  | 'FIX_URL'
  | 'FIX_HEADERS'
  | 'ABORT'
  | 'ABORT_TASK';

// IMPORTANT: success responses do NOT have isError. Only errors set isError: true.
export type McpToolResult = {
  content: { type: 'text'; text: string }[];
  isError?: true;
};

export function makeErr(
  code: ErrorCode | string,
  message: string,
  options?: {
    /**
     * Per-request correlation ID from the HTTP layer. Pass `gctx.request_id` from
     * gateway phases or the tool-registration `request_id` parameter from non-gateway tools.
     * Emitted as `''` when undefined (e.g. errors from shared.ts helpers that have no
     * request context). Never null.
     */
    request_id?: string;
    /**
     * Id of the signed cancellation record behind a KEY_PAUSED refusal (lib/cancellation.ts).
     * Emitted only when a string, so every other error body is unchanged.
     */
    cancellation_id?: string | null;
    remediation?: {
      /**
       * The action type the agent should take.
       * Omit action for non-recoverable errors where no agent-side remediation is possible.
       */
      action?: ActionCode;
      description: string;
      parameters?: Record<string, unknown>;
    };
  },
) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify({
          error: message,
          code,
          retryable: RETRYABLE_CODES.has(code),
          request_id: options?.request_id ?? '',
          docs_url: `https://sphyr.io/docs/errors/${code}`,
          ...(typeof options?.cancellation_id === 'string' ? { cancellation_id: options.cancellation_id } : {}),
          ...(options?.remediation ? { remediation: options.remediation } : {}),
        }),
      },
    ],
    isError: true as const,
  };
}
