// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

import type { SphyrRemediation } from './types';

/**
 * Standard remediation action codes — duplicated here from src/mcp/utils/errors.ts
 * so the SDK does not couple to the server source tree at runtime.
 * (The server is the single source of truth for the union; this is a mirror.)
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

// ─── DenialProof shape ─────────────────────────────────────────────────────────

/** Payload signed by the gateway when blocking a post-session request.
 *  Field order matches the canonical SORTED_KEYS used for Ed25519 signing
 *  (alphabetical: block_reason, kid, request_id, session_id, timestamp). */
export interface DenialProofPayload {
  block_reason: string;
  kid: string;
  request_id: string;
  /** Salted reference to the gateway session (64 hex chars), not the session token.
   *  Receipts issued before 2026-12-09 carry the raw token here; both verify. */
  session_id: string;
  timestamp: number;
}

/** Ed25519-signed proof attached to post-session block responses.
 *  `sig` is base64url-encoded (86 chars). Verify with the public key from
 *  GET /.well-known/sphyr-signing-key.json or POST /v1/verify-denial. */
export interface DenialProof {
  payload: DenialProofPayload;
  sig: string;
  /**
   * SPKI base64 encoding of the Ed25519 public key that signed
   * this receipt. Embedded so receipts can be verified offline without
   * contacting Sphyr. Optional for backward compatibility with-era
   * receipts (issued before this field existed).
   */
  publicKey?: string;
  /**
   * Durable public archive URL for the same key.
   * Default: github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub
   */
  keyUrl?: string;
}

// ─── Action record shape ───────────────────────────────────────────────────────

/** Signed fields of an action record (version 1 or 2). The gateway signs every field
 *  present, in sorted key order, so a later version adds fields without breaking
 *  records made earlier. Kept in the wire's snake_case. */
export interface ActionRecordPayload {
  v: number;
  kid: string;
  /** ALLOWED, DRY_RUN_BLOCKED or INBOUND_QUARANTINED for a forwarded request; REFUSED otherwise. */
  outcome: string;
  /** Error code of the rule that refused the request; null when it was forwarded. */
  rule: string | null;
  key_id: string;
  request_id: string;
  /** Unix seconds. */
  ts: number;
  method: string;
  /** Salted hash of the URL, the same value as the gateway's request log. */
  url_hash: string;
  upstream_status: number | null;
  /** Fingerprint of the card the key was issued from; null when none. */
  card_fingerprint: string | null;
  /** Fields added by later versions (signed like the rest). Version 2 adds `owner` (the
   *  person or team responsible for the key, or null) and `ancestor_key_id` (the ancestor
   *  key whose state refused the request, or null). Version 3 adds `session_ref` (salted
   *  reference to the session), `seq` (1 for the session's first record, then +1; null only
   *  when the gateway could not number it) and `scope` (`all` or `refused`). A refusal
   *  caused by a paused or revoked key, or by a paused or revoked key it was issued
   *  under, also carries `cancellation_id`: the id of that key's signed cancellation.
   *  A record of a child key labelled with a skill also carries `skill` (the label, e.g.
   *  `pdf`); a record without it verifies the same way. */
  [field: string]: string | number | null;
}

/** Signed action record, as returned in the `record` field of a gateway result. */
export interface ActionRecord {
  payload: ActionRecordPayload;
  sig: string;
  /** SPKI base64 of the signing key (same key as denial proofs). */
  public_key?: string;
  key_url?: string;
}

/** Signed payload of a cancellation record (made when a key is paused or revoked). */
export interface CancellationPayload {
  type: 'cancellation';
  v: number;
  kid: string;
  action: 'pause' | 'revoke';
  /** The key paused or revoked. */
  key_id: string;
  /** Keys issued under key_id at the time, as a JSON array of key ids (a string, so the record stays flat). */
  descendants: string;
  descendant_count: number;
  /** Unix seconds. */
  ts: number;
  /** Code path that cancelled the key, e.g. emergency_stop, console, honeytoken_auto_revoke. */
  by: string;
  /** Optional: the skill label of the cancelled key, when it is a child key with one. Signed. */
  skill?: string;
}

/** Signed cancellation record. Its id is "sha256:" + hex SHA-256 of the canonical payload. */
export interface Cancellation {
  cancellation_id: string;
  payload: CancellationPayload;
  sig: string;
  public_key?: string;
  key_url?: string;
}

// ─── Base class ─────────────────────────────────────────────────────────────────

export interface SphyrErrorOptions {
  code: string;
  retryable: boolean;
  requestId: string;
  docsUrl: string;
  remediationAction?: ActionCode;
  remediation?: SphyrRemediation;
  denialProof?: DenialProof;
  /** Signed action record for this refusal, when the gateway attached one. */
  record?: ActionRecord;
  /** C-08: positional parse-error detail for MALFORMED_RESPONSE errors. */
  parseErr?: string;
}

export class SphyrError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  readonly requestId: string;
  readonly docsUrl: string;
  readonly remediationAction?: ActionCode;
  readonly remediation?: SphyrRemediation;
  readonly denialProof?: DenialProof;
  /** Signed action record for this refusal, when the gateway attached one. */
  readonly record?: ActionRecord;
  /** C-08: positional parse-error detail for MALFORMED_RESPONSE errors. */
  readonly parseErr?: string;

  constructor(message: string, options: SphyrErrorOptions) {
    super(message);
    this.name = 'SphyrError';
    this.code = options.code;
    this.retryable = options.retryable;
    this.requestId = options.requestId;
    this.docsUrl = options.docsUrl;
    this.remediationAction = options.remediationAction;
    this.remediation = options.remediation;
    this.denialProof = options.denialProof;
    this.record = options.record;
    this.parseErr = options.parseErr;
  }
}

// ─── Subclasses ──────────────────────────────────────────────────────────────────

export class SphyrAuthError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrAuthError';
  }
}

export interface SphyrRateLimitErrorOptions extends SphyrErrorOptions {
  retryAfterMs?: number;
}

export class SphyrRateLimitError extends SphyrError {
  readonly retryAfterMs?: number;
  constructor(message: string, options: SphyrRateLimitErrorOptions) {
    super(message, options);
    this.name = 'SphyrRateLimitError';
    this.retryAfterMs = options.retryAfterMs;
  }
}

export class SphyrSecurityError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrSecurityError';
  }
}

// Tool schema drift detection error
export class SphyrDriftError extends SphyrSecurityError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrDriftError';
  }
}

export class SphyrNetworkError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrNetworkError';
  }
}

export class SphyrBillingError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrBillingError';
  }
}

export class SphyrConfigError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrConfigError';
  }
}

export class SphyrRequestError extends SphyrError {
  constructor(message: string, options: SphyrErrorOptions) {
    super(message, options);
    this.name = 'SphyrRequestError';
  }
}

// ─── DegradedModeError ─────────────────────────────────────────────────────────

const DEGRADED_WHITELIST = ['api.openai.com', 'api.anthropic.com'];

export class DegradedModeError extends SphyrNetworkError {
  readonly hostname: string;
  constructor(hostname: string, whitelist: string[] = DEGRADED_WHITELIST) {
    const permitted = [...whitelist].sort().join(', ');
    super(`DEGRADED MODE: Sphyr is unreachable and "${hostname}" is not in the whitelist. Permitted: ${permitted}`, {
      code: 'GATEWAY_UNREACHABLE',
      retryable: false,
      requestId: '',
      docsUrl: 'https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE',
    });
    this.name = 'DegradedModeError';
    this.hostname = hostname;
  }
}

// ─── Code → Subclass mapping ───────────────────────────────────────────────────

type SubclassFactory = (message: string, options: SphyrRateLimitErrorOptions) => SphyrError;

const CODE_TO_SUBCLASS: Record<string, SubclassFactory> = {
  SESS_INVALID: (m, o) => new SphyrAuthError(m, o),
  SESS_IP_MISMATCH: (m, o) => new SphyrAuthError(m, o),
  AUTH_FAILED: (m, o) => new SphyrAuthError(m, o),
  KEY_PAUSED: (m, o) => new SphyrAuthError(m, o),
  LINEAGE_CROSS_USER: (m, o) => new SphyrAuthError(m, o),

  RATE_LIMITED: (m, o) => new SphyrRateLimitError(m, o),
  HOURLY_BUDGET_EXCEEDED: (m, o) => new SphyrRateLimitError(m, o),
  GLOBAL_PAUSE: (m, o) => new SphyrRateLimitError(m, o),

  SSRF_BLOCKED: (m, o) => new SphyrSecurityError(m, o),
  DOMAIN_BANNED: (m, o) => new SphyrSecurityError(m, o),
  DESTINATION_NOT_ALLOWED: (m, o) => new SphyrSecurityError(m, o),
  ENTROPY_BLOCKED: (m, o) => new SphyrSecurityError(m, o),
  REGISTERED_SECRET_BLOCKED: (m, o) => new SphyrSecurityError(m, o),
  TOOL_NOT_ALLOWED: (m, o) => new SphyrSecurityError(m, o),
  HONEYTOKEN: (m, o) => new SphyrSecurityError(m, o),
  INBOUND_SAFETY_BLOCKED: (m, o) => new SphyrSecurityError(m, o),
  REDIRECT_BLOCKED: (m, o) => new SphyrSecurityError(m, o),

  TOOL_SCHEMA_DRIFT: (m, o) => new SphyrDriftError(m, o),

  FETCH_ERROR: (m, o) => new SphyrNetworkError(m, o),
  DNS_FAILED: (m, o) => new SphyrNetworkError(m, o),
  DB_OVERLOAD: (m, o) => new SphyrNetworkError(m, o),
  SESSION_CREATE_FAILED: (m, o) => new SphyrNetworkError(m, o),
  FAIL_SAFE_EXHAUSTED: (m, o) => new SphyrNetworkError(m, o),
  GATEWAY_UNREACHABLE: (m, o) => new SphyrNetworkError(m, o),
  PROXY_NOT_READY: (m, o) => new SphyrNetworkError(m, o),
  MCP_HTTP_ERROR: (m, o) => new SphyrNetworkError(m, o),

  INSUFFICIENT_CREDITS: (m, o) => new SphyrBillingError(m, o),
  KEY_BUDGET_EXCEEDED: (m, o) => new SphyrBillingError(m, o),

  SIG_INVALID: (m, o) => new SphyrConfigError(m, o),
  SIG_EXPIRED: (m, o) => new SphyrConfigError(m, o),
  SIG_PROCESSING_ERROR: (m, o) => new SphyrConfigError(m, o),
  CONFIG_MISSING: (m, o) => new SphyrConfigError(m, o),
  CONFIG_ERROR: (m, o) => new SphyrConfigError(m, o),

  INVALID_URL: (m, o) => new SphyrRequestError(m, o),
  HTTPS_REQUIRED: (m, o) => new SphyrRequestError(m, o),
  PORT_NOT_ALLOWED: (m, o) => new SphyrRequestError(m, o),
  SKILL_ON_ROOT_KEY: (m, o) => new SphyrRequestError(m, o),
  HEADER_COLLISION: (m, o) => new SphyrRequestError(m, o),
  HEADER_INVALID: (m, o) => new SphyrRequestError(m, o),
  IDEMPOTENCY_CONFLICT: (m, o) => new SphyrRequestError(m, o),
};

// ─── makeSphyrError() factory ────────────────────────────────────────────────

/** Raw server JSON envelope shape used by makeSphyrError().
 *  Mirrors SphyrRemediation but defined inline to avoid tsup DTS
 *  issues with zod v4 strict-object inference in isolated declaration mode.
 */
export interface SphyrJsonRemediation {
  action?: ActionCode;
  description: string;
  parameters?: {
    retry_after_ms?: number;
    redirect_location?: string | null;
    degraded_mode?: boolean;
    whitelist?: string[];
  };
}

export interface SphyrJsonEnvelope {
  error: string;
  code: string;
  retryable?: boolean;
  request_id?: string;
  docs_url?: string;
  remediation?: SphyrJsonRemediation;
  denial_proof?: DenialProof;
  record?: ActionRecord;
}

export function makeSphyrError(data: SphyrJsonEnvelope): SphyrError {
  const code = data.code;
  const retryAfterMs = data.remediation?.parameters?.retry_after_ms;

  // Structurally-validate denial_proof before populating.
  // Defensive: server contract guarantees shape, but malformed inputs (e.g. proxy injection)
  // must not raise — treat as undefined.
  let denialProof: DenialProof | undefined;
  const dp = (data as unknown as { denial_proof?: unknown }).denial_proof;
  if (dp && typeof dp === 'object' && !Array.isArray(dp)) {
    const dpRec = dp as Record<string, unknown>;
    const payload = dpRec.payload as Record<string, unknown> | undefined;
    if (
      typeof dpRec.sig === 'string' &&
      payload &&
      typeof payload.block_reason === 'string' &&
      typeof payload.kid === 'string' &&
      typeof payload.request_id === 'string' &&
      typeof payload.session_id === 'string' &&
      typeof payload.timestamp === 'number' &&
      Number.isInteger(payload.timestamp)
    ) {
      denialProof = {
        payload: {
          block_reason: payload.block_reason,
          kid: payload.kid,
          request_id: payload.request_id,
          session_id: payload.session_id,
          timestamp: payload.timestamp,
        },
        sig: dpRec.sig,
        publicKey: typeof dpRec.public_key === 'string' ? dpRec.public_key : undefined,
        keyUrl: typeof dpRec.key_url === 'string' ? dpRec.key_url : undefined,
      };
    }
  }

  // The record is passed through as sent (wire shape); verifyRecordLocally checks it.
  // Only its outer shape is checked here so a malformed value never raises.
  let record: ActionRecord | undefined;
  const rec = (data as unknown as { record?: unknown }).record;
  if (rec && typeof rec === 'object' && !Array.isArray(rec)) {
    const r = rec as Record<string, unknown>;
    if (typeof r.sig === 'string' && r.payload && typeof r.payload === 'object' && !Array.isArray(r.payload)) {
      record = rec as ActionRecord;
    }
  }

  const opts: SphyrRateLimitErrorOptions = {
    code,
    retryable: data.retryable ?? false,
    requestId: data.request_id ?? '',
    docsUrl: data.docs_url || `https://sphyr.io/docs/errors/${code}`,
    remediationAction: data.remediation?.action,
    remediation: data.remediation as SphyrRemediation | undefined,
    retryAfterMs,
    denialProof,
    record,
  };
  const factory = CODE_TO_SUBCLASS[code];
  if (factory) return factory(data.error, opts);
  return new SphyrError(data.error, opts);
}
