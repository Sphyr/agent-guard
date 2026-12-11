// Handwritten declaration file for dist/index.d.ts.
// Generated DTS is disabled for this entry (client.ts imports agent_guard_utils.js
// which has no .d.ts, and uses a zod-inferred type in a way that tsup/tsc DTS
// emit can't resolve). This file is copied to dist/index.d.ts by the build script.
// Keep in sync with index.ts, client.ts, and errors.d.ts.

export {
  SphyrError,
  SphyrAuthError,
  SphyrRateLimitError,
  SphyrSecurityError,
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
import type { ActionRecord, Cancellation, DenialProof } from './errors.js';

/** Result of verifyDenialProofLocally (mirrors verify.ts). */
export type VerifyResult =
  | { valid: true }
  | {
      valid: false;
      reason: 'MISSING_PUBLIC_KEY' | 'KEY_MISMATCH' | 'MALFORMED_KEY' | 'MALFORMED_SIG' | 'SIGNATURE_MISMATCH';
    };

/** Result of verifyRecordLocally (mirrors verify.ts). */
export type RecordVerifyResult =
  | { valid: true }
  | {
      valid: false;
      reason:
        | 'MALFORMED_RECORD'
        | 'UNSUPPORTED_VERSION'
        | 'MISSING_FIELD'
        | 'MISSING_PUBLIC_KEY'
        | 'KEY_MISMATCH'
        | 'MALFORMED_KEY'
        | 'MALFORMED_SIG'
        | 'SIGNATURE_MISMATCH';
    };

/** Result of listKeyActivity (mirrors verify.ts). */
export interface KeyActivity {
  keyId: string;
  /** Records for keyId that verified, oldest first. */
  records: ActionRecord[];
  /** Records for keyId that did not verify, with the reason. */
  rejected: Array<{ record: unknown; reason: string }>;
}

export declare function verifyDenialProofLocally(
  proof: DenialProof,
  options?: { trustedPublicKey?: string },
): Promise<VerifyResult>;
export declare function verifyRecordLocally(
  record: unknown,
  options?: { trustedPublicKey?: string },
): Promise<RecordVerifyResult>;
/** Result of verifyCancellationLocally (mirrors verify.ts). */
export type CancellationVerifyResult =
  | { valid: true; descendants: string[] }
  | {
      valid: false;
      reason:
        | 'MALFORMED_RECORD'
        | 'NOT_A_CANCELLATION'
        | 'UNSUPPORTED_VERSION'
        | 'MISSING_FIELD'
        | 'BAD_DESCENDANTS'
        | 'ID_MISMATCH'
        | 'MISSING_PUBLIC_KEY'
        | 'KEY_MISMATCH'
        | 'MALFORMED_KEY'
        | 'MALFORMED_SIG'
        | 'SIGNATURE_MISMATCH';
    };
export declare function verifyCancellationLocally(
  cancellation: unknown,
  options?: { trustedPublicKey?: string },
): Promise<CancellationVerifyResult>;
export declare function cancellationIdOf(payload: Record<string, unknown>): Promise<string>;
/** A run bundle: one gateway session's records in order (mirrors run-bundle.ts). */
export interface RunBundle {
  format: 'sphyr-run-bundle';
  version: 1;
  key_id: string;
  session_ref: string;
  owner: string | null;
  card_fingerprint: string | null;
  scope: string;
  skill?: string;
  records: ActionRecord[];
  cancellations?: Cancellation[];
}
export type RunBundleProblem =
  | { reason: 'MALFORMED_BUNDLE' }
  | { reason: 'UNSUPPORTED_BUNDLE_VERSION' }
  | { reason: 'EMPTY' }
  | { reason: 'RECORD_INVALID'; index: number; detail: string }
  | { reason: 'NO_SEQUENCE'; index: number }
  | { reason: 'HEADER_MISMATCH'; index: number; field: string }
  | { reason: 'DUPLICATE_SEQ'; seq: number }
  | { reason: 'SEQUENCE_GAP'; missing: number[] }
  | { reason: 'OUT_OF_ORDER'; index: number }
  | { reason: 'CANCELLATION_INVALID'; index: number; detail: string }
  | { reason: 'CANCELLATION_MISMATCH'; index: number };
export interface RunBundleSummary {
  keyId: string;
  sessionRef: string;
  owner: string | null;
  cardFingerprint: string | null;
  scope: string;
  skill?: string;
  count: number;
  allowed: number;
  refused: number;
  firstTs: number;
  lastTs: number;
  cancellations: number;
  unresolvedCancellations: string[];
}
export type RunBundleResult =
  | { valid: true; summary: RunBundleSummary }
  | { valid: false; problems: RunBundleProblem[] };
/** Public keys you trust, by kid (SPKI base64). */
export type TrustedKeys = Readonly<Record<string, string>>;
export declare const RUN_BUNDLE_FORMAT: 'sphyr-run-bundle';
export declare const RUN_BUNDLE_VERSION: 1;
export declare function buildRunBundle(
  records: unknown[],
  options?: { sessionRef?: string; cancellations?: unknown[] },
): RunBundle;
export declare function verifyRunBundle(bundle: unknown, trustedKeys: TrustedKeys): Promise<RunBundleResult>;
export declare function listKeyActivity(
  records: unknown[],
  keyId: string,
  options?: { trustedPublicKey?: string },
): Promise<KeyActivity>;

/** Concrete shape of the remediation object attached to SphyrError instances. */
export type SphyrRemediation = {
  action?:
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
  description: string;
  parameters?: {
    retry_after_ms?: number;
    redirect_location?: string | null;
    degraded_mode?: boolean;
    whitelist?: string[];
  };
};

/** Input accepted by SphyrClient.call(). cat defaults to 'api-call' when omitted. */
export interface SphyrCallInput {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  cat?: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
  dry_run?: boolean;
  dryRun?: boolean;
  idempotency_key?: string;
  idempotencyKey?: string;
}

type Transport = (request: {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  cat: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
  dry_run?: boolean;
}) => Promise<unknown>;

/** TypeScript SDK client for Sphyr Agent Guard. */
export declare class SphyrClient {
  /** Compatibility surface — prefers SphyrClient.call() directly. */
  readonly agentGuard: {
    call: (input: SphyrCallInput) => Promise<unknown>;
  };

  /** Remaining session balance in credits, if a session has been established. */
  get sessionBalance(): number | undefined;
  /** Per-process agent identifier (random UUIDv4), if a session has been established. */
  get agentId(): string | undefined;
  /** ISO timestamp at which the current session expires, if established. */
  get sessionExpiresAt(): string | undefined;

  /**
   * All options are optional. `credential` falls back to the `SPHYR_CREDENTIAL`
   * env var, then `~/.sphyr/config.json`; `mcpUrl` falls back to `SPHYR_MCP_URL`,
   * then the config file, then the public endpoint.
   */
  constructor(options?: {
    credential?: string;
    mcpUrl?: string;
    timeoutMs?: number;
    pinConnection?: boolean;
    transport?: Transport;
  });

  call(input: SphyrCallInput): Promise<unknown>;

  /**
   * Warm the session handshake ahead of the first request so it skips the cold-start
   * round-trip. Never rejects — a failed prewarm falls back to the lazy first-request
   * handshake. Resolves immediately under a custom transport.
   */
  prewarm(): Promise<void>;

  /**
   * Release the pinned gateway connection's keep-alive sockets so short-lived processes
   * exit promptly. Idempotent; a no-op under a custom transport.
   */
  close(): Promise<void>;

  /**
   * Monkey-patch global `fetch` (and `axios`, if present) so outbound HTTP is
   * routed through the gateway. Fail-closed by default. Returns `this`.
   */
  instrument(options?: { failClosed?: boolean; client?: SphyrClient }): this;

  /** Restore the original `fetch`/`axios`, undoing `instrument()`. */
  uninstrument(): void;
}

/** Per-library instrumentation status returned by autoInstrument(). */
export interface LibStatus {
  status: 'patched' | 'not_installed';
  reason?: string;
}

/** Structured per-library patch report returned by autoInstrument(). */
export interface PatchReport {
  fetch: LibStatus;
  axios: LibStatus;
}

/**
 * One-line setup: constructs a SphyrClient and patches global `fetch` (and `axios`,
 * if present). Returns a PatchReport describing which libraries were patched.
 *
 * By default also warms the session handshake in the background (`prewarm`), so the
 * first instrumented request skips the cold-start round-trip. Pass `prewarm: false`
 * to defer the handshake to the first call.
 */
export declare function autoInstrument(options?: {
  credential?: string;
  mcpUrl?: string;
  failClosed?: boolean;
  prewarm?: boolean;
  pinConnection?: boolean;
}): PatchReport;
