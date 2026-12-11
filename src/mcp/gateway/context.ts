// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env, SessionData } from '../../types';
import type { RateLimitResult } from '../../lib/rate-limit';

export interface GuardNetArgs {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  cat: string;
  sig: string;
  ts: number;
  sess_token: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
  preflight: boolean;
}

export interface GatewayContext {
  // Immutable request identity
  readonly env: Env;
  readonly ip: string;
  readonly ctx: ExecutionContext;
  readonly now: number;
  readonly hourBucket: number;
  readonly logId: string;
  readonly rawPurgeAt: number;
  readonly retainUntil: number;
  readonly request_id?: string;

  // Input args (from Zod-validated MCP tool input)
  readonly args: GuardNetArgs;

  // Mutable pipeline state (set during early phases, read by later ones)
  session: SessionData | null;
  urlForHash: string;
  domainHash: string;
  logIndex: number;
  dryRunFaults: string[];
  // Set by phase 07 when an entropy hit is recorded as a DRY_RUN fault. Phase 12
  // writes the single DRY_RUN_BLOCKED row and forwards these structured columns
  // so the weekly learning job can cluster dry-run keys (migration 0039).
  // tokenPrefix (first 16 raw chars of the flagged token) is the segment locator
  // used by maskEntropySegment in writeLog to identify the offending path segment.
  entropyContext?: { entropy_param: string | null; entropy_field: string; entropy_bits: number; tokenPrefix: string };
  creditFailSafe: boolean;
  creditRefunded: boolean; // set by refundCredits; prevents double-refund (F_A)

  // Mutable header store — written by phaseResponse() before return,
  // read by gatewayHeadersMiddleware in src/index.ts after await next() to populate
  // X-Credits-Remaining and X-Quota-Remaining response headers. The object reference
  // is threaded from the Hono /mcp handler through createPublicMcpServer →
  // registerSphyrNetTool → gctx, so mutations in phaseResponse are visible to the
  // Hono middleware without going through the MCP tool result body.
  gatewayHeaders: { creditsRemaining?: number; quotaRemaining?: number; keyCapRemaining?: number };

  // Lazy-computed hash caches (for writeLog)
  cachedUrlHash: string | null;
  cachedIpHash: string | null;
  cachedSessTokenHash: string | null;
  cachedUserIdHash: string | null; // HMAC-SHA256 of session.user_id → user_id_hash in RequestLogEntry — computed once per request

  // Set by phase 02 (HMAC)
  sigValid: boolean;

  // Set by phase 04 (rate-limit) — needed in final success response
  rl: RateLimitResult | null;

  // Set by phase 05 (pause-checks) — pre-fetched system_config values consumed by phases 07, 09, 12
  entropyAllowlist: string | null;
  honeytokenDomain: string | null;

  // Set by phase 05 when a paused ancestor of a child key refuses the request;
  // copied into the signed record so it names the ancestor.
  ancestorKeyId?: string;

  // Set by phase 05 when the key or an ancestor is paused or revoked (and by phase 09
  // when a honeytoken hit pauses the key): id of the signed cancellation record
  // behind it (lib/cancellation.ts). Copied into the signed record as cancellation_id.
  cancellationId?: string;

  // Set by phase 06 (url-safety)
  urlObj: URL | null;

  // Set by phase 08 (DoH resolution + private IP check)
  resolvedIp: string | null;

  // Set by phase 10 (credits)
  creditCost: number;
  deductResult: { success: boolean; balance_after: number } | null;
  spendCheck: {
    allowed: boolean;
    remaining: number | null | undefined;
    reason?: 'hourly' | 'lifetime';
    /** On a refusal by a chain charge: the key whose cap refused (the key itself or an ancestor). */
    refusedByKeyId?: string;
  };

  // Set by phase 11 (proxy) — consumed by phase 12
  proxyRes: Response | null;

  // Benchmark instrumentation — only populated when caller opts in
  timings?: Record<string, number>;

  // Set by the phase that returns a non-null result,
  // immediately before it returns. Read by `emitLatency` in `runGatewayPipeline`
  // to populate `blob1` (outcome). After Task 2.3 lands, every one of the 12
  // phases sets this — there is no production code path that reaches emitLatency
  // with pipelineOutcome still undefined (the `?? 'UNKNOWN'` fallback inside
  // emitLatency is a last-resort safety net only).
  pipelineOutcome?: string;
}
