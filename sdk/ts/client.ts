import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { requestSchema } from '../contract/schema';
import type { SphyrRequest } from './types';
import { resolveIdempotencyKey } from './idempotency';
import { executeWithRetry } from './retry-policy';
import { assertTrustedEndpoint } from './url-guard.js';
import {
  patchFetch,
  unpatchFetch,
  patchAxios,
  unpatchAxios,
  buildExclusionCheck,
  SPHYR_ORIGINAL_FETCH,
  SPHYR_ORIGINAL_AXIOS_ADAPTER,
} from './instrument.js';

const DEFAULT_MCP_URL = 'https://api.sphyr.io/mcp';

/** Resolve the user home dir, honoring HOME/USERPROFILE overrides before the passwd DB. */
function homeDir(): string {
  return process.env.HOME || process.env.USERPROFILE || os.homedir();
}

/**
 * Parse a sphyr_v1_<keyId>.<signingSecret> credential into its components.
 * Raises a descriptive error on missing prefix, no dot separator, or empty halves.
 */
export function parseCredential(credential: string): { keyId: string; signingSecret: string } {
  if (!credential.startsWith('sphyr_v1_')) {
    throw new Error(`Malformed Sphyr credential: must start with 'sphyr_v1_'. Got: ${credential.slice(0, 20)}...`);
  }
  const rest = credential.slice('sphyr_v1_'.length);
  const dotIndex = rest.indexOf('.');
  if (dotIndex === -1) {
    throw new Error(
      'Malformed Sphyr credential: invalid format — expected sphyr_v1_<keyId>.<signingSecret> with a dot separator.',
    );
  }
  const keyId = rest.slice(0, dotIndex);
  const signingSecret = rest.slice(dotIndex + 1);
  if (!keyId) {
    throw new Error('Malformed Sphyr credential: empty key_id (the part before the dot).');
  }
  if (!signingSecret) {
    throw new Error('Malformed Sphyr credential: empty signing_secret (the part after the dot).');
  }
  return { keyId, signingSecret };
}

/** Best-effort read of ~/.sphyr/config.json (written by `sphyr login`). Never throws. */
function loadSphyrConfigFile(): { credential?: string; mcpUrl?: string } {
  try {
    const configPath = path.join(homeDir(), '.sphyr', 'config.json');
    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, unknown>;
    return {
      credential: typeof parsed.credential === 'string' ? parsed.credential : undefined,
      mcpUrl: typeof parsed.mcp_url === 'string' ? parsed.mcp_url : undefined,
    };
  } catch {
    return {};
  }
}

/**
 * Resolve credential with precedence: explicit constructor arg > SPHYR_CREDENTIAL env >
 * ~/.sphyr/config.json `credential` field. The config file is only read when something
 * is still missing, so fully-specified callers pay no filesystem cost.
 *
 * @internal Exported for Plan 04's guard-verify.ts credential resolution only; not public API.
 */
export function resolveCredentials(options: { credential?: string; mcpUrl?: string }): {
  credential?: string;
  mcpUrl: string;
} {
  let credential = options.credential ?? process.env.SPHYR_CREDENTIAL;
  let mcpUrl = options.mcpUrl ?? process.env.SPHYR_MCP_URL;
  if (!credential || !mcpUrl) {
    const file = loadSphyrConfigFile();
    credential = credential ?? file.credential;
    mcpUrl = mcpUrl ?? file.mcpUrl;
  }
  const resolvedMcpUrl = mcpUrl ?? DEFAULT_MCP_URL;
  // W-10: validate the endpoint at the credential layer so a poisoned
  // SPHYR_MCP_URL / config value fails fast here, before any credentialed
  // traffic is signed and sent to it (rather than lazily on the first call).
  assertTrustedEndpoint(resolvedMcpUrl, 'SPHYR_MCP_URL');
  return { credential, mcpUrl: resolvedMcpUrl };
}

export interface SphyrCallInput extends Omit<SphyrRequest, 'dry_run'> {
  dry_run?: boolean;
  dryRun?: boolean;
  idempotency_key?: string;
  idempotencyKey?: string;
}

type Transport = (request: SphyrRequest) => Promise<unknown>;

/** Minimal duck-typed view of the lazily-imported AgentGuardClient (agent_guard_utils.js). */
type LegacyClient = {
  sphyrNet: (opts: unknown) => Promise<unknown>;
  getSession: () => Promise<string>;
  close?: () => Promise<void>;
  _agentId?: string;
  _toolDriftMode?: 'LOG' | 'BLOCK';
  _lastAuditSessResponse?: unknown;
};

/**
 * Extract hostname from an mcpUrl, falling back to 'api.sphyr.io'.
 * Used by instrument() to build the exclusion check.
 */
export function extractSphyrHost(mcpUrl: string | undefined): string {
  if (!mcpUrl) return 'api.sphyr.io';
  try {
    const u = new URL(mcpUrl);
    return u.hostname || 'api.sphyr.io';
  } catch {
    return 'api.sphyr.io';
  }
}

export class SphyrClient {
  private readonly transport: Transport;
  private readonly timeoutMs?: number;
  private readonly mcpUrl?: string; // Pitfall 4 fix mirror — needed by instrument() exclusion check

  // Tool schema drift detection
  // In-memory per-origin baseline; no KV writes. Reset on SphyrClient recreation.
  // toolDriftMode is synced from the legacyClient after each call (Option A wiring).
  private readonly toolBaselines: Map<
    string,
    {
      perTool: Record<string, string>;
      full: string;
      tools: Record<string, { description: string; inputSchema: unknown; name: string }>;
    }
  > = new Map();
  private toolDriftMode: 'LOG' | 'BLOCK' = 'LOG';
  // Reference to the AgentGuardClient for tool_drift_mode sync after each call.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private _legacyClient: any = null;
  // Latched constructor for the lazy legacy client (credentialed branch only; null under a
  // custom transport). Shared by the transport and prewarm() so both reuse a single client.
  private _ensureLegacyClient: (() => Promise<LegacyClient>) | null = null;

  // session snapshot fields populated from the legacy client's
  // _lastAuditSessResponse capture at the post-call sync point.
  // sessionBalance communicates snapshot-not-live semantics via the 'session' prefix (
  //  mitigate): this is the balance at session establishment, not a live polling value.
  private _sessionBalance: number | null = null;
  private _agentId: string | null = null;
  private _sessionExpiresAt: string | null = null;
  public readonly agentGuard: {
    call: (input: SphyrCallInput) => Promise<unknown>;
  };

  /**
   * Credit balance snapshot captured at session establishment.
   * This is a snapshot — it does not update mid-task. Use it to check initial credit
   * state at task start, not for live polling. Returns undefined before the first
   * handshake or when the server degraded balance to null.
   */
  public get sessionBalance(): number | undefined {
    return this._sessionBalance ?? undefined;
  }

  /**
   * Agent identifier echoed by the server in the audit_sess response.
   * Returns undefined before the first handshake.
   */
  public get agentId(): string | undefined {
    return this._agentId ?? undefined;
  }

  /**
   * Session expiry timestamp (ISO-8601) from the audit_sess response.
   * Returns undefined before the first handshake.
   */
  public get sessionExpiresAt(): string | undefined {
    return this._sessionExpiresAt ?? undefined;
  }

  public constructor(
    options: {
      /**
       * Optional — single sphyr_v1_<keyId>.<signingSecret> credential.
       * Falls back to SPHYR_CREDENTIAL env var, then ~/.sphyr/config.json `credential` field.
       */
      credential?: string;
      /** Optional — falls back to SPHYR_MCP_URL env var, then ~/.sphyr/config.json, then the public endpoint. */
      mcpUrl?: string;
      timeoutMs?: number;
      /**
       * Pin gateway traffic to a single HTTP/2 connection (default true) so concurrent
       * requests share one egress IP and cannot trip the server's session-IP binding on
       * NAT/CGNAT/multi-homed hosts. Node ≥ 20 + https only; a no-op elsewhere. Set false
       * for environments (e.g. TLS-inspection proxies stripping ALPN h2) where a single
       * pinned connection would serialize long calls. Ignored when a custom transport is set.
       */
      pinConnection?: boolean;
      /**
       * Custom transport contract:
       * - honor request timeout and cancellation semantics
       * - propagate timeout failures as TimeoutError-shaped errors (name === 'TimeoutError')
       * so retry policy can classify timeout outcomes consistently
       */
      transport?: Transport;
    } = {},
  ) {
    this.timeoutMs = options.timeoutMs;

    if (options.transport) {
      this.transport = options.transport;
      this.mcpUrl = options.mcpUrl ?? DEFAULT_MCP_URL;
    } else {
      // Resolve credential: explicit arg > SPHYR_CREDENTIAL env > ~/.sphyr/config.json (from
      // `sphyr login`). Throw a clear, actionable error if still missing.
      const { credential, mcpUrl } = resolveCredentials(options);
      if (!credential) {
        throw new Error(
          'Sphyr credentials missing. Pass { credential }, set SPHYR_CREDENTIAL, ' +
            'or run `npx @sphyr/cli login` to create ~/.sphyr/config.json.',
        );
      }
      // Parse and validate the credential format before use.
      const { keyId, signingSecret } = parseCredential(credential);
      this.mcpUrl = mcpUrl;
      const timeoutMs = options.timeoutMs;

      // Per-process agent_id — random UUIDv4, non-persistent. Each process gets a
      // fresh rate-limit ceiling. Two processes using the same agent_id would clobber
      // each other's key_sess:{key_id}:{agent_id} slot in the session store.
      const agent_id = crypto.randomUUID();

      // Lazy-load agent_guard_utils.js so its compiled-dist dependency
      // (./ts/dist/errors.js) is never resolved in environments where a custom
      // transport is injected (e.g. tests). The legacyClient is cached after
      // the first construction so subsequent requests skip the dynamic import.
      //
      // Construction is guarded by a promise-latch (legacyPromise) so a prewarm()
      // and a concurrent first request cannot each build a separate client and
      // orphan the warmed one (check-then-await race). The latch is reset to null
      // on construction failure so a failed attempt never poisons later calls.
      let legacyPromise: Promise<LegacyClient> | null = null;
      const ensureLegacyClient = (): Promise<LegacyClient> => {
        // Fast path (also preserves tests that inject _legacyClient directly).
        if (this._legacyClient) return Promise.resolve(this._legacyClient as LegacyClient);
        if (!legacyPromise) {
          legacyPromise = (async (): Promise<LegacyClient> => {
            const { AgentGuardClient } = await import('../agent_guard_utils.js');
            const client = new AgentGuardClient({
              // Legacy client still uses apiKey/hmacSecret internally; we split from credential
              apiKey: keyId,
              hmacSecret: signingSecret,
              mcpUrl,
              ...(timeoutMs ? { timeoutMs } : {}),
              ...(options.pinConnection !== undefined ? { pinConnection: options.pinConnection } : {}),
            }) as unknown as LegacyClient;
            // Inject agent_id into the legacy client so AUTH-08 handshake uses it
            client._agentId = agent_id;
            // Cache synchronously so post-call reads (:351-371) and the fast path see it.
            this._legacyClient = client;
            return client;
          })().catch((err: unknown) => {
            // Reset the latch so a transient construction failure can be retried.
            legacyPromise = null;
            throw err;
          });
        }
        return legacyPromise;
      };
      this._ensureLegacyClient = ensureLegacyClient;

      this.transport = async (request: SphyrRequest): Promise<unknown> => {
        const legacy = await ensureLegacyClient();
        return legacy.sphyrNet({
          url: request.url,
          method: request.mthd,
          category: request.cat,
          ...(request.body ? { body: request.body } : {}),
          ...(request.headers ? { headers: request.headers } : {}),
          ...(request.trace_id ? { traceId: request.trace_id } : {}),
          ...(request.dry_run ? { preflight: true } : {}),
        });
      };
    }

    this.agentGuard = {
      call: (input: SphyrCallInput): Promise<unknown> => this.call(input),
    };
  }

  private toWireRequest(input: SphyrCallInput): SphyrRequest {
    const { dryRun, idempotencyKey: _idempotencyKey, idempotency_key: _idempotencyKeyWire, ...rest } = input;
    const hasDryRunAlias = dryRun !== undefined;
    const hasDryRunCanonical = input.dry_run !== undefined;

    return {
      ...rest,
      ...(hasDryRunCanonical ? { dry_run: input.dry_run } : hasDryRunAlias ? { dry_run: dryRun } : {}),
    };
  }

  /**
   * Patch globalThis.fetch and axios.defaults.adapter so all outbound HTTP
   * routes through Sphyr automatically.
   *
   * @param options.failClosed - If true (default), throw SphyrNetworkError when the
   *   gateway is unreachable so nothing leaves unscreened. Set false to log an UNGUARDED
   *   warning and pass the request through (prioritizes uptime over strict enforcement).
   * @param options.client - Optional duck-typed mock client (must implement
   *   .call()) for tests (mock injection).
   *
   * @returns this — for fluent chaining and try/finally cleanup patterns.
   *
   * Idempotent — calling twice is safe (delegated to Symbol.for guards in instrument.ts).
   *
   * @example
   *   const client = new SphyrClient({ apiKey, hmacSecret, mcpUrl });
   *   try {
   *     client.instrument();
   *     // ... agent code ...
   *   } finally {
   *     client.uninstrument();
   *   }
   */
  public instrument(options: { failClosed?: boolean; client?: SphyrClient } = {}): this {
    // Fail-closed by default (security posture): block when the gateway is unreachable.
    const failClosed = options.failClosed ?? true;
    const effectiveClient = options.client ?? this;
    const sphyrHost = extractSphyrHost(this.mcpUrl);
    const exclusionCheck = buildExclusionCheck(sphyrHost);

    patchFetch(effectiveClient, exclusionCheck, { failClosed });
    patchAxios(effectiveClient, exclusionCheck, { failClosed });
    return this;
  }

  /**
   * Restore globalThis.fetch and axios.defaults.adapter to their original state.
   * Sentinels are deleted by unpatchFetch() and unpatchAxios() — no instance flag to clear.
   */
  public uninstrument(): void {
    unpatchFetch();
    unpatchAxios();
  }

  /** Inspector — true when at least one HTTP lib sentinel is present on globalThis. */
  public get isInstrumented(): boolean {
    const g = globalThis as unknown as Record<symbol, unknown>;
    return g[SPHYR_ORIGINAL_FETCH] !== undefined || g[SPHYR_ORIGINAL_AXIOS_ADAPTER] !== undefined;
  }

  /**
   * Warm the connection ahead of the first request: construct the legacy client (if not
   * already) and perform the session handshake (audit_sess) so the first real call skips
   * the cold-start round-trip. Handshake only — does NOT call agentGuardUp (a second round-trip).
   *
   * NEVER rejects: a failed prewarm is swallowed (logged at debug) and the lazy first-request
   * path retries the handshake, so `void client.prewarm()` is always safe. Under a custom
   * transport there is no legacy client to warm, so this resolves immediately.
   */
  public prewarm(): Promise<void> {
    if (!this._ensureLegacyClient) return Promise.resolve();
    const ensure = this._ensureLegacyClient;
    return (async (): Promise<void> => {
      const legacy = await ensure();
      await legacy.getSession();
    })().catch((err: unknown) => {
      console.debug('[sphyr] prewarm failed; lazy retry on first request:', String(err));
    });
  }

  /**
   * Release the pinned gateway connection's keep-alive sockets so short-lived processes
   * exit promptly instead of waiting on the keep-alive timeout. Idempotent; a no-op under
   * a custom transport or before the legacy client is constructed. Does NOT force
   * construction just to close.
   */
  public async close(): Promise<void> {
    const legacy = this._legacyClient as LegacyClient | null;
    if (legacy?.close) await legacy.close();
  }

  public async call(input: SphyrCallInput): Promise<unknown> {
    const wireRequest = requestSchema.parse(this.toWireRequest(input));
    // Auto-idempotency is limited to documented write path operations (grant/revoke/topup/create).
    const idempotencyHeader = await resolveIdempotencyKey({
      method: wireRequest.mthd,
      path: wireRequest.url,
      category: wireRequest.cat,
      ...(wireRequest.body ? { body: safeJsonParse(wireRequest.body) } : {}),
      customOverride: input.idempotency_key ?? input.idempotencyKey,
    });

    const requestWithIdempotency: SphyrRequest =
      idempotencyHeader === null
        ? wireRequest
        : {
            ...wireRequest,
            headers: {
              ...(wireRequest.headers ?? {}),
              'Idempotency-Key': idempotencyHeader,
            },
          };

    const result = await executeWithRetry({
      operation: ({ attempt, timeoutMs, signal }) =>
        this.transport({
          ...requestWithIdempotency,
          _attempt: attempt,
          _timeout_ms: timeoutMs,
          _signal: signal,
        } as SphyrRequest),
      ...(this.timeoutMs !== undefined ? { timeoutMs: this.timeoutMs } : {}),
    });
    // Sync toolDriftMode from legacyClient after every call.
    // The first call triggers _refreshSession in the legacy client which parses
    // tool_drift_mode from the audit_sess response. Subsequent calls pick up any
    // operator-flipped mode on next session refresh.
    const legacy = this._legacyClient as { _toolDriftMode?: 'LOG' | 'BLOCK'; _lastAuditSessResponse?: unknown } | null;
    const mode = legacy?._toolDriftMode;
    if (mode === 'LOG' || mode === 'BLOCK') {
      this.toolDriftMode = mode;
    }
    // sync session snapshot fields from legacy client's capture.
    // Guard with try/catch so a malformed _lastAuditSessResponse never throws on the call path
    // (mitigate). A malformed payload leaves prior getter values intact.
    try {
      const audit = legacy?._lastAuditSessResponse;
      if (audit !== null && audit !== undefined && typeof audit === 'object') {
        const auditObj = audit as Record<string, unknown>;
        // balance may be null (graceful D1 degradation); always overwrite so stale value is never kept
        this._sessionBalance = typeof auditObj['balance'] === 'number' ? auditObj['balance'] : null;
        if (typeof auditObj['agent_id'] === 'string') {
          this._agentId = auditObj['agent_id'];
        }
        if (typeof auditObj['expires_at'] === 'string') {
          this._sessionExpiresAt = auditObj['expires_at'];
        }
      }
    } catch {
      // Malformed capture — leave prior getter values intact; never throw on the call path
    }
    return result;
  }
}

type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

function safeJsonParse(body: string): JsonValue {
  try {
    return JSON.parse(body);
  } catch {
    return body;
  }
}
