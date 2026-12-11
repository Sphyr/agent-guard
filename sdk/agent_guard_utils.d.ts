// Handwritten declaration file for agent_guard_utils.js.
// The JS source is not processed by tsc directly; this file is the authoritative
// type contract for consumers importing from sdk/agent_guard_utils.js.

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
} from './ts/dist/errors.js';

export declare function parseCredential(credential: string): { keyId: string; signingSecret: string };

interface AgentGuardClientBaseOptions {
  mcpUrl: string;
  timeoutMs?: number;
  degradedWhitelist?: Set<string>;
  allowDegradedMode?: boolean;
  /** Pin gateway traffic to a single HTTP/2 connection so concurrent requests share one
   *  egress IP (defends against session-IP mismatch on NAT/CGNAT hosts). Default true;
   *  Node ≥ 20 + https only, otherwise a no-op. */
  pinConnection?: boolean;
}

interface AgentGuardClientCredentialOptions extends AgentGuardClientBaseOptions {
  credential: string;
}

/** @deprecated Use credential instead. Legacy compat for sdk/ts/client.ts transition. */
interface AgentGuardClientLegacyOptions extends AgentGuardClientBaseOptions {
  apiKey: string;
  hmacSecret: string;
}

export declare class AgentGuardClient {
  constructor(options: AgentGuardClientCredentialOptions | AgentGuardClientLegacyOptions);

  // Internal fields accessed directly in tests
  _sessToken: string | null;
  _sessNonce: string;
  _sessExpiry: number;
  _callTool(name: string, args: Record<string, unknown>): Promise<unknown>;
  _refreshSession(): Promise<void>;
  sign(
    url: string,
    method: string,
    body?: string,
    headers?: Record<string, string>,
    nonce?: string,
    ts?: number | string,
    cat?: string,
    traceId?: string
  ): Promise<string>;

  getSession(): Promise<string>;
  refreshSession(): Promise<string>;
  agentGuardUp(): Promise<{ status: string; version: string; message: string }>;
  userBal(): Promise<{ balance: number; low_balance_warning: boolean; currency: string }>;
  usageSummary(): Promise<{
    period: string;
    total_requests: number;
    success_count: number;
    block_count: number;
    outcomes: Record<string, number>;
    credit_balance: number;
    currency: string;
  }>;
  sphyrNet(opts: {
    url: string;
    method?: string;
    category?: string;
    body?: string;
    headers?: Record<string, string>;
    /** Trace ID committed to the HMAC payload and transmitted. Defaults to a fresh UUIDv4 per call
     * (per-request entropy that prevents same-second replay-cache collisions). */
    traceId?: string;
    preflight?: boolean;
  }): Promise<{ status: number; ok: boolean; body: string; outcome: string; credits_used: number }>;

  /** Releases the pinned connection's keep-alive sockets. Idempotent; safe when pinning is off. */
  close(): Promise<void>;
}

export declare class MockAgentGuardClient extends AgentGuardClient {
  constructor(opts?: Partial<AgentGuardClientCredentialOptions | AgentGuardClientLegacyOptions>);
}

export declare function createFetchAdapter(
  sphyrClient: AgentGuardClient,
  options?: { preflight?: boolean }
): (resource: string | Request | URL, init?: RequestInit) => Promise<Response>;

export declare const sphyr: {
  gateway: {
    Client: typeof AgentGuardClient;
    MockClient: typeof MockAgentGuardClient;
    createFetchAdapter: typeof createFetchAdapter;
  };
};
