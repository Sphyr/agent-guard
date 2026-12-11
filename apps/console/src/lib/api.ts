// Same-origin architecture: SPA and Worker API both live at console.sphyr.io.
// Relative paths work in both dev (Vite proxy) and production (Worker route).
const API_BASE = '/v1/console';

export class ApiParseError extends Error {
  constructor(
    public status: number,
    public rawBody: string,
  ) {
    super(`Failed to parse response (status ${status})`);
    this.name = 'ApiParseError';
  }
}

export class SessionExpiredError extends Error {
  constructor() {
    super('Session expired');
    this.name = 'SessionExpiredError';
  }
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...init?.headers,
    },
  });

  if (res.status === 401) {
    throw new SessionExpiredError();
  }

  if (!res.ok) {
    const body = await res.json().catch(() => ({ message: 'Request failed' }));
    throw new Error((body as { message?: string }).message ?? `HTTP ${res.status}`);
  }

  const text = await res.text();
  try {
    return JSON.parse(text) as T;
  } catch {
    // Truncate to 100 chars — admin responses may contain auth context
    throw new ApiParseError(res.status, text.slice(0, 100));
  }
}

// ─── Response types ──────────────────────────────────────────────────────────

export interface ConsoleUser {
  user_id: string;
  github_id: number;
  github_login: string;
  github_name: string | null;
  github_email: string | null;
  avatar_url: string;
  /** True only for operators listed in CONSOLE_OPERATOR_GITHUB_IDS (sees the Issues view). */
  is_operator?: boolean;
}

/**
 * ConsoleKey — v0.25.0 additions:
 * blocked_24h, requests_24h, dry_run, products_enabled, inbound_safety_mode, tool_drift_mode
 */
export interface ConsoleKey {
  key_id: string;
  name: string;
  created_at: number;
  revoked_at: number | null;
  requests: number;
  last_used: number | null;
  // additions (v0.25.0):
  blocked_24h: number;
  requests_24h: number;
  dry_run: boolean; // coerced from D1 integer 0/1
  products_enabled: string; // comma-separated: 'gateway,trace'
  inbound_safety_mode: 'BLOCK' | 'REPORT' | 'QUARANTINE';
  tool_drift_mode: 'LOG' | 'BLOCK';
  spend_cap_credits: number | null; // null = unlimited
  spend_used_credits: number; // 0 when no cap set
  // Destination allowlist. Optional so a console build that reaches an older API
  // still renders; absent is treated as "no allowlist" / ENFORCE.
  destination_allowlist?: string[] | null; // null = off; [] = on, nothing allowed
  destination_allowlist_mode?: 'ENFORCE' | 'MONITOR';
}

/**
 * Health object returned by GET /balance — computed server-side via parallel D1 queries
 *. Summarises the most actionable signal for the dashboard.
 */
export interface HealthObject {
  all_clear: boolean;
  block_count: number;
  period: '24h';
  balance_pct: number; // 0-100; 0 when total_purchased is 0
  near_cap_keys: number;
  silent_keys: number;
  top_signal: 'blocks' | 'near_cap' | 'silent_key' | 'low_credits' | null;
}

export interface CreditBalance {
  balance: number;
  total_purchased: number;
  nearest_expiry_at: number | null; // Unix ms — set when credits expire within 30 days
  health?: HealthObject; // Optional for forward/backward compatibility
}

export interface ChartDay {
  day: string;
  requests: number;
}

export interface TraceSession {
  sess_token_hash: string;
  // agent_id from session
  agent_id?: string | null;
  request_count: number;
  blocked_count: number;
  max_risk_score: number;
  started_at: number; // Unix ms
  last_seen_at: number; // Unix ms
  // destination hosts aggregate
  dest_hosts?: string[];
}

export interface TraceRequest {
  id: string;
  method: string;
  category: string;
  outcome: string; // 'ALLOWED' | 'BLOCKED' | 'DRY_RUN_BLOCKED' | 'ERROR'
  risk_score: number;
  rationale: string | null;
  trace_id: string | null;
  created_at: number; // Unix ms
  // additions
  rule_id?: string | null;
  rule_name?: string | null;
  docs_url?: string | null;
  analytics_bucket?: string | null; // backend-resolved bucket from registry category; SPA reads directly
  similar_blocks_count?: number | null;
  key_id?: string;
  // per-request destination fields
  dest_host?: string | null;
  dest_path?: string | null;
}

// a single fingerprint-grouped error issue. Mirrors the
// server-side ErrorIssueRow (src/lib/db/error-intel.ts) — privacy by construction:
// no message/stack/free-text field. Shared by IssuesPage list + detail drawer.
export interface ErrorIssue {
  fingerprint: string;
  error_code: string;
  normalized_route: string;
  worker: 'api' | 'admin';
  count: number;
  first_seen: number; // Unix ms
  last_seen: number; // Unix ms
  status: 'open' | 'ignored' | 'resolved';
  sample_request_id: string | null;
  last_alerted_count: number;
  retain_until: number;
  created_at: number; // Unix ms
}

export interface CreateKeyResponse {
  key_id: string;
  key: string; // plaintext — for backward compat (key_id is preferred)
  name: string;
  is_first_key: boolean;
  credential: string; // sphyr_v1_<keyId>.<signingSecret> — shown ONCE
}

export interface ConsoleWebhook {
  id: string;
  user_id: string;
  url: string;
  events: string[];
  status: 'active' | 'failing' | 'disabled';
  last_delivery_at: number | null;
  last_delivery_status: number | null;
  created_at: number;
  // additions (migration 0030)
  kind: 'webhook' | 'slack';
  label: string | null;
}

export interface CreateWebhookResponse {
  webhook: ConsoleWebhook;
  secret: string; // 64-char hex HMAC secret — returned ONCE; never retrievable after this call
}

// Notification Rules types

/**
 * A notification rule binds a trigger_type to a notification channel.
 * The optional `channel` enrichment is present on GET /notifications/rules responses.
 */
export interface NotificationRule {
  id: string;
  user_id: string;
  channel_id: string;
  trigger_type: string;
  key_id: string | null;
  threshold_value: number | null;
  window_seconds: number | null;
  dedup_window_seconds: number;
  last_fired_at: number | null;
  created_at: number;
  active: number; // 0|1 boolean
  channel?: { id: string; label: string | null; kind: 'webhook' | 'slack'; url_host: string } | null;
}

/** Body for POST /notifications/rules */
export interface CreateRuleBody {
  channel_id: string;
  trigger_type: string;
  key_id?: string | null;
  threshold_value?: number;
  window_seconds?: number;
  dedup_window_seconds?: number;
}

/** Body for PATCH /notifications/rules/:id */
export type PatchRuleBody = Partial<{
  active: number;
  threshold_value: number;
  window_seconds: number;
  dedup_window_seconds: number;
  channel_id: string;
}>;

export interface RotateWebhookSecretResponse {
  secret: string; // 64-char hex HMAC secret — returned ONCE
  rotated_at: string; // ISO 8601 timestamp
}

// ConsoleWebhookWithDeliveries — returned by GET /webhooks with recent delivery history
export interface ConsoleWebhookDelivery {
  id: string;
  webhook_id: string;
  event: string;
  status_code: number | null;
  delivered_at: number;
}

export interface ConsoleWebhookWithDeliveries extends ConsoleWebhook {
  recent_deliveries: ConsoleWebhookDelivery[];
}

export interface RecentEvent {
  key_name: string;
  method: string;
  category: string;
  outcome: string;
  risk_score: number;
  rationale: string | null;
  created_at: number;
  session_hash: string | null; // for filter-aware Investigate links
  key_id: string; // for filter-aware Investigate links
}

// Audit event type
export interface AuditEvent {
  id: string;
  action_type: string;
  target_type: string;
  target_id: string | null;
  target_label: string | null;
  target_current_label: string | null;
  ip: string | null;
  payload: Record<string, unknown>;
  created_at: number;
  actor: { github_login: string; avatar_url: string };
}

export interface AnalyticsResponse {
  period: string;
  requests: {
    by_day: { date: string; passed: number; blocked: number }[];
    total_passed: number;
    total_blocked: number;
    block_rate: number;
  };
  latency: { p50: number; p95: number; p99: number } | null;
  blocks_by_category: {
    rate_budget: number;
    auth_session: number;
    ssrf_url: number;
    exfiltration: number;
    inbound_safety: number;
  };
  error_code_trend: { code: string; total: number; by_day: number[] }[];
  credit_velocity: {
    by_day: { date: string; credits_used: number }[];
    avg_per_day: number;
    projected_depletion: string | null;
  };
  recent_events: RecentEvent[];
  prior_requests?: { total_passed: number; total_blocked: number }; // Optional for forward/backward compat
}

// Auto-Topup config shape returned by GET /v1/console/auto-topup.
// Values are in credits (server converts to/from microcents on read/write).
export interface AutoTopupConfig {
  enabled: boolean;
  thresholdCredits: number | null;
  amountCredits: number | null;
  paymentMethod: { brand: string; last4: string } | null;
  lastStatus: 'ok' | 'failed' | null;
  consecutiveFailures: number;
}

// ─── API methods ─────────────────────────────────────────────────────────────

export const consoleApi = {
  getMe: () => apiFetch<ConsoleUser>('/me'),

  // REVIEW.md W-11: the server endpoint (rate-limited, Origin-checked, clears the
  // httpOnly cookie via Max-Age=0) existed since F-11 but no client code called it.
  logout: () => apiFetch<{ ok: boolean }>('/logout', { method: 'POST' }),

  getBalance: () => apiFetch<CreditBalance>('/balance'),

  getKeys: () => apiFetch<{ keys: ConsoleKey[] }>('/keys'),

  getAnalytics: (period: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<AnalyticsResponse>(`/analytics?period=${encodeURIComponent(period)}`, init),

  createKey: (name: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<CreateKeyResponse>('/keys', {
      method: 'POST',
      body: JSON.stringify({ name }),
      ...init,
    }),

  revokeKey: (keyId: string) => apiFetch<{ ok: true }>(`/keys/${encodeURIComponent(keyId)}`, { method: 'DELETE' }),

  patchKeyFlags: (
    keyId: string,
    patch: {
      dry_run?: boolean;
      inbound_safety_mode?: 'BLOCK' | 'REPORT' | 'QUARANTINE';
      products_enabled?: string;
      tool_drift_mode?: 'LOG' | 'BLOCK';
      spend_cap_credits?: number | null;
      destination_allowlist?: string[] | null;
      destination_allowlist_mode?: 'ENFORCE' | 'MONITOR';
    },
  ) =>
    apiFetch<{ ok: true }>(`/keys/${encodeURIComponent(keyId)}/flags`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  getKeyChart: (keyId: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ days: ChartDay[] }>(`/keys/${encodeURIComponent(keyId)}/chart`, init),

  getTraceSessions: (keyId: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ sessions: TraceSession[] }>(`/keys/${encodeURIComponent(keyId)}/trace/sessions`, init),

  getTraceSessionDetail: (keyId: string, sessionHash: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ requests: TraceRequest[] }>(
      `/keys/${encodeURIComponent(keyId)}/trace/sessions/${encodeURIComponent(sessionHash)}`,
      init,
    ),

  /**
   * GET /trace/sessions — cross-key session list with filter params.
   * Accepts period, from/to, key (repeatable), outcome (repeatable), category (repeatable),
   * risk_gte, cursor, limit. Returns paginated TraceSession[] with compound cursor.
   */
  getActivity: (
    filters: {
      period?: string;
      from?: string;
      to?: string;
      key?: string[];
      outcome?: string[];
      category?: string[];
      risk_gte?: number;
      cursor?: string;
      limit?: number;
    },
    init?: Pick<RequestInit, 'signal'>,
  ) => {
    const params = new URLSearchParams();
    if (filters.period) params.set('period', filters.period);
    if (filters.from) params.set('from', filters.from);
    if (filters.to) params.set('to', filters.to);
    for (const k of filters.key ?? []) params.append('key', k);
    for (const o of filters.outcome ?? []) params.append('outcome', o);
    for (const cat of filters.category ?? []) params.append('category', cat);
    if (filters.risk_gte !== undefined) params.set('risk_gte', String(filters.risk_gte));
    if (filters.cursor) params.set('cursor', filters.cursor);
    if (filters.limit !== undefined) params.set('limit', String(filters.limit));
    const qs = params.toString();
    return apiFetch<{ sessions: TraceSession[]; next_cursor: string | null }>(
      `/trace/sessions${qs ? `?${qs}` : ''}`,
      init,
    );
  },

  /**
   * GET /trace/sessions/:sessionHash — cross-key session detail for a single session.
   * Ownership-checked server-side; returns 404 for unowned hashes.
   */
  getSessionDetail: (sessionHash: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ requests: TraceRequest[] }>(`/trace/sessions/${encodeURIComponent(sessionHash)}`, init),

  startTopup: () => apiFetch<{ url: string }>('/topup', { method: 'POST' }),

  // RFC 8628 device authorization grant — console approval endpoint.
  // Resolves to POST /v1/console/device/approve (API_BASE prefix + '/device/approve' path).
  // The path is '/device/approve', NOT '/console/device/approve' — the latter would build
  // /v1/console/console/device/approve (double-console bug).
  approveDevice: (userCode: string) =>
    apiFetch<{ success: true; already_authorized?: boolean }>('/device/approve', {
      method: 'POST',
      body: JSON.stringify({ user_code: userCode }),
    }),

  // H-04: Webhook signing secret delivery — secret returned once on creation.
  // kind + label added (plan 06 extension — plan 04 shipped url+events only).
  createWebhook: (url: string, events: string[], kind?: 'webhook' | 'slack', label?: string) =>
    apiFetch<CreateWebhookResponse>('/webhooks', {
      method: 'POST',
      body: JSON.stringify({
        url,
        events,
        ...(kind !== undefined ? { kind } : {}),
        ...(label !== undefined && label !== '' ? { label } : {}),
      }),
    }),

  // H-04: Rotate webhook signing secret — new secret returned once; replaces stored value
  rotateWebhookSecret: (webhookId: string) =>
    apiFetch<RotateWebhookSecretResponse>(`/webhooks/${encodeURIComponent(webhookId)}/rotate`, {
      method: 'POST',
    }),

  // list webhook destinations (with recent delivery history)
  // Optional init allows AbortController signal for in-flight cancellation.
  listWebhooks: (init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ webhooks: ConsoleWebhookWithDeliveries[] }>('/webhooks', init),

  // delete a webhook destination
  deleteWebhook: (id: string) => apiFetch<{ ok: true }>(`/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // send a test payload to a webhook (existing endpoint exposed via named method)
  testWebhook: (id: string) =>
    apiFetch<{ status_code: number | null }>(`/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' }),

  // list notification rules (with channel enrichment)
  listRules: (init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ rules: NotificationRule[] }>('/notifications/rules', init),

  // create a notification rule
  createRule: (body: CreateRuleBody) =>
    apiFetch<{ rule: NotificationRule }>('/notifications/rules', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // update mutable fields on a notification rule
  patchRule: (id: string, body: PatchRuleBody) =>
    apiFetch<{ rule: NotificationRule }>(`/notifications/rules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  // delete a notification rule
  deleteRule: (id: string) =>
    apiFetch<{ ok: true }>(`/notifications/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // privacy mode named methods — owner-scoped privacy_mode read/write.
  // Never generic .post(path, body) — follows named-method convention (consoleApi contract).
  getPrivacyMode: (init?: Pick<RequestInit, 'signal'>) => apiFetch<{ privacy_mode: boolean }>('/privacy', init),

  setPrivacyMode: (enabled: boolean) =>
    apiFetch<{ ok: true }>('/privacy', {
      method: 'PATCH',
      body: JSON.stringify({ privacy_mode: enabled }),
    }),

  // Auto-Topup self-serve API — named methods per consoleApi contract.
  // Never generic .post() — named methods only.
  getAutoTopup: (init?: Pick<RequestInit, 'signal'>) => apiFetch<AutoTopupConfig>('/auto-topup', init),

  setAutoTopup: (body: { thresholdCredits: number; amountCredits: number }) =>
    apiFetch<{ ok: true }>('/auto-topup', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  disableAutoTopup: () => apiFetch<{ ok: true }>('/auto-topup', { method: 'DELETE' }),

  setupPaymentMethod: () => apiFetch<{ url: string }>('/payment-method/setup', { method: 'POST' }),

  // list audit activity events with time-range and filter params.
  // action_type and target_type are repeatable params (one value per append call).
  listActivity: (
    filters: {
      period?: string;
      from?: string;
      to?: string;
      action_type?: string[];
      target_type?: string[];
      target_id?: string;
      limit?: number;
      cursor?: string;
    },
    init?: Pick<RequestInit, 'signal'>,
  ) => {
    const params = new URLSearchParams();
    if (filters.period) params.set('period', filters.period);
    if (filters.from) params.set('from', filters.from);
    if (filters.to) params.set('to', filters.to);
    for (const t of filters.action_type ?? []) params.append('action_type', t);
    for (const t of filters.target_type ?? []) params.append('target_type', t);
    if (filters.target_id) params.set('target_id', filters.target_id);
    if (filters.limit !== undefined) params.set('limit', String(filters.limit));
    if (filters.cursor) params.set('cursor', filters.cursor);
    const qs = params.toString();
    return apiFetch<{ events: AuditEvent[]; next_cursor: string | null }>(`/activity${qs ? `?${qs}` : ''}`, init);
  },

  // error-intelligence Issues view — named methods per the
  // consoleApi contract (never generic .post(path, body)). The single `status`
  // and `sort` thread straight through to the route → listErrorIssues; ordering
  // is NOT done client-side, and `status` is a single value (no repeated param).
  listErrorIssues: (
    filters?: { status?: string; sort?: 'frequency' | 'recency' },
    init?: Pick<RequestInit, 'signal'>,
  ) => {
    const params = new URLSearchParams();
    if (filters?.status) params.set('status', filters.status);
    if (filters?.sort) params.set('sort', filters.sort);
    const qs = params.toString();
    return apiFetch<{ issues: ErrorIssue[] }>(`/issues${qs ? `?${qs}` : ''}`, init);
  },

  getErrorIssue: (fingerprint: string, init?: Pick<RequestInit, 'signal'>) =>
    apiFetch<{ issue: ErrorIssue }>(`/issues/${encodeURIComponent(fingerprint)}`, init),

  updateErrorIssueStatus: (fingerprint: string, status: 'open' | 'ignored' | 'resolved') =>
    apiFetch<{ ok: true }>(`/issues/${encodeURIComponent(fingerprint)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
};

/**
 * Returns true if the given product is present in the comma-separated productsEnabled string.
 * Handles whitespace around commas: 'gateway, trace' is treated as ['gateway', 'trace'].
 */
export const isProductEnabled = (productsEnabled: string, product: string): boolean =>
  productsEnabled
    .split(',')
    .map((s) => s.trim())
    .includes(product);
