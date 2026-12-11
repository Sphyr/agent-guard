// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * @security Operational timeouts to prevent resource exhaustion and replay attacks.
 * These are HARDENED values and should not be operator-configurable.
 */
export const TIMEOUTS = {
  /** 15 seconds for upstream proxy fetch */
  FETCH_FORWARD_MS: 15_000,
  /** 5 seconds stall timeout (no bytes read) */
  CLIENT_STALL_MS: 5_000,
  // Replay TTL must be 2× this value: a signature at ts−300 can be replayed until ts+300 — the cache entry must live the full 600 s span.
  CLOCK_SKEW_WINDOW_SEC: 300,
} as const;

export const DEFAULTS = {
  LOG_RAW_TTL_DAYS: 30,
  LOG_RETAIN_DAYS: 180,
  // Privacy Policy §3: admin audit log deleted after 7 years (longest statute of
  // limitations for financial/fraud claims). 7 × 365.25 ≈ 2557 days.
  AUDIT_LOG_RETAIN_DAYS: 2557,
  SESSION_TTL_SEC: 1800,
} as const;

/**
 * @security Constant-time padding target (ms) for the HMAC handshake in audit_sess.
 * Both valid and invalid paths are padded to this duration to eliminate timing oracles
 * between cache-hit and live-crypto paths. Target = P99 of HMAC+D1 latency + headroom.
 * LATENCY-FUTURE-01: measure production P99 and adjust if observed P99 > 350ms.
 */
export const HANDSHAKE_CONSTANT_TIME_MS = 400;

/**
 * @security Threshold for Shannon entropy scanning (bits/char).
 * Tune upward if false positives emerge on legitimate data.
 */
export const ENTROPY_THRESHOLD = 4.5;

/**
 * @security Three-tier rate-limit ceilings — hardcoded security policy.
 * These values are NOT operator-configurable. Changing them requires a code review.
 * Tier 1 (agent): primary ceiling keyed on authenticated agent_id.
 * Tier 2 (key):   aggregate ceiling across all agents sharing one key_id.
 * Tier 3 (IP):    DoS backstop only — never operationally binding for legitimate fleets.
 * GN_IP_MAX_RPS:  raised to accommodate ~3 full-speed key-fleets from a single NAT.
 */
export const PER_AGENT_MAX_RPS = 10; // per-agent-id ceiling in sphyr_net phase 04
export const PER_KEY_MAX_RPS = 100; // per-key-id ceiling capping combined fleet throughput
export const IP_BACKSTOP_RPS = 500; // pre-auth IP backstop at audit_sess and MCP route
export const GN_IP_MAX_RPS = 300; // Raised to 300/s to accommodate ~3 full-speed key-fleets (3 × PER_KEY_MAX_RPS) from a single NAT
export const MCP_ENTRY_IP_RPS = 300; // pre-auth MCP route entry gate (distinct from GN_IP_MAX_RPS and IP_BACKSTOP_RPS)

/**
 * @security Number of bytes retained from each inbound response tail and
 * prepended to the next response head for cross-request injection scanning.
 * Closes the fragmented-payload gap for payloads split across sequential
 * responses. Stored per-session in KV; expires with the session TTL.
 */
export const INBOUND_FRAGMENT_SIZE = 512;

/**
 * @security Response body size limits for inbound safety scanning.
 * DEFAULT_BODY_LIMIT: 64 KB covers ~95% of real API responses while staying
 * well within Cloudflare Workers resource budgets.
 * Per-key overrides (via key_flags.max_response_bytes) can tighten to MIN
 * or loosen to MAX as needed.
 */
export const DEFAULT_BODY_LIMIT = 65_536; // 64 KB
export const MAX_BODY_LIMIT = 524_288; // 512 KB
export const MIN_BODY_LIMIT = 4_096; // 4 KB

/**
 * @security Stripe-Signature header bounds (L-02-R).
 * Real Stripe headers are ~200 ASCII chars; 1 KB is a generous upper bound.
 * Stripe rotates with at most one previous key, so 10 v1= entries is a safe cap.
 * Both limits prevent O(n) work on crafted headers before any crypto is attempted.
 */
export const MAX_STRIPE_SIG_HEADER_LENGTH = 1024; // real Stripe headers ~200 chars (ASCII)
export const MAX_STRIPE_SIG_COUNT = 10; // Stripe rotates with a single previous key

// ─── Credit Pricing ──────────────────────────────────────────────────────────
// Flat per-request rate, all-inclusive. Single constant — future price changes are a one-line edit here.
export const CREDIT_BASE = 0.0002; // cost per request in USD ($0.20 per 1K = $200 per 1M)

// ─── Billing ────────────────────────────────────────────────────────────────
export const SIGNUP_BONUS_CREDITS = 1_000; // 1,000 free requests on signup ($0.20)

// ─── Microcent Scaling ──────────────────────────────────────────────────────
// 1 dollar = 1,000,000 microcents (integer storage precision, no float drift)
export const MICROCENTS_PER_DOLLAR = 1_000_000;
// 1 credit = 1 request = CREDIT_BASE USD = 200 microcents
// All D1 financial columns store INTEGER microcents. Conversion at API boundary.
export const MICROCENTS_PER_CREDIT = Math.round(CREDIT_BASE * MICROCENTS_PER_DOLLAR); // = 200
// Alias for callers still importing CREDIT_SCALE (transition period)
export const CREDIT_SCALE = MICROCENTS_PER_CREDIT;

// ─── Time-Duration Constants ─────────────────────────────────────────────────
// Named replacements for raw literal expressions like 365*24*60*60*1000.
// Use the constant that expresses semantic intent (year/week/30-days), not the
// shortest arithmetic. SEC_PER_DAY is for seconds-based durations; everything
// else is milliseconds.
export const MS_PER_DAY = 24 * 60 * 60 * 1000;
export const MS_PER_WEEK = 7 * 24 * 60 * 60 * 1000;
export const MS_PER_30_DAYS = 30 * 24 * 60 * 60 * 1000;
export const MS_PER_YEAR = 365 * 24 * 60 * 60 * 1000;
export const SEC_PER_DAY = 24 * 60 * 60;

// Console (customer dashboard) session lifetime (SEC-2026-0630-02).
// The console controls API keys, billing, and spend caps, so it enforces BOTH an
// inactivity (idle) timeout and an absolute cap, per OWASP Session Management.
//   IDLE: log out after this much inactivity (a workday).
//   ABSOLUTE_CAP: hard ceiling regardless of activity — bounds a stolen cookie.
//   REFRESH_THROTTLE: minimum interval between last_seen rewrites, so an active
//     session does not incur a KV write on every authenticated request.
export const CONSOLE_IDLE_TIMEOUT_MS = 8 * 60 * 60 * 1000; // 8h
export const CONSOLE_ABSOLUTE_CAP_MS = MS_PER_WEEK; // 7d
export const CONSOLE_SESSION_REFRESH_THROTTLE_MS = 5 * 60 * 1000; // 5m

// Outbound destination port allowlist (SEC-2026-0630-03). The gateway and webhook
// delivery only proxy HTTPS on the default port (443). WHATWG URL normalizes the
// default port to '' (e.g. new URL('https://h:443/').port === ''), so the enforced
// rule is: reject any non-empty url.port NOT in this set. Empty today = 443-only;
// add a string like '8443' here to allow a non-standard HTTPS port fleet-wide.
export const ALLOWED_NONDEFAULT_PORTS: ReadonlySet<string> = new Set<string>();

// ─── Retry-Duration Constants ───────────────────────────────────────────────
// Named replacements for inline 30000 / 45000 ms literals at makeErr() call sites
// in src/mcp/gateway/phases/10-credits.ts. Per Gemini review suggestion — documents
// intent at the definition site, keeps call sites free of magic numbers.
//
// RETRY_MS_AUTO_TOPUP_WINDOW (45s): INSUFFICIENT_CREDITS hint. Auto-topup
//   Stripe webhook typically lands within 15–30s; 45s gives the credits time to land
//   for Auto-Topup-configured accounts before an agent notifies its operator.
// RETRY_MS_TRANSIENT_BACKOFF (30s): DB_OVERLOAD / FAIL_SAFE_EXHAUSTED hint.
//   Short back-off for purely transient gateway database faults.
export const RETRY_MS_AUTO_TOPUP_WINDOW = 45_000;
export const RETRY_MS_TRANSIENT_BACKOFF = 30_000;

// ─── Cloud Metadata Hostnames (SSRF Defense) ─────────────────────────────────
// Canonical list of cloud IMDS hostnames — imported by both SSRF_HOSTNAME_RE and webhooks.ts.
// Update here to block a hostname everywhere. See SSRF_HOSTNAME_RE in mcp/gateway/constants.ts.
// Note: Azure IMDS uses 169.254.169.254 directly (already blocked in dns.ts PRIVATE_IPV4_CIDRS
// and in SSRF_HOSTNAME_RE via /^169\.254\./). Do NOT add metadata.azure.internal — it doesn't exist.
export const CLOUD_METADATA_HOSTNAMES: readonly string[] = [
  'metadata.google.internal', // GCP
  'metadata.aws.com', // AWS (DNS variant)
  'metadata.aws.amazon.com', // AWS (DNS variant)
  'metadata.oracle.com', // OCI
  'metadata.packet.net', // Equinix Metal
] as const;
