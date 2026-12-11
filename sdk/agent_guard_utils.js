// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * agent_guard_utils.js — Sphyr Agent Guard Client SDK (JavaScript / Node.js / Browsers)
 *
 * Provides automatic HMAC-SHA256 signing, session token management with
 * auto-refresh, and Degraded Mode fallback for ai agents.
 *
 * Works in: Node.js 18+, browsers (ESM), Cloudflare Workers, Deno.
 * For Node.js < 18: install the `node-fetch` package.
 *
 * Quick start:
 *   import { AgentGuardClient } from './agent_guard_utils.js';
 *
 *   const guard = new AgentGuardClient({
 *     apiKey:      'ak_...',
 *     hmacSecret:  'your-hmac-secret',
 *     mcpUrl:      'https://your-worker.workers.dev/mcp',
 *   });
 *
 *   // Always call agentGuardUp() first to confirm shield is active
 *   await guard.agentGuardUp();
 *
 *   // Route all external traffic through the gateway
 *   const result = await guard.sphyrNet({
 *     url:      'https://api.example.com/data',
 *     method:   'GET',
 *     category: 'api-call',
 *   });
 */

// ─── Error imports ───────────────────────────────────────────────────────────

import {
  SphyrError,
  DegradedModeError,
  SphyrConfigError,
  SphyrDriftError,
  SphyrNetworkError,
  makeSphyrError,
} from './ts/dist/errors.js';

// ─── Constants ────────────────────────────────────────────────────────────────

/** Domains the agent may reach directly in DEGRADED MODE (Sphyr offline). */
const DEGRADED_WHITELIST = new Set(['api.openai.com', 'api.anthropic.com']);

const SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
const SESSION_BUFFER_MS = 60 * 1000; // refresh 60s before expiry
const DEFAULT_TIMEOUT_MS = 30_000;
const DEGRADED_BODY_LIMIT = 65_536; // 64 KB — matches server DEFAULT_BODY_LIMIT

// ─── Errors (re-exported from sdk/ts/errors — single canonical class hierarchy) ───────────────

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
} from './ts/dist/errors.js';

// ─── Credential parse helper (CRED-08) ───────────────────────────────────────

/**
 * Parse a sphyr_v1_<keyId>.<signingSecret> credential into its components.
 * Raises a descriptive SphyrConfigError on malformed input (CRED-03).
 *
 * @param {string} credential - Full sphyr_v1_ credential string
 * @returns {{ keyId: string, signingSecret: string }}
 */
function parseCredential(credential) {
  if (!credential.startsWith('sphyr_v1_')) {
    throw new SphyrConfigError(
      `Malformed Sphyr credential: must start with 'sphyr_v1_'. Got: ${credential.slice(0, 20)}...`,
      { code: 'CONFIG_ERROR', retryable: false, requestId: '', docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR' },
    );
  }
  const rest = credential.slice('sphyr_v1_'.length);
  const dotIndex = rest.indexOf('.');
  if (dotIndex === -1) {
    throw new SphyrConfigError(
      'Malformed Sphyr credential: invalid format — expected sphyr_v1_<keyId>.<signingSecret> with a dot separator.',
      { code: 'CONFIG_ERROR', retryable: false, requestId: '', docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR' },
    );
  }
  const keyId = rest.slice(0, dotIndex);
  const signingSecret = rest.slice(dotIndex + 1);
  if (!keyId) {
    throw new SphyrConfigError(
      'Malformed Sphyr credential: empty key_id (the part before the dot).',
      { code: 'CONFIG_ERROR', retryable: false, requestId: '', docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR' },
    );
  }
  if (!signingSecret) {
    throw new SphyrConfigError(
      'Malformed Sphyr credential: empty signing_secret (the part after the dot).',
      { code: 'CONFIG_ERROR', retryable: false, requestId: '', docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR' },
    );
  }
  return { keyId, signingSecret };
}

// ─── HMAC helper for AUTH-08 handshake ───────────────────────────────────────

/**
 * Compute HMAC-SHA256 hexdigest using Web Crypto (Node 22+ / browsers).
 * @param {string} payload - Message to sign
 * @param {string} secret  - Signing secret (hex string)
 * @returns {Promise<string>} Lowercase hex signature
 */
async function hmacHandshake(payload, secret) {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ─── AgentGuardClient ─────────────────────────────────────────────────────────

export class AgentGuardClient {
  /**
   * @param {object} opts
   * @param {string} opts.credential   - Single sphyr_v1_<keyId>.<signingSecret> credential
   * @param {string} opts.mcpUrl       - Full URL to the Sphyr /mcp endpoint
   * @param {number} [opts.timeoutMs]  - HTTP timeout in milliseconds (default: 30000)
   * @param {Set<string>} [opts.degradedWhitelist] - Override the default whitelist
   * @param {boolean} [opts.allowDegradedMode] - If true, allow requests even when gateway is unreachable (default: false)
   * @param {boolean} [opts.pinConnection] - If true (default), route gateway traffic over a single
   *   pinned HTTP/2 connection (Node ≥ 20 only, https only) so concurrent requests share one egress
   *   IP and cannot trip the server's session-IP binding on NAT/CGNAT/multi-homed hosts. Set false
   *   to opt out (e.g. corporate TLS-inspection proxies that strip ALPN h2).
   */
  constructor({
    credential,
    mcpUrl,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    degradedWhitelist,
    allowDegradedMode = false,
    pinConnection = true,
    // Legacy compatibility: apiKey + hmacSecret still accepted if provided
    // (allows the SphyrClient in client.ts to pass them during the transition)
    apiKey,
    hmacSecret,
  }) {
    // Support legacy apiKey+hmacSecret for backward compat with SphyrClient transport
    if (!credential && apiKey && hmacSecret) {
      // Reconstruct pseudo-credential from legacy fields (for internal use only)
      // Note: this path is used by sdk/ts/client.ts which splits the credential internally
      this._keyId = apiKey;
      this._secret = hmacSecret;
    } else {
      if (!credential) {
        throw new SphyrConfigError('credential is required', {
          code: 'CONFIG_ERROR',
          retryable: false,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR',
        });
      }
      // Parse and validate the credential format (CRED-08)
      const { keyId, signingSecret } = parseCredential(credential);
      this._keyId = keyId;
      this._secret = signingSecret;
    }
    if (!mcpUrl) {
      throw new SphyrConfigError('mcpUrl is required', {
        code: 'CONFIG_ERROR',
        retryable: false,
        requestId: '',
        docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR',
      });
    }
    const _mcpParsed = (() => {
      try {
        return new URL(mcpUrl);
      } catch {
        return null;
      }
    })();
    if (
      !_mcpParsed ||
      (_mcpParsed.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(_mcpParsed.hostname))
    ) {
      throw new SphyrConfigError('mcpUrl must use https:// for non-local hosts', {
        code: 'CONFIG_ERROR',
        retryable: false,
        requestId: '',
        docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR',
      });
    }

    // Keep _apiKey for backward compat with existing code that reads it
    this._apiKey = this._keyId;
    this._mcpUrl = mcpUrl;
    this._timeoutMs = timeoutMs;
    this._whitelist = degradedWhitelist ?? DEGRADED_WHITELIST;
    this._allowDegraded = allowDegradedMode;

    this._sessToken = null;
    this._sessExpiry = 0;
    this._msgCounter = 0;
    // Per-instance tool drift mode cached from the audit_sess response.
    this._toolDriftMode = 'LOG';
    // Plan 137-03 (SESS-04): capture the full audit_sess response after each refresh
    // so SphyrClient can read balance/agent_id/expires_at from the legacy transport.
    // Mirrors the Python plan 05 _last_audit_sess_response pattern.
    this._lastAuditSessResponse = null;

    // Per-process agent_id — random UUIDv4, non-persistent. Each process gets a
    // fresh rate-limit ceiling. Two processes using the same agent_id would clobber
    // each other's key_sess:{key_id}:{agent_id} slot in the session store.
    // MUST be a per-process UUID, not a static string.
    this._agentId = globalThis.crypto.randomUUID();

    // Connection pinning: all gateway traffic rides one undici Agent (single TCP
    // connection, HTTP/2 multiplexed) so concurrent fan-out presents one egress IP
    // and cannot trip the server's session-IP binding on NAT/CGNAT/multi-homed hosts.
    // Resolved lazily once per instance in _getTransport(); _agent is the undici
    // Agent when pinning is active (null otherwise), retained so close() can release
    // its keep-alive sockets.
    this._pinConnection = pinConnection;
    this._transportPromise = null;
    this._agent = null;
  }

  // ─── Safety signature verification ───────────────────────────────────────

  /**
   * Verifies the safety_sig field returned by sphyr_net.
   *
   * The gateway signs the safety metadata with HMAC-SHA256 keyed on the
   * session nonce. This lets agents confirm the signals were produced by
   * the gateway and were not modified in transit.
   *
   * Canonical form matches the gateway's JSON.stringify output exactly:
   *   JSON.stringify({html_body, injection_patterns_found, possible_secret, _salt})
   *
   * @param {object} safety  - The `safety` object from the sphyr_net response.
   * @param {string} sig     - The `safety_sig` hex string from the response.
   * @param {string} nonce   - The session nonce returned by audit_sess.
   * @param {string} salt    - The `safety_salt` string from the sphyr_net response.
   * @returns {Promise<boolean>} True if the signature is valid.
   */
  async verifySafetySig(safety, sig, nonce, salt) {
    const canonical = JSON.stringify({
      html_body: safety.html_body,
      injection_patterns_found: safety.injection_patterns_found,
      possible_secret: safety.possible_secret,
      _salt: salt,
    });
    const expected = await hmacSha256(canonical, nonce);
    // Constant-time comparison: compare char-by-char to prevent timing oracle
    if (expected.length !== sig.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) {
      diff |= expected.charCodeAt(i) ^ sig.charCodeAt(i);
    }
    return diff === 0;
  }

  // ─── Signing ─────────────────────────────────────────────────────────────

  /**
   * Computes the HMAC-SHA256 signature required by sphyr_net.
   * Payload format (v2, length-prefixed — unambiguous by construction):
   *   "sphyr-net-v2:" + LP(nonce) + LP(ts) + LP(url) + LP(METHOD)
   *                   + LP(sha256(body)) + LP(sha256(canonicalized_headers))
   *                   + LP(cat) + LP(traceId)
   *   where LP(f) = byteLength(f) + ":" + f  (utf-8 byte length; segments abut)
   *
   * The body is SHA-256 hashed before inclusion so the signature commits to
   * body *content*, not just the byte count. An empty body hashes to the
   * well-known SHA-256 of "": e3b0c44298fc1c149afb...
   *
   * cat and traceId are committed to the signature to prevent relay tampering
   * of telemetry fields. traceId defaults to '' when not provided.
   *
   * Canonicalizes headers: keys lowercased and sorted using deterministic
   * lexicographic comparison (not localeCompare — locale-independent),
   * formatted as "{byteLen(key)}:{lower(key)}:{byteLen(value)}:{value}" per entry
   * (no separator between entries), then SHA-256 hashed. Byte lengths use UTF-8 encoding.
   *
   * @param {string} url
   * @param {string} method    - HTTP method (uppercase)
   * @param {string} [body]    - Raw request body string
   * @param {object} [headers] - Headers to include in the signature
   * @param {string} [nonce]   - Session nonce from audit_sess
   * @param {number} [ts]      - Unix timestamp in seconds at signing time
   * @param {string} [cat]     - Request category (must match sphyr_net cat param)
   * @param {string} [traceId] - Trace ID (must match sphyr_net trace_id param, or '' if absent)
   * @returns {Promise<string>} Hex-encoded HMAC-SHA256 signature
   */
  async sign(url, method, body, headers, nonce = '', ts = '', cat = '', traceId = '') {
    const bodyHash = await sha256Hex(body ?? '');

    let headersHash = await sha256Hex('');
    if (headers && Object.keys(headers).length > 0) {
      // Deterministic lexicographic sort — locale-independent, consistent across
      // V8 (Workers), Node.js, Python, and Go runtimes.
      const sortedKeys = Object.keys(headers).sort((a, b) => {
        const aLower = a.toLowerCase();
        const bLower = b.toLowerCase();
        return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
      });

      const canonical = sortedKeys
        .map((k) => {
          const kLen = byteLength(k);
          const vLen = byteLength(headers[k]);
          return `${kLen}:${k.toLowerCase()}:${vLen}:${headers[k]}`;
        })
        .join('');

      headersHash = await sha256Hex(canonical);
    }

    // v2 canonical encoding: length-prefix every top-level field so the payload is
    // unambiguous by construction (no field validator is load-bearing). Each field
    // becomes `<utf-8 byteLen>:<value>`, segments abut (length prefix self-delimits),
    // mirroring the per-header sub-encoding above. The leading `sphyr-net-v2:` literal
    // versions the format and domain-separates it from the handshake / signToolCallLog
    // payloads. MUST match sdk/python/sphyr_sdk/_signing.py, sdk/ts/guard-crypto.ts,
    // and src/mcp/gateway/phases/02-hmac.ts byte-for-byte.
    const lp = (f) => `${byteLength(f)}:${f}`;
    const payload =
      'sphyr-net-v2:' +
      lp(nonce) +
      lp(String(ts)) +
      lp(url) +
      lp(method.toUpperCase()) +
      lp(bodyHash) +
      lp(headersHash) +
      lp(cat) +
      lp(traceId);
    return hmacSha256(payload, this._secret);
  }

  // ─── Session management ───────────────────────────────────────────────────

  /**
   * Returns a valid session token, refreshing automatically when near-expiry.
   * Thread-safe via a pending-refresh promise guard.
   *
   * @returns {Promise<string>} Active session token
   */
  async getSession() {
    if (this._needsRefresh()) {
      await this._refreshSession();
    }
    return this._sessToken;
  }

  /** Forces an immediate session refresh regardless of expiry. */
  async refreshSession() {
    this._sessToken = null;
    this._sessExpiry = 0;
    await this._refreshSession();
    return this._sessToken;
  }

  _needsRefresh() {
    return !this._sessToken || Date.now() >= this._sessExpiry - SESSION_BUFFER_MS;
  }

  async _refreshSession() {
    // Guard against concurrent refresh calls (simple lock via promise)
    if (this._refreshPending) {
      await this._refreshPending;
      return;
    }

    this._refreshPending = (async () => {
      // AUTH-08 handshake: build sig=HMAC-SHA256(key_id:agent_id:ts:client_nonce, signingSecret)
      const ts = String(Math.floor(Date.now() / 1000));
      const clientNonce = globalThis.crypto.randomUUID();
      const payload = `${this._keyId}:${this._agentId}:${ts}:${clientNonce}`;
      const sig = await hmacHandshake(payload, this._secret);
      const result = await this._callTool('audit_sess', {
        key_id: this._keyId,
        agent_id: this._agentId,
        ts,
        client_nonce: clientNonce,
        sig,
      });
      const data = parseToolResult(result);

      if (data.error)
        throw makeSphyrError({
          error: data.error,
          code: data.code ?? 'AUTH_FAILED',
          retryable: false,
          request_id: '',
          docs_url: '',
        });

      if (!data.sess_token || !data.nonce) {
        throw new SphyrError('audit_sess response missing sess_token or nonce', {
          code: 'AUTH_FAILED',
          retryable: false,
          requestId: '',
          docsUrl: '',
        });
      }
      this._sessToken = data.sess_token;
      this._sessNonce = data.nonce; // Capture session nonce
      this._sessExpiry = Date.now() + (data.expires_in_sec ?? 1800) * 1000;
      // Parse tool_drift_mode from the audit_sess response body.
      // Key is omitted when value is 'LOG' (collapse-default pattern from Plan 01).
      const toolDriftMode = data.tool_drift_mode;
      if (toolDriftMode === 'LOG' || toolDriftMode === 'BLOCK') {
        this._toolDriftMode = toolDriftMode;
      } else if (toolDriftMode !== undefined) {
        console.warn(`[sphyr] audit_sess returned unknown tool_drift_mode: ${String(toolDriftMode)}; defaulting to LOG`);
      }
      // Plan 137-03 (SESS-04): capture the full enriched response so SphyrClient
      // can read balance/agent_id/expires_at via _lastAuditSessResponse.
      // Stored after all extraction so SphyrClient reads a consistent snapshot.
      this._lastAuditSessResponse = data;
    })();

    try {
      await this._refreshPending;
    } finally {
      this._refreshPending = null;
    }
  }

  // ─── MCP Tools ───────────────────────────────────────────────────────────

  /**
   * agent_guard_up — Check if the shield is active.
   * Call this at the start of every agent task sequence.
   *
   * @returns {Promise<{status: string, version: string, message: string}>}
   */
  async agentGuardUp() {
    const sess = await this.getSession();
    const result = await this._callTool('sphyr_up', { sess_token: sess });
    return parseToolResult(result);
  }

  /**
   * user_bal — Check current credit balance.
   *
   * @returns {Promise<{balance: number, low_balance_warning: boolean, ...}>}
   */
  async userBal() {
    const sess = await this.getSession();
    const result = await this._callTool('user_bal', { sess_token: sess });
    return parseToolResult(result);
  }

  /**
   * usage_summary — Returns usage telemetry for the last 24 hours.
   *
   * Uses a dedicated HMAC formula — NOT the 8-part sphyr_net format:
   *   payload = "usage_summary:" + sess_token
   *   sig = HMAC-SHA256(HMAC_SECRET, payload)
   *
   * The literal "usage_summary:" prefix binds the signature to this specific tool,
   * preventing cross-tool signature replay.
   *
   * Note: DRY_RUN_BLOCKED outcomes are absorbed into ALLOWED in this response.
   *
   * @returns {Promise<{period: string, total_requests: number, success_count: number,
   *   block_count: number, outcomes: object, credit_balance: number, currency: string}>}
   */
  async usageSummary() {
    const sess = await this.getSession();
    const ts = Math.floor(Date.now() / 1000);
    const sig = await hmacSha256(`usage_summary:${sess}:${ts}`, this._secret);
    const result = await this._callTool('usage_summary', { sess_token: sess, sig, ts });
    return parseToolResult(result);
  }

  /**
   * sphyr_net — Route an external request through the Iron-Clad rules engine.
   * Use this for ALL external HTTPS calls. Never bypass the gateway.
   *
   * Falls back to DEGRADED MODE if Sphyr is unreachable:
   *   - Whitelisted domains (api.openai.com, api.anthropic.com) pass through.
   *   - All other domains throw DegradedModeError.
   *
   * @param {object} opts
   * @param {string}  opts.url       - Target HTTPS URL
   * @param {string}  [opts.method]  - HTTP method (default: 'GET')
   * @param {string}  [opts.category]- Telemetry category (default: 'api-call')
   * @param {string}  [opts.body]    - Request body string (POST/PUT/PATCH)
   * @param {object}  [opts.headers] - Additional headers to forward
   * @param {boolean} [opts.preflight] - If true, validates without making network request
   * @param {string}  [opts.traceId] - Trace ID committed to the HMAC payload (default: a fresh UUIDv4)
   * @returns {Promise<{status: number, ok: boolean, body: string, ...}>}
   */
  async sphyrNet({ url, method = 'GET', category = 'api-call', body, headers, traceId, preflight = false }) {
    // Per-request entropy: the v2 signature's only other per-call variance is `ts`
    // (seconds granularity), so byte-identical same-second requests would produce an
    // identical sig and collide in the gateway's replay cache (→ SIG_INVALID). A fresh
    // UUIDv4 traceId per call is signed AND transmitted, guaranteeing a distinct sig.
    // `||` (not `??`) so an explicit '' also regenerates — a '' traceId keeps the collision.
    traceId = traceId || globalThis.crypto.randomUUID();
    const callGuard = async () => {
      const ts = Math.floor(Date.now() / 1000); // Fresh timestamp per call — avoids stale sig on SESS_INVALID retry
      const sess = await this.getSession(); // Ensures _sessNonce is ready
      // cat and traceId are committed to the HMAC payload — pass exact values
      // so the gateway's signature verification matches.
      const sig = await this.sign(url, method, body, headers, this._sessNonce, ts, category, traceId ?? '');

      return this._callTool('sphyr_net', {
        url,
        mthd: method.toUpperCase(),
        cat: category,
        sig,
        ts, // Include required timestamp
        sess_token: sess,
        ...(body ? { body } : {}),
        ...(headers ? { headers } : {}),
        ...(traceId ? { trace_id: traceId } : {}),
        ...(preflight ? { preflight: true } : {}),
      });
    };

    try {
      let result = await callGuard();
      let data = parseToolResult(result);

      // Auto-retry once on session expiry (SESS_INVALID) or session-IP rebind
      // (SESS_IP_MISMATCH — e.g. a pinned socket that dropped and reopened on a new
      // NAT-pool egress IP). refreshSession() re-handshakes from the current IP; the
      // retry re-signs with a fresh ts + the new nonce, reusing the same traceId.
      // Bounded to a single retry total — a genuinely unstable session fails fast.
      if (data.code === 'SESS_INVALID' || data.code === 'SESS_IP_MISMATCH') {
        await this.refreshSession();
        result = await callGuard();
        data = parseToolResult(result);
      }

      if (data.upstream_response_body !== undefined) {
        data.body = data.upstream_response_body;
      }

      if (data.error) throw makeSphyrError(data);
      return data;
    } catch (err) {
      if (err instanceof SphyrError) throw err;
      // Network-level failure → attempt degraded mode (if enabled)
      if (!this._allowDegraded) {
        throw new SphyrNetworkError(`Gateway unreachable and degraded mode is disabled: ${String(err)}`, {
          code: 'GATEWAY_UNREACHABLE',
          retryable: false,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE',
        });
      }
      console.debug('[sphyr] degraded mode triggered:', String(err));
      return this._degradedFallback(url, method, body, headers, 'GATEWAY_UNREACHABLE');
    }
  }

  // ─── Degraded Mode ────────────────────────────────────────────────────────

  async _degradedFallback(url, method, body, headers, errorCode) {
    const hostname = new URL(url).hostname;

    if (!this._whitelist.has(hostname)) {
      throw new DegradedModeError(hostname);
    }

    console.warn(`[sphyr] DEGRADED MODE — routing "${hostname}" directly (${errorCode})`);

    const response = await fetch(url, {
      method: method.toUpperCase(),
      headers: {
        'User-Agent': 'Sphyr-Guard-Degraded/1.0',
        ...headers,
      },
      body: ['POST', 'PUT', 'PATCH'].includes(method.toUpperCase()) ? body : undefined,
      signal: AbortSignal.timeout(this._timeoutMs),
    });

    const text = await response.text();
    return {
      status: response.status,
      ok: response.ok,
      body: text.slice(0, DEGRADED_BODY_LIMIT),
      truncated: text.length > DEGRADED_BODY_LIMIT,
      degraded_mode: true,
      sphyr_error: errorCode,
    };
  }

  // ─── MCP transport ────────────────────────────────────────────────────────

  /**
   * Resolves the transport used for gateway calls: either undici's own fetch bound
   * to a single-connection HTTP/2 Agent (pinned), or plain global fetch (fallback).
   *
   * We import BOTH `fetch` and `Agent` from undici and use them together — never pass
   * an npm-undici Agent to Node's built-in fetch, whose bundled undici can be a
   * different major (Node 22 bundles v6, the npm dep is v7) with an incompatible
   * dispatch-handler contract.
   *
   * Pinning is gated to Node ≥ 20, https scheme, and pinConnection=true. Any failure
   * (non-Node runtime, undici absent, old Node) resolves to plain fetch permanently —
   * the SESS_IP_MISMATCH retry backstop still covers those callers. The result is
   * cached in a promise latch so the import + Agent construction happen at most once
   * per instance (mirrors the legacyClient latch in sdk/ts/client.ts).
   *
   * @returns {Promise<{ fetch: typeof fetch, dispatcher?: unknown }>}
   */
  _getTransport() {
    if (this._transportPromise) return this._transportPromise;
    this._transportPromise = (async () => {
      const plain = { fetch: (...a) => globalThis.fetch(...a) };
      try {
        if (!this._pinConnection) return plain;
        // https only — localhost/wrangler-dev has no NAT and would negotiate a pinned
        // HTTP/1.1 connection that serializes concurrent calls (and shifts latency baselines).
        let scheme;
        try {
          scheme = new URL(this._mcpUrl).protocol;
        } catch {
          return plain;
        }
        if (scheme !== 'https:') return plain;
        // Node-only runtime gate. Non-Node runtimes (browsers/Workers/Deno/Bun) and
        // Node < 20 fall back to plain fetch.
        const nodeMajor = parseInt(globalThis.process?.versions?.node ?? '', 10);
        const isNode = Number.isFinite(nodeMajor) && nodeMajor >= 20;
        const isBun = Boolean(globalThis.process?.versions?.bun);
        const isDeno = typeof globalThis.Deno !== 'undefined';
        const isWorkers = globalThis.navigator?.userAgent === 'Cloudflare-Workers';
        if (!isNode || isBun || isDeno || isWorkers) return plain;

        const undici = await import('undici');
        // connections:1 → one TCP flow → one egress IP; allowH2 → HTTP/2 multiplexing so
        // long proxied upstream calls still run in parallel over the single connection.
        this._agent = new undici.Agent({ connections: 1, pipelining: 1, allowH2: true });
        return { fetch: undici.fetch, dispatcher: this._agent };
      } catch {
        // undici unavailable or Agent construction failed — degrade gracefully.
        return plain;
      }
    })();
    return this._transportPromise;
  }

  async _callTool(name, args) {
    this._msgCounter++;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name, arguments: args },
      id: String(this._msgCounter),
    });

    const transport = await this._getTransport();
    const response = await transport.fetch(this._mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: payload,
      signal: AbortSignal.timeout(this._timeoutMs),
      ...(transport.dispatcher ? { dispatcher: transport.dispatcher } : {}),
    });

    if (!response.ok) {
      throw new SphyrNetworkError(`MCP HTTP ${response.status}`, {
        code: 'MCP_HTTP_ERROR',
        retryable: response.status >= 500,
        requestId: '',
        docsUrl: 'https://sphyr.io/docs/errors/MCP_HTTP_ERROR',
      });
    }

    const envelope = await response.json();

    if (envelope.error) {
      throw new SphyrError(envelope.error.message ?? 'MCP error', {
        code: String(envelope.error.code ?? 'MCP_ERROR'),
        retryable: false,
        requestId: '',
        docsUrl: '',
      });
    }

    return envelope.result ?? {};
  }

  /**
   * Releases the pinned connection's keep-alive sockets. Without this an idle Agent
   * holds sockets open (~4s keepAliveTimeout) and keeps the event loop alive after the
   * last request — a visible hang for short-lived CLI processes. Safe to call when
   * pinning never activated (this._agent is null). Idempotent.
   *
   * @returns {Promise<void>}
   */
  async close() {
    await this._agent?.close();
    this._agent = null;
    this._transportPromise = null;
  }
}

// ─── Utilities ────────────────────────────────────────────────────────────────

/**
 * Extracts and parses the JSON string from a tool result content array.
 * MCP tools return { content: [{ type: 'text', text: '<JSON string>' }] }
 */
function parseToolResult(result) {
  const text = result?.content?.[0]?.text;
  if (!text)
    throw new SphyrError('Empty tool result', {
      code: 'EMPTY_RESULT',
      retryable: false,
      requestId: '',
      docsUrl: '',
    });
  try {
    return JSON.parse(text);
  } catch (parseErr) {
    const parseErrMsg = parseErr instanceof Error ? parseErr.message : String(parseErr);
    // C-08: pass parseErr through constructor options so callers can inspect
    // the positional info without needing to parse the message string.
    throw new SphyrError(`Tool result is not valid JSON: ${parseErrMsg}`, {
      code: 'MALFORMED_RESPONSE',
      retryable: false,
      requestId: '',
      docsUrl: '',
      parseErr: parseErrMsg,
    });
  }
}

/**
 * SHA-256 of a string → lowercase hex.
 * Used to hash the request body before including it in the HMAC payload,
 * so the signature commits to body *content* rather than just its byte count.
 */
async function sha256Hex(message) {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const enc = new TextEncoder();
    const buf = await crypto.subtle.digest('SHA-256', enc.encode(message));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } else {
    const { createHash } = await import('crypto');
    return createHash('sha256').update(message).digest('hex');
  }
}

/**
 * HMAC-SHA256 using Web Crypto API (Node.js 18+, browsers, Workers).
 * Falls back to Node.js `crypto` module for older Node.js runtimes.
 */
async function hmacSha256(message, secret) {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    // Web Crypto API — Node.js 18+, browsers, Cloudflare Workers
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
      'sign',
    ]);
    const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
    return Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } else {
    // Node.js crypto module — fallback for Node.js < 18
    const { createHmac } = await import('crypto');
    return createHmac('sha256', secret).update(message).digest('hex');
  }
}

/** Returns the byte length of a string (UTF-8 encoded). */
function byteLength(str) {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(str).length;
  }
  return Buffer.byteLength(str, 'utf8');
}

// ─── MockAgentGuardClient (for testing) ──────────────────────────────────────

/**
 * Test double for AgentGuardClient. Overrides only _callTool() so that the full
 * signing, session-management, and sphyrNet() code paths are exercised in CI
 * without making any real network calls.
 *
 * @example
 * const guard = new MockAgentGuardClient();
 * await guard.agentGuardUp();          // exercises sign() + getSession()
 * await guard.sphyrNet({ url: 'https://api.example.com', method: 'GET' });
 */
export class MockAgentGuardClient extends AgentGuardClient {
  constructor(opts = {}) {
    super({
      apiKey: 'ak_mock',
      hmacSecret: 'mock-hmac-secret-32chars-aaaaaaa',
      mcpUrl: 'http://localhost:0/mcp',
      ...opts,
    });
  }

  async _callTool(name, _args) {
    const FIXTURES = {
      // Full 9-field enriched shape matching auditSessResponseSchema (Plan 137-03, B1/W3 fix).
      // Non-UUID key_id (e.g. 'test-key') and agent_id per plan 01 contract constraints.
      // balance: 10.0 matches the existing user_bal fixture balance.
      audit_sess: {
        sess_token: '00000000-0000-0000-0000-000000000042',
        nonce: 'mock_nonce_aaaaaaaaaaaaaaaaaaa',
        expires_in_sec: 1800,
        expires_at: '2026-05-30T12:30:00.000Z',
        key_id: 'test-key',
        issued_at: '2026-05-30T10:30:00.000Z',
        balance: 10.0,
        agent_id: 'test-agent-01',
        tool_drift_mode: 'LOG',
      },
      sphyr_up: { status: 'ok', version: 'mock', message: 'Mock shield active' },
      user_bal: { balance: 10.0, low_balance_warning: false, currency: 'USD' },
      usage_summary: {
        period: '24h',
        total_requests: 42,
        success_count: 40,
        block_count: 2,
        outcomes: {},
        credit_balance: 10.0,
        currency: 'USD',
      },
      sphyr_net: { status: 200, ok: true, body: '{"mock":true}', outcome: 'ALLOWED', credits_used: 0.0002 },
    };
    const data = FIXTURES[name];
    if (!data)
      throw new SphyrError(`MockAgentGuardClient: unknown tool "${name}"`, {
        code: 'UNKNOWN_TOOL',
        retryable: false,
        requestId: '',
        docsUrl: '',
      });
    return { content: [{ type: 'text', text: JSON.stringify(data) }] };
  }
}

// ─── Adapter Factory ─────────────────────────────────────────────────────────

/**
 * Creates a drop-in fetch replacement that automatically routes all network
 * calls through the Sphyr gateway.
 *
 * Works with the `openai` node package and LangChain standard fetch overrides.
 *
 * @param {SphyrClient} sphyrClient - Configured SphyrClient instance
 * @param {object} [options]
 * @param {boolean} [options.preflight=false] - If true, performs validation only and returns a 200 OK wrapper.
 * @returns {Function} A fetch-compatible function: `(resource, init) => Promise<Response>`
 */
export function createFetchAdapter(sphyrClient, options = {}) {
  const isPreflight = options.preflight ?? false;

  return async (resource, init = {}) => {
    let url = typeof resource === 'string' ? resource : resource instanceof Request ? resource.url : String(resource);
    let method = init.method
      ? init.method.toUpperCase()
      : resource instanceof Request
        ? resource.method.toUpperCase()
        : 'GET';

    let headers;
    const rawHeaders = init.headers || (resource instanceof Request ? resource.headers : undefined);
    if (rawHeaders) {
      if (typeof Headers !== 'undefined' && rawHeaders instanceof Headers) {
        headers = Object.fromEntries(rawHeaders.entries());
      } else if (Array.isArray(rawHeaders)) {
        headers = Object.fromEntries(rawHeaders);
      } else {
        headers = { ...rawHeaders };
      }
    }

    let body;
    const rawBody = init.body || (resource instanceof Request ? resource.body : undefined);
    if (rawBody && typeof rawBody === 'string') {
      body = rawBody;
    } else if (rawBody && typeof rawBody.toString === 'function') {
      body = rawBody.toString();
    }

    const sphyrResult = await sphyrClient.sphyrNet({
      url,
      method,
      category: 'adapter-fetch',
      body,
      headers,
      preflight: isPreflight,
    });

    if (isPreflight && sphyrResult.status === 'PREFLIGHT_OK') {
      return new Response(JSON.stringify(sphyrResult), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    // Default fetch response reconstruction
    return new Response(sphyrResult.body || '', {
      status: sphyrResult.status || 200,
      statusText: sphyrResult.ok ? 'OK' : 'Error',
      headers: { 'Content-Type': 'application/json' },
    });
  };
}

// ─── Namespaced Exports ──────────────────────────────────────────────────────
// Prefer `sphyr.gateway.*` in new integrations. Flat exports remain as aliases.
export const sphyr = {
  gateway: { Client: AgentGuardClient, MockClient: MockAgentGuardClient, createFetchAdapter },
};
