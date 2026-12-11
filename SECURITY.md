# Security Policy

_Last updated: 2026-05-17_

## Reporting a Vulnerability

If you discover a security vulnerability in Sphyr Agent Guard, please report it responsibly. **Do not open a public GitHub issue.**

Send a detailed report to **security@sphyr.io**.

### What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix (if any)

### What to expect

- **Acknowledgment** within 3 business days of receipt
- **Triage and initial assessment** within 5 business days
- **Resolution timeline** communicated after triage — critical issues are prioritized

---

## Security Posture

### AI-Agent Threat Coverage

Sphyr Agent Guard is designed specifically for AI-agent traffic. This section documents which AI-agent attack classes the gateway addresses, which receive partial coverage, and which are explicitly out of scope for the current release.

| Status | Threat | Coverage & Evidence |
|--------|--------|---------------------|
| **COVERED** | Secret / credential exfiltration | Entropy-based detection runs on every response body and URL. High-entropy patterns (API keys, tokens, base64-encoded secrets) are detected and blocked or quarantined depending on `inbound_safety_mode`. Verified end-to-end against real high-entropy payloads with a CPU budget regression gate. |
| **COVERED** | Prompt injection — known patterns | Unicode-normalized scan for known injection phrasings (`ignore previous`, `system override`, `forget context`, `role reassign`, remediation message spoofing) runs on every inbound response body. Detection is fail-closed in BLOCK mode. |
| **PARTIAL** | Tool description injection (tool poisoning) | Registered MCP tool descriptions are scanned for injection patterns at server construction. Flagged descriptions emit a structured audit event. Detection runs in log mode — flagged tools are not blocked in the current release. Addresses the tool description injection (tool poisoning) attack class. CVE-2025-54136 documents a related instance of this class affecting Cursor (NVD-verified). |
| **COVERED** | SSRF via tool calls | Outbound requests are blocked at hostname (pre-DNS) and IP (post-DNS) layers. All major cloud instance metadata services are blocked; Cloudflare-internal IP ranges are not currently blocked. Redirect following is blocked. |
| **PARTIAL** | Prompt injection — novel phrasings | 10-pattern library covers DAN/jailbreak persona, base64 decode-execute, hex decode-execute, authority override, boundary token confusion, and Unicode bypass variants. Novel roleplay framing (grandfather exploit variants, instruction-override roleplays) and injections spread across multiple sequential tool calls remain uncovered. |
| **PARTIAL** | Context window poisoning | Per-response body size is bounded; oversized payloads are blocked with a safety error. This limits per-response context injection. Cross-response accumulation is not tracked. |
| **OUT OF SCOPE** | Multi-turn injection accumulation | Each tool call is evaluated independently. Injections spread across multiple turns are not detected. Requires stateful conversation tracking across MCP sessions. |
| **COVERED** | Tool schema mutation (rug-pull) | Both Python and TypeScript SDKs (v2.0-beta) capture a SHA-256 baseline per MCP server origin at first `tools/list` response and compare on every subsequent call. Per-tool `change_type` granularity (`tool_added`, `tool_removed`, `description_changed`, `schema_changed`). Drift events emitted via `sphyr_net` `cat: "tool-drift"`. Enforcement per key via `key_flags.tool_drift_mode`: `LOG` (default — emit and continue) or `BLOCK` (emit and raise `SphyrDriftError`). |
| **OUT OF SCOPE** | MCP `sampling/createMessage` hijacking | The gateway proxies HTTP; it does not inspect MCP protocol-layer method routing. |

### Transport Security

`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` is enforced on two delivery paths:

- **Worker API** — set on every response by `securityHeadersMiddleware` (see `src/lib/security-headers.ts`)
- **Static sites** — if you serve a static site (for example the console) from Cloudflare Pages, set the same header in that project's `_headers` file; this repository does not set it for you

Both paths use the same value and opt the deployment into HSTS preload lists.

### Browser Hardening

The global security headers middleware also sets:

- `Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` — disables sensitive browser APIs
- `X-Frame-Options: DENY` — prevents clickjacking via iframe embedding
- `X-Content-Type-Options: nosniff` — prevents MIME-type sniffing
- `Referrer-Policy: no-referrer` — suppresses the `Referer` header entirely on API responses (a JSON API never needs to send a referrer); route-specific surfaces such as a static site set their own policy
- `Content-Security-Policy: default-src 'none'` (default) — admin and legal routes use their own CSPs via header-presence check; the default blocks all resource loads

The admin and console single-page apps additionally set `Cross-Origin-Opener-Policy: same-origin` on their HTML responses (`src/admin-entry.ts` and the console proxy in `src/api-entry.ts`). This isolates the SPA's browsing context from any cross-origin opener — defense-in-depth for surfaces that render API keys and customer data. Both SPAs use redirect-based auth (no popup/`window.opener`), so `same-origin` is safe; `Cross-Origin-Embedder-Policy` is intentionally not set, to avoid breaking subresource loads.

### Admin Session IP Binding

Admin cookie sessions are stored as `{"ip": "<caller_ip>"}` JSON in KV and validated by `checkAdminSession()` in `src/lib/admin-auth.ts`. Requests where the stored IP does not match the current caller IP are rejected. Legacy sessions stored as the bare string `'valid'` are rejected — operators must re-authenticate after the v0.7.8 upgrade.

### Stripe Webhook Metadata Trust

Stripe customer–to–user links are established at checkout session creation (`src/routes/checkout.ts` for the admin path; `src/routes/console.ts` topup route for the console path) rather than at payment completion, so `users.stripe_id` is always set before any `payment_intent` event can arrive. All webhook handlers resolve the beneficiary user via a `stripe_id` → D1 lookup against the pre-created customer record; caller-supplied `metadata.user_id` is never used in the authorization path (per Stripe Webhooks Best Practices and OWASP ASVS V4.2.1 / CWE-345).

### Stripe Webhook client_reference_id Verification

`client_reference_id` on `checkout.session.completed` events is D1-verified before being trusted: `resolveUserId` performs a `SELECT id FROM users WHERE id = ? AND status NOT IN ('scrubbed', 'banned')` before any credit is applied or the value flows into audit logs. This closes a log-poisoning vector that would otherwise allow a compromised Stripe webhook secret to inject arbitrary user IDs into `stripe_events`. Users with `status = 'paused'` still receive credits (the purchase is honored; API access remains suspended until an admin lifts the hold).

### Anti-Automation on Auth Endpoints

All auth endpoints including logout are rate-limited per-IP, fail-closed (OWASP ASVS V11.1.4):

- Console and admin logout endpoints: 20 requests/minute per IP, fail-closed — prevents credential-invalidation flooding and session-probe attacks.

### Stripe-Signature Header Bounds

The `Stripe-Signature` header is bounded before any parsing to prevent O(n) DoS from crafted mega-headers (OWASP ASVS V4.2.1):

- Stripe-Signature header bounded to 1 KB total; max 10 `v1=` signatures parsed (OWASP ASVS V4.2.1)

### Cloud Metadata SSRF Coverage (OWASP API7:2023)

The gateway blocks SSRF access to cloud instance metadata services at two layers (defense-in-depth):

1. **IP-level block** (`src/lib/dns.ts` `PRIVATE_IPV4_CIDRS`): The link-local `169.254.0.0/16` range covers AWS, GCP, and Azure IMDS; `100.100.100.200/32` covers Alibaba Cloud IMDS.
2. **Hostname-level block** (`src/mcp/gateway/constants.ts` `SSRF_HOSTNAME_RE` and `src/lib/webhooks.ts`): Named IMDS hostnames are matched before DNS resolution using the canonical list in `CLOUD_METADATA_HOSTNAMES` (`src/lib/constants.ts`):

| Cloud Provider | Blocked hostname / IP |
| :------------- | :----------------------------------- |
| AWS (IP) | `169.254.169.254` (link-local range) |
| AWS (hostname) | `metadata.aws.com`, `metadata.aws.amazon.com` |
| GCP (IP) | `169.254.169.254` (link-local range) |
| GCP (hostname) | `metadata.google.internal` |
| Azure (IP) | `169.254.169.254` (link-local range) |
| OCI | `metadata.oracle.com` |
| Equinix Metal | `metadata.packet.net` |
| Alibaba Cloud | `100.100.100.200` |

Both `SSRF_HOSTNAME_RE` (gateway proxy) and `isWebhookUrlSafe` (webhook delivery) import from `CLOUD_METADATA_HOSTNAMES`, ensuring the block list cannot drift between the two enforcement points.

### OAuth State Origin Binding

Per RFC 6749 §10.12 (OAuth 2.0 Threat Model) and OAuth 2.0 Security BCP §4.7, the OAuth `state` parameter is bound to the originating user agent via a double-submit cookie. An attacker who captures a `(state, code)` pair cannot replay it against a victim's browser without also possessing the victim's HttpOnly CSRF cookie — defeating login-CSRF (session fixation).

- **Cookie:** `sphyr_oauth_csrf`, HttpOnly, Secure, SameSite=Lax, Path=/v1/console/auth, Max-Age=600.
- **Storage:** OAuth state is stored in KV as `${nonce}:${routingFlag}`. The nonce is bound to the cookie; the routing flag (`1`, `cli:<port>`, `device:<code>`) carries the post-auth redirect target through GitHub.
- **Validation:** The callback handler reads the cookie nonce, then reads and **deletes** the KV record (single-use enforcement is unconditional — state is consumed on first encounter regardless of validation outcome). It compares the cookie nonce to the stored nonce in constant time via `constantTimeEqual`.
- **Cookie hygiene:** The CSRF cookie is cleared (`Max-Age=0`) on every callback exit path — success, mismatch, missing-state, GitHub upstream failure, and rate-limit redirects — so it cannot survive past the single use.
- **Failure modes:**
  - Missing cookie → `400 INVALID_STATE` (no KV side-effect, request shape is invalid).
  - Mismatched nonce → `400 INVALID_STATE` + `console/auth.csrf_mismatch` log event for forensics.

Implementation: `consoleRouter.get('/auth/github')` and `/auth/callback` in `src/routes/console.ts`. Test coverage: `tests/routes/oauth-state-binding.test.ts`.


## Severity Tiers

| Tier         | Examples                                                                                                              |
| :----------- | :-------------------------------------------------------------------------------------------------------------------- |
| **Critical** | Authentication bypass, cryptographic key exposure, remote code execution, honeytoken bypass, SSRF protection defeat   |
| **High**     | Admin endpoint unauthorized access, credit balance manipulation, session hijacking, persistent XSS in admin dashboard |
| **Medium**   | Rate limit bypass, information disclosure (non-PII), denial of service against a single key or user                   |
| **Low**      | Missing security headers, verbose error messages, minor configuration weaknesses with no direct exploit path          |

Critical and High issues are patched on an accelerated timeline. Medium and Low are addressed in the normal release cycle.

---

## Scope

This policy covers the Sphyr Agent Guard gateway codebase, including:

- The Cloudflare Worker runtime (`src/`)
- Client SDKs (`sdk/`)
- Admin dashboard and API endpoints
- Database schema and migrations

**Out of scope:**

- Vulnerabilities in upstream dependencies (Cloudflare Workers, Stripe) — report those to the respective vendors directly
- Testing your own deployment (pen testing a gateway you operate is always permitted)
- Credential stuffing, brute-force attacks against live systems, DoS/DDoS, or social engineering — these are not in scope for responsible disclosure and will not receive acknowledgment

---

## Bug Bounty

Sphyr Agent Guard does not currently offer a paid bug bounty program. Valid reporters will receive public credit (with permission) in the relevant changelog entry and our sincere thanks.

---

## Coordinated Disclosure

We follow coordinated disclosure. Please allow reasonable time for a fix before any public disclosure — typically the resolution timeline communicated after triage.

If a reporter publishes details before a fix is available without prior agreement:

- We will not take legal action against good-faith security researchers
- We will note in the changelog that the issue was publicly disclosed prior to resolution
- We will not credit that disclosure in the changelog

We commit to not pursuing legal action against researchers who act in good faith, avoid accessing user data beyond what is needed to demonstrate the vulnerability, and refrain from degrading service availability.

---

## Audit History

Reviews done so far. "AI-assisted" means an AI model reviewed the code against the listed standard and a person checked and fixed each finding; these are not third-party certifications.

| Date | Scope | Method | Outcome |
| :--- | :---- | :----- | :------ |
| 2026-12-10 | Whole public tree before publication: receipt verification, console authorization, SSRF address ranges, documentation claims | AI-assisted adversarial review | Fixed before release: `/v1/verify-denial` now verifies only against the gateway's published key; the platform-wide error view is operator-only; more reserved IPv6 spellings and TEST-NET-1 are blocked |
| 2026-06-26 | Error reporting and observability (error store, alerting, console views, retention) | AI-assisted threat model (STRIDE, OWASP ASVS L1/L2) | All identified threats mitigated or accepted with a documented reason |
| 2026-06-19 | HMAC key rotation (versioned keyring, re-key tooling) | AI-assisted threat model (STRIDE, OWASP ASVS) | All identified threats mitigated or accepted with a documented reason |
| 2026-06-11 | Destination visibility in Trace (backend and console) | AI-assisted threat model (STRIDE, OWASP ASVS L1/L2) | All identified threats mitigated or accepted with a documented reason |
| 2026-05-31 | Three-tier rate limiting | AI-assisted threat model (STRIDE) | All identified threats mitigated or accepted with a documented reason |
| 2026-05-18 | Supply chain (install scripts disabled in CI, SBOMs, adversarial test corpus) | AI-assisted threat model (STRIDE) | All identified threats closed |
| 2026-05-14 – 05-15 | Gateway, database, cryptography, CLI/SDK, console, OAuth | AI-assisted code review (OWASP ASVS v4.0, OAuth 2.0 BCP, OWASP API Top 10) | Findings fixed before the first release |
| 2026-04 | Gateway pipeline, authentication, rate limiting, replay prevention, CSRF | Manual penetration test | Findings fixed before the first release |
