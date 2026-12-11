# Sphyr Agent Guard

**Sphyr** is building infrastructure for autonomous agents. Agent Guard is the first product — a security gateway that sits between your agents and the APIs they call. Every request it refuses gets a signed receipt that can be checked offline. Outbound requests can also be signed (RFC 9421) when a signing key is configured. Per-key rate limits and spend caps are enforced at the gateway.

This repository contains the gateway (Cloudflare Workers), the TypeScript and Python SDKs, and the customer console. Billing code is excluded.

> **Project status (December 2026): working beta, built by one person.** Licensed FSL-1.1-ALv2: source-available, not open source. The hosted service is not accepting signups. You can run the gateway on your own machine with the [local quickstart](./docs/GETTING-STARTED.md), or [deploy it to your own Cloudflare account](./docs/DEPLOYMENT.md). Want it hosted for you instead? [Join the waitlist](https://github.com/Sphyr/agent-guard/issues/new?template=hosted-interest.yml). A candid review of what holds up and what doesn't is in [Project status and self-review](#project-status-and-self-review).

---

## The Problem

An autonomous agent operates in an environment it cannot fully trust. It calls external APIs, processes third-party responses, and accumulates credentials across a session. Without a security layer at the network boundary, a single poisoned upstream response or compromised session token can result in:

- **Credential exfiltration** — secrets encoded in outbound request bodies
- **SSRF** — the agent reaching internal infrastructure it was never meant to access
- **Prompt injection** — malicious upstream content overwriting the agent's instructions
- **Budget attacks (EDoS)** — runaway API calls draining credits before a human can intervene

Agent Guard sits between your agent and the internet and is designed to stop these at the network boundary, before they reach your application. How well each defense holds up is assessed in the [self-review](#project-status-and-self-review).

---

## The Seat Belt Principle

Agent Guard is a **defense-in-depth layer**, not a silver bullet. A seat belt doesn't prevent a crash — it limits the damage when one happens.

Agent Guard is designed to **fail safe, fail closed where possible, and produce the telemetry needed for post-incident reconstruction.** It does not eliminate the need for secure agent design, secrets management, or organizational security policies. See [Trust Model](#trust-model--what-this-product-does-and-does-not-protect) for the explicit boundaries of what this product does and does not protect.

---

## Project status and self-review

Agent Guard shipped as a working beta: a 12-phase request pipeline on Cloudflare Workers (Durable Objects, D1, KV), TypeScript and Python SDKs that auto-instrument `fetch`, `axios`, `requests` and `httpx`, an MCP server and IDE integration, a customer console, and about 3,000 automated tests. In late 2026 I re-reviewed it with fresh eyes before deciding its future.

**What holds up**

- **Layered SSRF defense:** URL canonicalization (trailing dots, embedded credentials, malformed percent-encoding, non-ASCII paths), blocking of private, reserved and cloud-metadata addresses before and after DNS resolution, a destination port allowlist, and no redirect following.
- **Fail-closed defaults:** rate limits block when their backing store is unreachable, and the SDKs refuse to send traffic unguarded when the gateway is down.
- **Secret-safe audit logging:** PII masking, and redaction of high-entropy hostname labels and path segments before anything is stored.
- **Regression discipline:** each security fix carries a test that was verified to fail when the fix is reverted.

**Known limitations (found in the review, not yet fixed)**

- **DNS rebinding pin:** the gateway asks Cloudflare to pin each request to the pre-resolved IP, but Cloudflare only honors that option for hosts in your own zone, so for third-party APIs the pin is likely ignored. Private-address checks after resolution still apply.
- **The secret detector on outgoing requests is noisy, so it flags by default and blocks only when `ENTROPY_MODE=ENFORCE`.** On the project's scorecard ([docs/SCORECARD.md](./docs/SCORECARD.md): 201 legitimate and 36 attack cases) it wrongly blocked 75 of 201 legitimate requests when enforcing, and caught 9 of 16 exfiltration attempts. With the default, 0 of 201 legitimate requests were blocked and 0 of 16 exfiltration attempts were stopped; the destination allowlist is what stops exfiltration, together with registered secrets (next point).
- **For an exact block, register the secret:** an operator registers the values a key must never send (`admin_register_secret`). A request of that key, or of a key issued under it, that carries one as it is, hex, base64 or percent-encoded is refused with `REGISTERED_SECRET_BLOCKED`, whatever `ENTROPY_MODE` says. With the secrets of the scorecard's 16 exfiltration cases registered it refused 13 (the 3 misses split the value across parameters or dots) and blocked 0 of 201 legitimate requests. It only knows values someone registered.
- **The same secret detector on upstream responses follows `ENTROPY_MODE` too:** under a key's default `inbound_safety_mode` (`BLOCK`) a suspected secret in a response is logged and the response is returned; it is refused only with `ENTROPY_MODE=ENFORCE`. A key set to `QUARANTINE` still gets the response wrapped. The scorecard does not measure the response side.
- **One other secret scan still blocks by default:** the `sphyr-mcp` argument scan (blocks unless `SPHYR_ENTROPY_SCAN_MODE=LOG`). Expect false positives from it.
- **The prompt-injection detector is pattern-based:** it matches ordinary API text and misses paraphrased attacks. It blocks by default; set `inbound_safety_mode` to `REPORT` to stop blocking.
- **Python async:** `auto_instrument()` breaks `httpx.AsyncClient` requests.
- **Response handling:** responses come back as text inside a JSON envelope, which drops upstream headers and corrupts binary bodies, and responses larger than the scan limit are blocked rather than streamed.
- **Audit detail:** an outbound-secret block records the first 16 characters of the flagged value.
- **Self-hosting:** the local quickstart issues a key and starts the gateway with no hosted service (`npm run quickstart`, then `npm run dev`). On your own deployment the console, which issues keys, needs a GitHub OAuth app that you register.

**What I'd build next:** a small, self-hosted egress firewall for agents that keeps the parts above that hold up, and adds plain HTTP passthrough. Per-agent destination allowlists, per-key spend caps, a report-only secret scan and registered secrets (an exact block) on outgoing requests are built since the review.

---

## Quick Start

**Full quickstart:** [docs/QUICKSTART.md →](./docs/QUICKSTART.md)

### Install the SDK

Drop the SDK into your Python or Node.js backend — LangChain, LangGraph, AutoGen, CrewAI, or any agent runtime that makes outbound HTTP calls. The SDK handles HMAC signing, session auto-refresh, nonce management, degraded mode fallback, and safety signature verification automatically.

**TypeScript / Node.js:**

```bash
npm install @sphyr/sdk
```

```typescript
import { autoInstrument } from '@sphyr/sdk';

// Instrument once at process start — all fetch() calls are now signed
autoInstrument();

// Your agent code — no SDK changes needed:
const response = await fetch('https://api.example.com/data');
```

**Python:**

```bash
pip install sphyr-sdk
```

```python
import os
from sphyr_sdk import auto_instrument

# Instrument once at process start — all requests/httpx calls are now signed
auto_instrument(
    credential=os.environ["SPHYR_CREDENTIAL"],
)

# Your agent code — no SDK changes needed:
import requests
response = requests.get('https://api.example.com/data')
```

### Local agents in an IDE? Use the MCP proxy

If your agent runs inside Claude Desktop, Cursor, VS Code (Cline/Roo), Antigravity, Zed, or Windsurf, one command configures Sphyr as an MCP server in every detected client:

```bash
npx @sphyr/cli guard init
```

The CLI uses device authorization (RFC 8628) to issue a fresh credential, then writes the MCP server config for each IDE — invoking the `sphyr-mcp` binary which wraps your existing MCP servers and signs every outbound request with HMAC-SHA256. No copy-paste, no manual JSON editing. Restart your IDE to apply. See [Claude Desktop Integration](#claude-desktop-integration) for the manual config shape.

Generate a credential from [console.sphyr.io](https://console.sphyr.io). The single `SPHYR_CREDENTIAL` value is all that is required by the proxy and the SDK.

### Deployment

Deploy to your own Cloudflare account with one command, `npm run selfhost:deploy`; the walkthrough is [`docs/DEPLOYMENT.md`](./docs/DEPLOYMENT.md). Every setting and secret: [`docs/CONFIGURATION.md`](./docs/CONFIGURATION.md).

---

## Architecture

| Component         | Technology                 | Role                                                                                                                                                                              |
| :---------------- | :------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Gateway**       | Cloudflare Workers         | Stateless edge execution; also the admin Worker (no dashboard UI)                                                                                                                 |
| **Identity**      | Cloudflare D1 + HMAC       | Per-customer HMAC credential in D1 (`console_keys`); key revocation via `compromised_keys` / `paused_keys` (honeytoken path)                                                      |
| **State**         | Cloudflare D1 (SQLite)     | Forensic logs, active rules & admin ledger                                                                                                                                        |
| **Session Guard** | Cloudflare Durable Objects | `SessionGuardDO` handles rate limiting and replay-cache for the api-worker; `AdminGuardDO` is a separate Durable Object bound to the admin-worker                                 |
| **Caching**       | Cloudflare KV              | Session persistence                                                                                                                                                               |
| **Cron Jobs**     | GitHub Actions             | Scheduled hardening, ledger-reconciliation and shadow-token scans, dispatched through the admin Worker's `POST /admin/run-job` (the scheduler workflow is not in this repository) |

---

## Security Features

| Protection                        | What it blocks                                                                                                                                                                                                                                                                                                                 |
| :-------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Request Signing**               | Unsigned requests are rejected before DNS resolution or credit deduction. Every request is HMAC-signed and commits to the URL, method, body, and headers.                                                                                                                                                                      |
| **Replay Prevention**             | Each signature is single-use. Replayed requests are rejected within the clock-skew window.                                                                                                                                                                                                                                     |
| **Session IP Binding**            | Gateway sessions and admin cookies are bound to the caller's IP at issuance. Requests from a different IP are rejected.                                                                                                                                                                                                        |
| **SSRF & DNS Rebinding**          | Hostnames are pre-resolved via DNS-over-HTTPS, and private, reserved and cloud-metadata ranges are blocked before and after resolution. A connection pin to the resolved IP is requested, but is likely not honored for third-party hosts (see self-review).                                                                   |
| **Credential Exfiltration**       | Entropy scan of outgoing URLs, bodies, headers and the trace ID for Base64 and hex values and secrets split across fields; JWT payloads are inspected recursively. A hit is logged, and blocks only under `ENTROPY_MODE=ENFORCE`. Registered secrets are always refused (`REGISTERED_SECRET_BLOCKED`), raw, hex, base64 or percent-encoded. Upstream responses get the same scan with the same switch: a hit is logged, and blocks only under `ENTROPY_MODE=ENFORCE` while `inbound_safety_mode` is `BLOCK`. |
| **Prompt Injection**              | Response bodies are read up to a size limit and scanned for injection heuristics before they reach the agent context. Operators may choose blocking, reporting, or quarantine mode.                                                                                                                                            |
| **EDoS / Budget Attacks**         | A circuit breaker detects backend error spikes and auto-pauses runaway keys before they exhaust credits or infrastructure.                                                                                                                                                                                                     |
| **Global Kill-Switch**            | Admin-controlled pause instantly blocks all traffic except pre-configured whitelist domains — fail-close posture during active incidents.                                                                                                                                                                                      |
| **Safety Response Signing**       | Every `sphyr_net` response includes `safety_sig` — an HMAC over the safety object that agents can verify was produced by the gateway and not modified in transit.                                                                                                                                                              |
| **Header & Protocol Integrity**   | `https://` only. Zero redirects. Platform and proxy identification headers are stripped from forwarded requests.                                                                                                                                                                                                               |
| **Resource Limits**               | Hard request timeouts and configurable response body truncation prevent slow-drip and resource exhaustion attacks.                                                                                                                                                                                                             |
| **Security Headers**              | HSTS preload, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, restrictive CSP and Permissions-Policy on every response.                                                                                                                                                                                            |
| **Automatic Threat Intelligence** | Scheduled jobs purge PII, detect shadow session tokens, and build entropy allowlists automatically — no operator action required.                                                                                                                                                                                              |
| **Tool Schema Drift Detection**   | SDKs hash the `tools/list` response per MCP server origin at first contact and compare on every subsequent call. Unexpected changes raise `SphyrDriftError` in BLOCK mode or emit a Threats event in LOG mode.                                                                                                                 |

---

## Signed Denial Responses

When the gateway denies a `sphyr_net` request, it attaches a `denial_proof` to the error envelope. Integrators can verify that a block was issued by Sphyr and not tampered with in transit.

**denial_proof shape** (on blocked `sphyr_net` responses):

```json
{
  "denial_proof": {
    "payload": {
      "block_reason": "SSRF_BLOCKED",
      "kid": "k1",
      "request_id": "req_...",
      "session_id": "<salted session reference, 64 hex chars>",
      "timestamp": 1747958400
    },
    "sig": "<base64url, 86 chars>",
    "public_key": "<SPKI base64>",
    "key_url": "https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub"
  }
}
```

### Verifiability and wind-down

Every denial receipt issued by Sphyr is **self-contained**: it embeds the
Ed25519 public key that signed it (`denial_proof.public_key`) and a URL
pointing to the same key in a durable public archive
(`denial_proof.key_url`). This means:

- Verification requires no call to Sphyr — anyone with the receipt and a
  standard Ed25519 verifier can check the signature offline, including after
  any discontinuation of the Sphyr service.
- **Pin the key.** The embedded `public_key` only proves the receipt is
  internally consistent: anyone can make a receipt with their own keypair.
  To know a receipt came from a given gateway, verify it against that
  gateway's key, fetched once from its `/.well-known/sphyr-signing-key.json`
  or the archive, and pinned (the SDK helpers' `trustedPublicKey` /
  `trusted_public_key` option).

**Public key archive:** [`public-keys/` at tag `keys-v1`](https://github.com/Sphyr/agent-guard/tree/keys-v1/public-keys).

**SDK helpers for offline verification:**

- TypeScript: `verifyDenialProofLocally(proof, { trustedPublicKey })` (from `@sphyr/sdk`)
- Python: `verify_denial_proof_locally(proof, trusted_public_key=...)` (from `sphyr_sdk`)

**Backward compatibility:** receipts issued before keys were embedded do not have
`public_key`/`key_url` fields. SDK helpers return `MISSING_PUBLIC_KEY` for
these; verifiers should fall back to `POST /v1/verify-denial` on the
gateway that issued them.

**Verification endpoints:**

- `GET /.well-known/sphyr-signing-key.json` — returns the gateway's Ed25519 public key as a JWK-adjacent object `{ kid, alg, kty, crv, x }`. Cache for up to 1 hour (`Cache-Control: max-age=3600`).
- `POST /v1/verify-denial` — verifies a denial proof server-side against the key that gateway publishes for the proof's `kid`, never against a key the caller supplies. Send `payload` and `sig`; an optional `public_key` must equal the published key. Returns `{ valid: true, verified_at: "<ISO timestamp>" }` or `{ valid: false, error: "..." }`. Rate-limited to 10 requests per window per IP.

The Python SDK exposes `SphyrError.denial_proof` (`DenialProof` / `DenialProofPayload` types). Use `verify_denial_proof_locally(proof, trusted_public_key=...)` to verify offline against the gateway's pinned key.

---

## Integration Reference

| Tool             | Purpose                                                                         |
| :--------------- | :------------------------------------------------------------------------------ |
| `audit_sess`     | Session initiation — returns `sess_token`, `nonce`, and `rate_limit_remaining`. |
| `sphyr_net`      | Proxy an outbound HTTP request through the security gateway.                    |
| `agent_guard_up` | Heartbeat — verifies the global pause shield is not engaged.                    |
| `user_bal`       | Check credit balance before long tasks.                                         |
| `usage_summary`  | Returns telemetry on recent session activity (signed, single-use).              |

Every `sphyr_net` call requires an HMAC-SHA256 signature over a payload that starts with `sphyr-net-v2:` followed by eight length-prefixed fields (`nonce`, `ts`, `url`, `method`, `sha256(body)`, `sha256(canonical_headers)`, `cat`, `trace_id`); the exact formula is in [`docs/AGENT_INTEGRATION.md`](./docs/AGENT_INTEGRATION.md). Agents can autonomously discover all capabilities via `GET /mcp.json`.

For the full integration reference — signing protocol, HTTP adapter factories, preflight validation, IDE setup, and mock testing: **[docs/AGENT_INTEGRATION.md](docs/AGENT_INTEGRATION.md)**
For the complete API reference — all endpoints, error codes, response headers, and remediation actions: **[docs/API.md](docs/API.md)**

---

## Autonomous Remediation

When a `sphyr_net` call fails, the response includes a `remediation` field with an instruction written for the calling agent:

```json
{
  "error": "Machine-readable description of the failure.",
  "code": "ERROR_CODE",
  "remediation": {
    "action": "RESIGN",
    "description": "Agent-readable instruction for self-healing.",
    "parameters": { "retry_after_ms": 5000 }
  }
}
```

Always branch on `remediation.action` — never parse `description` programmatically. `parameters` is optional and only present when the action requires context (e.g., a delay or redirect URL). Non-self-healable errors omit `remediation` entirely.

**Handling flow:**

1. Check `isError` on the MCP response. If `true`, parse the JSON body and read `code`.
2. If `remediation` is present, branch on `remediation.action`.
3. If `remediation` is absent, the error is not self-healable. Surface `code` and `error` to your human operator.

> For the complete remediation action codes table and all error codes, see [docs/AGENT_INTEGRATION.md](docs/AGENT_INTEGRATION.md).

---

## Operational Status Reference

See **[docs/API.md](docs/API.md)** for the complete error code catalog with severity levels and admin actions. Quick reference for the most operationally significant codes:

| Error Code             | Level    | Meaning                                                                |
| :--------------------- | :------- | :--------------------------------------------------------------------- |
| `HONEYTOKEN`           | Critical | Agent contacted the decoy domain — key auto-revoked, confirmed breach. |
| `DB_OVERLOAD`          | Critical | EDoS circuit breaker tripped — key auto-paused, investigate D1 health. |
| `ENTROPY_BLOCKED`      | High     | High-entropy payload blocked (only with `ENTROPY_MODE=ENFORCE`).       |
| `REGISTERED_SECRET_BLOCKED` | High | Request carried a value registered as a secret for the key. Always enforced. |
| `SSRF_BLOCKED`         | High     | Target URL resolves to a private or reserved IP.                       |
| `SIG_INVALID`          | High     | HMAC signature verification failed or replayed.                        |
| `INSUFFICIENT_CREDITS` | Medium   | Credit balance is zero — top up to resume.                             |
| `RATE_LIMITED`         | Low      | Per-key RPS limit exceeded — backoff with `retry_after_ms`.            |

---

## Rate Limits

Agent Guard enforces independent per-agent, per-key, and per-IP rate-limit tiers. The three-tier system replaced the legacy 5 req/s per-IP ceiling in v0.27.0.

Rate-limit tiers and fleet sizing guidance: see [docs/CONFIGURATION.md §Rate Limits](./docs/CONFIGURATION.md#rate-limits).

---

## Credits & Spend Caps

Each request deducts credits from the key owner's balance. Billing code is not in this repository, so the hosted service's signup grant, pricing and top-ups do not apply to a self-hosted deployment, and the hosted service is not accepting signups. On a self-hosted deployment you set the balance yourself.

- **Blocked at zero:** a key whose owner has no credits gets `INSUFFICIENT_CREDITS`. Agents are never run into a surprise bill.
- **Per-key spend cap:** operators can set `spend_cap_credits` on a key through the console API (`PATCH /v1/console/keys/:keyId/flags`). A key over its cap gets `KEY_BUDGET_EXCEEDED`.
- **Hourly cap:** the gateway checks a per-key hourly cap (`HOURLY_BUDGET_EXCEEDED`), but nothing in this repository can set one yet, so it is never active.
- **Balance checks:** call `user_bal` before expensive sequences to confirm available funds.

---

## Automatic Security Responses

Three built-in behaviors fire without operator intervention:

| Trigger                     | Condition                                                                | Result                                                                                               |
| :-------------------------- | :----------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| **Honeytoken**              | Any request to the configured decoy domain                               | Key immediately suspended. Confirmed key exfiltration. Requires operator review — not self-healable. |
| **Entropy auto-pause**      | Repeated `ENTROPY_BLOCKED` violations (only with `ENTROPY_MODE=ENFORCE`) | Key suspended. Operator must resume after root cause is resolved.                                    |
| **HMAC failure auto-pause** | Repeated `SIG_INVALID` failures                                          | Key suspended. Verify signing secret and SDK version before requesting resume.                       |

### Dry Run / Audit Mode

Operators can place a key in audit mode to observe heuristic rule behavior without blocking agent traffic. Heuristic checks (header anomalies, IP mismatch, domain bans, entropy violations) produce `DRY_RUN_BLOCKED` log entries but allow requests through. Financial and auth checks (SSRF, honeytoken, credits, rate limits) are never bypassed. See [`docs/CONFIGURATION.md`](./docs/CONFIGURATION.md) for configuration details.

---

## Admin Worker

The admin Worker (`src/admin-entry.ts`) serves admin-only MCP tools at `/admin/mcp` (emergency stop and resume for a key or the whole system, paused-key list, stats, dry-run and response-limit settings) and `POST /admin/run-job`. The admin dashboard UI is not part of this repository, so use the tools directly (see [docs/API.md](./docs/API.md#6-mcp-tools-reference--admin-only)).

Scheduled jobs (weekly hardening, ledger reconciliation, shadow-token scan) are dispatched through the authenticated `POST /admin/run-job` endpoint; the scheduler is not included. The `scripts/migrate.ts` D1 migration runner handles schema changes with SHA-256 checksums, dry-run mode, and an interactive production confirmation gate.

> Operators: see [`docs/CONFIGURATION.md`](./docs/CONFIGURATION.md) for environment variables and configuration reference.

---

## Trust Surface Contracts

The public trust surfaces are machine-consumable contracts. Contract evolution rules are
defined in [`docs/engineering/machine-contract-policy.md`](./docs/engineering/machine-contract-policy.md).

### `/.well-known/sphyr-config`

Use this endpoint for capability and version discovery.

```bash
curl -sS https://api.sphyr.io/.well-known/sphyr-config | jq .
```

Expected fields include `schema_version`, `gateway_version`, `supported_sdk_versions`,
`rate_limit_defaults`, `supported_remediation_actions`, and `status_endpoint_url`.

### `/v1/status`

Use this endpoint for machine-readable platform health.

```bash
curl -sS https://api.sphyr.io/v1/status | jq .
```

Consumers should treat `degraded` and stale timestamps as actionable state, not fatal parse errors.

### Changelog Feeds

Use RSS or JSON feed polling for release automation and breaking-change detection:

```bash
curl -sS https://sphyr.io/changelog/rss.xml
curl -sS https://sphyr.io/changelog/feed.json | jq '.items[0]'
```

`breaking_change` is authoritative release metadata and should drive upgrade gating logic.

---

## Privacy-by-Design & Known Limitations

### Privacy Controls

- **PII Scrubbing:** All logs pass through a `scrubPii` filter that redacts emails, IPv4 addresses, and secret URL parameters (tokens, codes, keys) before database insertion.
- **Destination Visibility:** Destination hostname and path are stored plaintext and are visible only to the account owner — never exposed through any Sphyr administrative interface or tooling. Query strings and request bodies are never stored. Full URL identifiers are stored as salted SHA-256 hashes (`sha256(value + LOG_SALT)`). Destination records are purged within 37 days. Optional privacy mode stops recording destinations and retroactively removes any stored plaintext. **`LOG_SALT` must never change after launch** — doing so orphans all existing hashes.
- **Configurable Retention:** Raw diagnostic rationale is purged after 30 days; full log rows are deleted after 180 days, covering the standard 120-day credit card dispute window.
- **Data Deletion:** A `scrubUser` endpoint provides permanent deletion of user metadata while retaining the minimal records required for financial auditing.

### Trust Model — What This Product Does and Does Not Protect

Agent Guard is a transport-layer security gateway. It enforces boundaries at the network level. It does not protect against:

- **Low-entropy fragmented exfiltration** — The entropy scanner catches within-request fragmentation. It cannot prevent exfiltration spread across multiple sessions, encoded in very short fragments, or obfuscated at the semantic layer (dictionary-word substitution, steganographic encoding).
- **Application-level exploits** — Agent Guard does not protect upstream APIs from Prompt Injection, SQL Injection, or XSS initiated by the agent.
- **Pre-encrypted payloads** — The service cannot decrypt or inspect intentionally obfuscated payloads designed to appear as low-entropy text.
- **Third-party dependency outages** — Core gateway availability depends on Cloudflare Workers and Cloudflare KV/D1. The fail-open billing logic is a business continuity feature, not an uptime guarantee.
- **Operator misconfiguration** — Security bypasses resulting from overly permissive configurations (e.g., whitelisting a malicious domain) are the operator's responsibility.
- **Shared infrastructure NAT ambiguity** — Session IP binding provides meaningful protection on dedicated infrastructure. It does not provide cryptographic identity guarantees when agents share a NAT gateway (AWS Lambda, GitHub Actions, Vercel Functions, and similar serverless platforms). In those environments, the HMAC secret is the primary identity control. Treat `sess_token` and `nonce` as credentials of equivalent security weight — both are required to produce a valid signature.
- **Cross-request semantic assembly** — The cross-request fragment buffer catches injection patterns split across adjacent responses. It does not cover payloads fragmented across non-adjacent requests, split via HTTP Range headers, or reconstituted via multi-turn LLM context assembly. Treat any multi-chunk assembly of third-party content as potentially adversarial.
- **Injection pattern Unicode evasion** — The inbound safety scanner normalizes response bodies with NFKC Unicode normalization before pattern matching. Lookalike Cyrillic and Greek characters that survive NFKC (e.g., Cyrillic 'х' U+0445 vs. ASCII 'x' U+0078) can be used to spell injection trigger words without matching pattern anchors. Novel roleplay framing and injections spread across multiple sequential tool calls are also not detected.

---

## Release History

See [CHANGELOG.md](./CHANGELOG.md) for detailed security patch notes and version history.

---

## License

Sphyr Agent Guard uses a dual-licensing model to protect the core gateway while ensuring frictionless adoption for developers integrating our tools. This software is **source-available**, not open source under the OSI definition.

| Path                                | License                           | Rationale                                                                                              |
| :---------------------------------- | :-------------------------------- | :----------------------------------------------------------------------------------------------------- |
| `src/` (all files)                  | **[FSL-1.1-ALv2](./LICENSE)**     | Core gateway logic — protects against competing commercial SaaS. Converts to Apache 2.0 on 2028-04-01. |
| `schema.sql`                        | **[FSL-1.1-ALv2](./LICENSE)**     | Database schema integral to the core gateway.                                                          |
| `wrangler.api.toml`                 | **[FSL-1.1-ALv2](./LICENSE)**     | Deployment config tied to the core gateway.                                                            |
| `packages/cli/`                     | **[MIT](./packages/cli/LICENSE)** | STDIO-to-HTTP bridge — users must embed this freely.                                                   |
| `sdk/` (TypeScript and Python SDKs) | **[MIT](./sdk/LICENSE)**          | Client libraries — embeddable without concern.                                                         |

See [LICENSE](./LICENSE) for the complete Functional Source License terms.

---

## Disclaimer

Sphyr Agent Guard is provided **"as is," without warranty of any kind**, express or implied, including but not limited to warranties of merchantability, fitness for a particular purpose, or non-infringement.

**This software has not undergone independent third-party security auditing.** It was developed with AI assistance and has not been formally reviewed by a licensed security professional. It may contain vulnerabilities, design flaws, or implementation errors unknown to the authors.

**This is not a compliance solution.** Agent Guard does not make your application GDPR, HIPAA, PCI-DSS, or SOC 2 compliant. Regulatory compliance requires legal assessment beyond what any software library can provide.

**Defense in depth required.** Agent Guard is a single layer in a security architecture. It is not a substitute for secure agent design, secrets management, network-level controls, or organizational security policies.

In no event shall the authors be liable for damages arising from the use of this software, including data breaches, financial loss, regulatory fines, or agent misbehavior. **The authors' total aggregate liability shall not exceed the fees paid in the 30 days preceding the claim.** Always conduct your own security review before deploying to production environments with access to sensitive systems or data.

---

## Documentation Index

| Document                                                                                     | Description                                                                                  |
| :------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------- |
| [docs/AGENT_INTEGRATION.md](./docs/AGENT_INTEGRATION.md)                                     | Complete integration reference — all error codes, tool schemas, and remediation action table |
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)                                               | System architecture, component diagram, and data flow                                        |
| [docs/TESTING.md](./docs/TESTING.md)                                                         | Test strategy, framework setup, coverage requirements, and CI integration                    |
| [docs/SECRETS_DETECTION.md](./docs/SECRETS_DETECTION.md)                                     | Entropy and steganography detection internals                                                |
| [docs/PERFORMANCE.md](./docs/PERFORMANCE.md)                                                 | Performance characteristics and benchmarks                                                   |
| [docs/engineering/machine-contract-policy.md](./docs/engineering/machine-contract-policy.md) | Trust surface contract evolution policy                                                      |
| [docs/CONFIGURATION.md](./docs/CONFIGURATION.md)                                             | Environment variables, secrets configuration, and deployment reference                       |
| [CONTRIBUTING.md](./CONTRIBUTING.md)                                                         | Contribution guidelines, DCO sign-off, and PR process                                        |
| [CHANGELOG.md](./CHANGELOG.md)                                                               | Security patch notes and version history                                                     |

---

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines on submitting pull requests, the Developer Certificate of Origin requirement, coding standards, and the review process. AI coding agents should read [AGENTS.md](./AGENTS.md) instead — it covers architecture invariants, canonical helpers, and agent-specific guidance.

---

## Claude Desktop Integration

If you prefer to configure the MCP server manually rather than using `npx @sphyr/cli guard init`, add the following entry to your IDE's MCP configuration file.

**Node.js guard (recommended — wraps downstream servers, signs every request with HMAC automatically):**

```json
{
  "mcpServers": {
    "sphyr-mcp": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk@2.0.0-beta.3", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential",
        "SPHYR_DOWNSTREAM": "[{\"name\":\"your-server\",\"command\":\"...\",\"args\":[]}]"
      }
    }
  }
}
```

**Python agents:** there is no standalone Python MCP proxy. Guard a Python agent in-process instead — `pip install sphyr-sdk`, then call `auto_instrument()` at startup (see [Quick start](#quick-start) above). The Node.js guard is the only drop-in MCP-config option.

`SPHYR_CREDENTIAL` is required. The guard exits at startup if the variable is missing. Obtain your credential from [console.sphyr.io](https://console.sphyr.io).

**Claude Desktop** — add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "sphyr-mcp": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential"
      }
    }
  }
}
```

**Cursor** — add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "sphyr-mcp": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential"
      }
    }
  }
}
```

**VS Code (Cline / Roo extension)** — add to your workspace or user `settings.json` under `cline.mcpServers`:

```json
{
  "mcpServers": {
    "sphyr-mcp": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential"
      }
    }
  }
}
```

**Zed** — add to `~/.config/zed/settings.json` under `assistant.mcp_servers`:

```json
{
  "sphyr-mcp": {
    "command": "npx",
    "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
    "env": {
      "SPHYR_CREDENTIAL": "your-credential"
    }
  }
}
```

**Windsurf** — add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "sphyr-mcp": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential"
      }
    }
  }
}
```

Restart your IDE after editing the config file.

**Headless environments (SSH, Docker, CI):** `sphyr guard init` uses device authorization (RFC 8628) by default — no browser on the local machine is required. The CLI prints a short authorization code and a URL. Open the URL on any device, log in with GitHub, enter the code, and click **Authorize**. The CLI writes your IDE configs automatically.
