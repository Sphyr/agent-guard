
# Sphyr Agent Guard — System Architecture

This document describes the top-level architecture of Sphyr Agent Guard: the surface split across Cloudflare Workers, the 12-phase gateway pipeline, the Durable Object topology, and the signed denial-response system.

For gateway pipeline latency budget and I/O ordering rationale, see [docs/PERFORMANCE.md](./PERFORMANCE.md).
For deployment and secrets management, see [docs/CONFIGURATION.md](./CONFIGURATION.md).

---

## Surface Split

The system is three Cloudflare surfaces. This repository contains the API Worker's Wrangler config, the console SPA, and the admin Worker's code. The admin Worker's Wrangler config and dashboard UI are not included.

| Surface      | Config file                          | Entry point          | Production domain                  |
| ------------ | ------------------------------------ | -------------------- | ---------------------------------- |
| API Worker   | `wrangler.api.toml`                  | `src/api-entry.ts`   | `api.sphyr.io`, `console.sphyr.io` |
| Admin Worker | not in this repository               | `src/admin-entry.ts` | `admin.sphyr.io`                   |
| Console SPA  | none (`npm run deploy:console`, Pages) | `apps/console/`    | proxied via API Worker             |

**API Worker** (`agent-guard-api`) handles all agent traffic: MCP tool calls (`/mcp`), session scrub, device authorization (`/v1/device_auth`), console API routes (`/v1/console`), and the public well-known endpoints. It owns the `SessionGuardDO` Durable Object class. The `console.sphyr.io` domain is routed to the API Worker — non-API requests to that domain are proxied to the Cloudflare Pages deployment, while `/v1/console/*` API calls are served directly by the Worker.

**Admin Worker** (`agent-guard-admin`) serves an admin dashboard bundle (not in this repository) and exposes `/admin/*` REST routes, the `/admin/mcp` admin MCP endpoint, `/admin/run-job` cron dispatch, and `/api/admin/*` Hono RPC routes. It owns the `AdminGuardDO` Durable Object class and references `SessionGuardDO` from the API Worker via a cross-script binding.

**Console SPA** (`sphyr-console`) is deployed as a Cloudflare Pages project (`npm run deploy:console`). It serves as the static asset backend; the API Worker proxies non-API requests from `console.sphyr.io` to the Pages URL. End users do not access the Pages project directly — all traffic routes through the API Worker.

The two Workers share the same D1 database and KV namespace in each environment. The split prevents admin tooling from being co-located with agent-facing MCP endpoints — admin tool schemas must not be discoverable by unprivileged callers.

---

## Component Diagram

```mermaid
graph TD
    Agent["AI Agent\n(MCP client)"] -->|HMAC-signed tool call| ApiWorker["API Worker\nHono + MCP server"]
    ApiWorker -->|session lookup| KV["KV Namespace\n(SESSIONS)"]
    ApiWorker -->|credit deduct,\naudit log| D1["D1 Database\n(agent_guard_db)"]
    ApiWorker -->|replay cache,\nrate limit| SessionGuardDO["SessionGuardDO\n(Durable Object)"]
    ApiWorker -->|honeytoken revocation\n(compromised_keys / paused_keys suspension)| D1
    ApiWorker -->|DNS resolution| DoH["DNS-over-HTTPS\n(Cloudflare 1.1.1.1)"]
    ApiWorker -->|forward proxied request| Upstream["Upstream API\n(agent's target)"]
    AdminWorker["Admin Worker\nHono"] -->|user management,\nforensics, config| D1
    AdminWorker -->|brute-force guard| AdminGuardDO["AdminGuardDO\n(Durable Object)"]
    AdminWorker -->|rate limit queries| SessionGuardDO
    ConsoleSPA["Console SPA\nCloudflare Pages"] -->|proxied via API Worker| ApiWorker
```

---

## Data Flow: Agent Request

A complete `sphyr_net` tool call follows this path:

1. **Agent** sends a signed MCP tool call to `api.sphyr.io/mcp`. The request includes a session token, HMAC-SHA256 signature, timestamp, and the target URL.
2. **API Worker** receives the request and builds a `GatewayContext`. It looks up the session token in **KV** (sub-millisecond edge read) to retrieve the session nonce and key metadata.
3. The request enters the **12-phase gateway pipeline** (described below). Each phase can short-circuit with an error or pass control to the next phase.
4. During the pipeline:
   - **SessionGuardDO** is called for replay detection (`claim()`) and per-key rate limiting (both in phase 02 and phase 04, concurrently where possible).
   - **D1** is read for the HMAC secret on cache miss (phase 02; isolate-cached after first hit per `key_id`), pause state (phase 05), banned domains (phase 06), and credit balance (phase 10).
   - **D1** is written in the honeytoken phase to mark the key compromised (`compromised_keys`) and immediately suspend it (`paused_keys`) — there is no external key-management API.
5. If all phases pass, the request is **forward-proxied** to the upstream API (phase 11).
6. The upstream response is scanned for injection patterns and high-entropy secrets (phase 12), then returned to the agent. Injection findings follow the key's `inbound_safety_mode` (default `BLOCK`). A suspected secret blocks only when the key is in `BLOCK` and the gateway runs with `ENTROPY_MODE=ENFORCE`; otherwise it is logged as `DRY_RUN_BLOCKED` (rationale `inbound_safety_monitor:exfil`) and the response is returned. `QUARANTINE` wraps the response for either finding.
7. Two **Analytics Engine** datasets receive outcome counters (`gateway_outcomes`) and per-phase latency data (`pipeline_latency`) for observability.

---

## 12-Phase Gateway Pipeline

The pipeline is implemented in `src/mcp/gateway/phases/` and orchestrated by `src/mcp/gateway/pipeline.ts`. Each phase function returns `null` to continue or a `McpToolResult` to short-circuit. The ordering is security-critical and must not be changed without a security review. See `docs/PERFORMANCE.md` for the full rationale behind each ordering decision.

The table below lists phases in **execution order** as defined by the `PHASES` array in `pipeline.ts`. Note that `09-honeytoken.ts` executes before `08-dns-pinning.ts` at runtime — file-name numbering reflects historical ordering; the array in `pipeline.ts` is authoritative.

| Execution | File                   | Phase Name                           | What It Does                                                                                                                                                                                                                                                                                                                                                                             |
| --------- | ---------------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 01        | `01-timestamp.ts`      | Clock-skew check                     | Rejects requests with a timestamp outside ±300 seconds of the server clock. Fast-fails before any crypto work.                                                                                                                                                                                                                                                                           |
| 02 | `02-hmac.ts` | HMAC verification + replay detection | Verifies the HMAC-SHA256 signature using the per-key secret (isolate cache hit ~0.1ms; D1 miss ~60ms on first request per `key_id`) and the session nonce from KV. Calls `SessionGuardDO.claim()` concurrently to detect and reject replayed signatures. Uses a sentinel key when the session is null to prevent timing-oracle attacks. |
| 03        | `03-session-checks.ts` | Session checks                       | Validates IP binding (must match the IP that created the session), rejects non-ASCII or null-byte header keys/values, detects case-colliding header keys, verifies session index coherence in KV, and handles HMAC failure logging with auto-pause on repeated failures.                                                                                                                 |
| 04        | `04-rate-limit.ts`     | Three-tier RPS check                 | Enforces per-agent (~10 req/s), per-key (~100 req/s), and per-IP (~300 req/s) rate limits using `SessionGuardDO` shards. Hardcoded constants — not configurable via env. Positioned after HMAC to prevent unauthenticated counter-poisoning, and before D1 pause checks to prevent authenticated abusers from forcing D1 reads at scale.                                               |
| 05        | `05-pause-checks.ts`   | Global + per-key pause               | Checks global maintenance pause and per-key suspension. Pre-fetches `entropy_allowlist` and `honeytoken_domain` from system config (KV-cached) for use by phases 07 and 08, adding zero wall time on KV hits.                                                                                                                                                                            |
| 06        | `06-url-safety.ts`     | URL safety + SSRF pre-filter         | Parses the target URL, enforces HTTPS-only, rejects raw non-ASCII characters in the path or query (correctly percent-encoded UTF-8 passes) and percent-encoded control characters (`%00`, `%0D%0A`, `%7F`), checks against admin-reviewed banned domains (KV-cached), and rejects hostnames matching SSRF patterns (private ranges, loopback, `.internal`, `.local`).                                                                                                                                           |
| 07        | `07-entropy.ts`        | Shannon entropy scan                 | Scans the URL, request body, headers, and trace ID for high-entropy substrings (potential secret exfiltration). JWT tokens are excluded. Uses the `entropy_allowlist` pre-fetched by phase 05. Blocks only when the gateway variable `ENTROPY_MODE` is exactly `ENFORCE`; otherwise a hit is logged as `DRY_RUN_BLOCKED` and the request continues. In `ENFORCE` mode it auto-pauses the key after 3 violations in 60 seconds.                                                                                                                                     |
| 08        | `09-honeytoken.ts`     | Canary domain detection              | Checks whether the target hostname matches the configured `honeytoken_domain`. On a match: records the key in `compromised_keys`, pauses the key in D1, dispatches a security alert webhook, and returns `HONEYTOKEN`. Runs before DNS resolution because canary domains are intentionally non-resolvable (NXDOMAIN).                                                                        |
| 09        | `08-dns-pinning.ts`    | DNS-over-HTTPS pinning               | Resolves the hostname to an IP via Cloudflare DoH (1.1.1.1). Rejects private/reserved IPs. The resolved IP is used directly for the outbound TCP connection, preventing DNS rebinding attacks. Runs after honeytoken detection so canary domains (intentionally NXDOMAIN) are rejected before DNS resolution is attempted.                                                               |
| 10        | `10-credits.ts`        | Credit deduction                     | Handles preflight-only exits (no charge). Enforces the per-key spend cap (atomic D1 check-and-deduct). For a child key the charge covers the key and every ancestor in one conditional statement (all or nothing; an ancestor's cap that refuses is named in the record), and refunds reverse it on the same rows. The same check also reads an hourly cap, but nothing sets one yet, so it never fires. Deducts credits from the owner-level balance. Includes a DO-backed circuit breaker (`SessionGuardDO.checkAndIncrementCircuitBreaker` — trips at 5 DB failures, auto-pauses key at 10) and a fail-safe ceiling (5 free passes per user per hour during DB outages). |
| 11        | `11-proxy.ts`          | Forward proxy                        | Strips hop-by-hop and dangerous headers (including `CF-*`) and forwards the request to the original URL with a 15-second timeout. The resolved IP is passed as `cf.resolveOverride`, which Cloudflare honours only for hosts in the Worker's own zone, so it is not a DNS pin; Cloudflare's fetch refuses private IPs. Blocks all 3xx redirects to prevent post-check SSRF via redirect chains.                                                                                                                                      |
| 12        | `12-response.ts`       | Response safety + final log          | Streams the response body up to `max_response_bytes` (default: configured per key). Scans for prompt injection patterns and high-entropy secrets using a cross-request fragment buffer (KV-stored tail of previous response). Injection follows `inbound_safety_mode`; a secret blocks only with `ENTROPY_MODE=ENFORCE` (otherwise logged as `DRY_RUN_BLOCKED`). Charges response-proportional credits. Signs safety metadata with the session nonce for agent-side verification. Terminal phase — always returns a result. |

---

## Durable Object Topology

### SessionGuardDO (`src/durable-objects/session-guard.ts`)

Owned by the API Worker. Sharded by key ID: each API key gets its own isolated DO instance via `idFromName(keyId)`. Uses SQLite-backed storage (declared via `new_sqlite_classes` in `wrangler.api.toml`). Consolidates three responsibilities:

- **Replay cache** — SQLite table `replay_cache(sig, expires_at)`. `claim(sig, ttlSec)` atomically inserts the signature and returns `false` if a live entry already exists. A 60-second alarm prunes expired rows.
- **Rate limiter** — SQLite table `rate_limit_counters(namespace, bucket, count, expires_at)`. Per-second RPS counters (`namespace='rps'`) and arbitrary-window counters (`namespace='w:{windowSec}'`) for the auto-pause violation tracker.
- **Circuit breaker** — SQLite table `circuit_breaker_counters(namespace, bucket, count, expires_at)` for tracking consecutive failure windows (used by the credits phase).
- **Fail-safe ceiling** — SQLite table `fail_safe_counters(bucket, count, expires_at)`. Physically separate from `circuit_breaker_counters` so a schema bug or wrong-namespace query cannot cross-contaminate two independent safety controls. Single-column PK (`bucket`) — no namespace discriminator, this table is dedicated to fail-safe only.

The DO input gate serializes all calls to the same instance, so no explicit transactions are needed for atomic counter operations.

The Admin Worker references `SessionGuardDO` via a cross-script binding (`script_name = "agent-guard-api"`) for rate-limiting admin verification endpoints.

### AdminGuardDO (`src/durable-objects/admin-guard.ts`)

Owned by the Admin Worker. Uses SQLite-backed DO key-value storage (`this.ctx.storage.get/put`) for per-IP and global brute-force counters on admin authentication. Declared via `new_sqlite_classes` in the admin Worker's Wrangler config. When both Workers are deployed, the API Worker references `AdminGuardDO` via a cross-script binding (`script_name = "agent-guard-admin"`) so that its admin routes share the same DO-based rate limiting. The public `wrangler.api.toml` template leaves this binding out; without it, admin sign-in on the API Worker is refused.

### AuditLogDO (`src/durable-objects/audit-log.ts`)

Owned by the API Worker via the `AUDIT_LOG` binding (declared via `new_sqlite_classes = ["AuditLogDO"]` in `wrangler.api.toml`). Serializes hash-chain audit-log inserts via the DO input gate so that the `SELECT` of the previous row plus the `INSERT` of the new row are atomic, closing the TOCTOU race when computing each entry's `prev_hash`. This is the audit sink behind the `/v1/tool-log` SDK tool-call ingest endpoint.

---

## Signed Denial-Response System

When the gateway blocks a request after session establishment (pipeline execution position 03 or later), it attaches a cryptographically signed `denial_proof` to the MCP error response. This allows agents and auditors to verify that a block decision came from the gateway and was not tampered with in transit.

### How It Works

1. **Key generation** — An Ed25519 keypair is generated once via `scripts/generate-signing-keypair.ts`. The private key is stored as the `DENIAL_SIGNING_KEY` secret; the public key's JWK `x` field is stored as the `DENIAL_PUBLIC_KEY_X` environment variable.

2. **Signing** — In `src/mcp/gateway/pipeline.ts`, `attachDenialProof()` is called for every error exit at pipeline phase index ≥ 2. It signs a `DenialPayload` object (defined in `src/lib/crypto.ts`) containing:
   - `block_reason` — the MCP error code (e.g., `RATE_LIMITED`)
   - `kid` — key identifier (`k1`; bumped on rotation)
   - `request_id` — the gateway request UUID
   - `session_id` — a salted reference to the session: `SHA-256("sess_token:" + token + ":" + LOG_SALT)`, the same value as `request_logs.sess_token_hash`. It is not the session token, which is a bearer credential; a receipt can be handed to anyone. Receipts issued before 2026-12-09 carry the raw token in this field. The signed form is the same 5 keys, so both kinds verify.
   - `timestamp` — Unix epoch seconds

   The payload is serialized with sorted keys (canonical JSON) and signed with `crypto.subtle.sign` (Ed25519 / PKCS8). The result is attached to the error JSON as `denial_proof: { payload, sig, public_key?, key_url? }`. `public_key` is the SPKI base64 form of the Ed25519 public key (when `DENIAL_PUBLIC_KEY_SPKI` env var is set); `key_url` points to the same key in the durable archive at `github.com/Sphyr/agent-guard/public-keys` (when `DENIAL_KEY_URL` is set). Both are optional — receipts in fail-open environments (env vars absent) carry only `payload` and `sig` and remain verifiable via the well-known endpoint.

3. **Public key endpoint** — `GET /.well-known/sphyr-signing-key.json` serves the Ed25519 public key in JWK-adjacent format (`{ kid, alg, kty, crv, x }`). Agents can fetch this once and cache it (1-hour `Cache-Control`).

4. **Verification endpoint** — `POST /v1/verify-denial` accepts `{ payload, sig, public_key? }` and verifies the signature only against the key this deployment publishes for the payload's `kid` (`DENIAL_PUBLIC_KEY_SPKI`). It never verifies against a key the caller supplies: an optional `public_key` must equal the published key, otherwise the proof is rejected, and an unknown `kid` is rejected. So `valid: true` means this deployment signed the proof. A receipt's embedded `public_key` proves only that the receipt is internally consistent; offline verifiers must pin the deployment's key (the SDK helpers' `trustedPublicKey` / `trusted_public_key`). Rate-limited to 10 requests per IP per window via `SessionGuardDO`. Signing fails open — if `DENIAL_SIGNING_KEY` is missing or malformed, the block decision stands and the proof is omitted.

### Cancellation records

Every path that stops a key goes through `cancelKey()` in `src/lib/cancellation.ts`: `emergency_stop`, the console revoke, the honeytoken phase, the auto-pauses of phases 03 and 07 (`autoPauseOnRepeatedViolation`), the circuit breaker in phase 10 and the shadow-session cron. `cancelKey()` writes the pause first (`pauseKey`, unchanged), then signs a cancellation record: the key, every key issued under it (`loadDescendants`, `key_flags.parent_key_id`, depth 8), the time, the action and the path. Same Ed25519 key and canonical form as action records. The record is stored in `key_cancellations` (migration 0054) under its id, `sha256:` + the SHA-256 of the signed bytes, and the pause row points at it (`paused_keys.cancellation_id`). Signing fails open: no key or an error means no record, never a missing pause.

Phase 05 reads that pointer only when it refuses (the key's own pause, or the paused ancestor's), so the request path of an active key gains no lookup. The id goes into the error body and the signed record (`cancellation_id`); the handshake (`audit_sess`) puts it in its `KEY_PAUSED` or revoked-ancestor `AUTH_FAILED` body. A resume clears the pause row's status, so later records point at nothing; the cancellation itself is never deleted. `admin_get_cancellations` reads it back.

---

## Directory Structure

| Path                   | Purpose                                                                                                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/api-entry.ts`     | API Worker entry — Hono app, MCP transport, well-known routes                                                                                                             |
| `src/admin-entry.ts`   | Admin Worker entry — admin Hono app, SPA fallback, cron dispatch                                                                                                          |
| `src/mcp/gateway/`     | 12-phase pipeline: `pipeline.ts`, `phases/`, `context.ts`, `log.ts`, `block.ts`, `refund.ts`, `utils.ts`, `constants.ts`                                                  |
| `src/mcp/tools/`       | MCP tool handlers: `sphyr_net.ts`, `admin_suite.ts`, `agent_guard_up.ts`, `audit_sess.ts`, `emergency_stop.ts`, `usage_summary.ts`, `user_bal.ts`, `shared.ts`, `admin/` |
| `src/mcp/server.ts`    | `createPublicMcpServer` and `createAdminMcpServer` (kept separate by design)                                                                                              |
| `src/durable-objects/` | `session-guard.ts` (API worker), `admin-guard.ts` (admin worker), `audit-log.ts` (API worker)                                                                             |
| `src/lib/`             | Shared utilities: `crypto.ts`, `dns.ts`, `entropy.ts`, `rate-limit.ts`, `db/`                                                                                             |
| `src/routes/`          | REST route handlers: webhook, checkout, console OAuth, device-auth, legal, scrub, admin/\*                                                                                |
| `src/jobs/`            | Scheduled and admin-triggered job handlers: `hardening.ts` (weekly hardening, shadow token scan), FIFO reconciler, idempotency prune, credit expiry warning, notification consumer, privacy scrub, HMAC rekey |
| `apps/console/`        | Customer-facing console SPA (React, deployed to Cloudflare Pages as `sphyr-console`, proxied via API Worker)                                                              |
| `schema.sql`           | D1 database schema                                                                                                                                                        |
| `wrangler.api.toml`    | API Worker bindings, secrets list, production environment                                                                                                                 |
| `scripts/`             | Migration runner, keypair generator, and other operator scripts                                                                                                           |
| `sdk/python/`          | Python SDK (`sphyr_sdk`): `SphyrClient`, `AsyncSphyrClient`, auto-instrumentation (`auto_instrument()`), tool schema drift detection (`_tool_drift.py`)            |
| `sdk/ts/`              | TypeScript SDK (`@sphyr/sdk`): `SphyrClient`, auto-instrumentation, tool schema drift detection (`tool-drift.ts`), MCP server binary (`sphyr-mcp`)                        |

**SDK-side drift detection:** Tool schema drift detection runs entirely in the SDK — no gateway pipeline changes required. The SDK hashes `tools/list` responses per MCP server origin and compares on each call. Enforcement mode (`LOG`/`BLOCK`) is a per-key gateway flag (`key_flags.tool_drift_mode`) read from the `audit_sess` response at session start. See [docs/AGENT_INTEGRATION.md §8](./AGENT_INTEGRATION.md) for integration details.
