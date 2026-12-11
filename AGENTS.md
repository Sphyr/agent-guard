# Sphyr Agent Guard — Agent & Developer Guidance

This file provides orientation for AI coding agents and human contributors working on this codebase.

## What This Project Is

Sphyr is building infrastructure for autonomous agents. Agent Guard is the first product — an MCP-compliant security gateway running on Cloudflare Workers (Hono + D1 + KV) that enforces cryptographic, financial, and behavioral boundaries on outbound agent traffic.

## Architecture Invariants

**Do not change these without explicit operator approval:**

- **Serialized I/O in `sphyr_net`**: The critical path (HMAC -> replay -> policy -> billing -> proxy) is intentionally serialized. Each phase depends on invariants established by the previous one. See `docs/PERFORMANCE.md` for the rationale behind each ordering decision.
- **`LOG_SALT` is immutable after first deployment**: Changing it orphans all existing hashed data (URLs, IPs, domains). The salt integrity check in `src/lib/db/config.ts` (`verifySaltIntegrity`, line 19) will fatally error if it detects a change.
- **Fail-closed on crypto errors**: Any failure in HMAC verification, replay detection, KV access, or Durable Object access must reject the request. Never fall through to "allow" on error.
- **Admin tools are never registered on the public MCP server**: `createPublicMcpServer` and `createAdminMcpServer` in `src/mcp/server.ts` are separate by design. Admin tool schemas must not be discoverable by unprivileged callers.
- **Credits use integer microcents**: All financial values in D1 are stored as integers scaled by `CREDIT_SCALE` (200) defined in `src/lib/constants.ts`. Conversion between human-readable credits and microcents happens only at the DB boundary via `toMicro()` and `fromMicro()` in `src/lib/db/credits.ts`. Never store or compute with floating-point credit values in D1.

## Key Files

| File                                        | Purpose                                                                                                                                                |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/mcp/tools/sphyr_net.ts`                | Primary security gateway — most complex file                                                                                                           |
| `src/mcp/tools/admin_suite.ts`              | Thin orchestrator for admin MCP tools — implementations split into `src/mcp/tools/admin/` (keys.ts, monitoring.ts, triage.ts, emergency.ts, shared.ts) |
| `src/lib/crypto.ts`                         | All cryptographic operations (Web Crypto API only)                                                                                                     |
| `src/lib/db/`                               | D1 data layer split into domain modules: config.ts, console-audit.ts, console-webhooks.ts, credit-purchases.ts, credits.ts, keys.ts, scrub.ts, statuses.ts, stripe.ts, suggested-allows.ts, suggested-bans.ts, users.ts |
| `src/lib/entropy.ts`                        | Exfiltration detection (Shannon entropy + JWT recursion)                                                                                               |
| `src/lib/dns.ts`                            | DNS-over-HTTPS resolution + SSRF prevention                                                                                                            |
| `schema.sql`                                | D1 database schema (25 tables)                                                                                                                         |
| `scripts/migrate.ts`                        | D1 migration runner — SHA-256 checksums, dry-run, production confirmation gate                                                                         |
| `wrangler.api.toml`                         | Cloudflare Workers config and secrets list for the API worker                                                                                          |
| `src/admin-entry.ts`                        | Admin worker: `/admin/run-job` dispatches the scheduled jobs (no Cloudflare cron triggers)                                                                                 |

## Trust Contract Consumption

Machine trust surface guidance is binding in
`docs/engineering/machine-contract-policy.md`.

When consuming trust endpoints (`/.well-known/sphyr-config`, `/v1/status`,
`/changelog/rss.xml`, `/changelog/feed.json`):

- Parse `schema_version` first and reject only unsupported major versions.
- Ignore unknown fields (forward compatibility); do not fail closed on additive fields.
- Treat `degraded` or stale markers as explicit non-happy-path state and trigger fallback behavior.
- Use `breaking_change` metadata from feeds as the canonical signal for upgrade gating.

## Testing

- Tests use `@cloudflare/vitest-pool-workers` — they run in a real Workers runtime, not Node.js.
- Each test must be hermetic: seed its own data, mock its own fetches, clean up KV state via `clearKvForKey()`.
- `fetchMock` interceptors must be drained between tests to prevent cascade failures.
- Property-based tests (fast-check) are used for entropy scanning edge cases.

Run tests: `npm test`
Run typecheck: `npm run typecheck`

## Security Conventions

- All hashing uses `crypto.subtle` (hardware-accelerated). No polyfills, no `node:crypto`.
- HMAC verification uses `crypto.subtle.verify()` for constant-time comparison. Never compare hex strings directly.
- PII is scrubbed before logging via `lib/pii.ts`. Log fields use salted hashes for aggregation.
- Headers are canonicalized with byte-length-prefixed encoding to prevent injection collisions.

## Canonical Helpers

Use these helpers exclusively — do not inline equivalent logic elsewhere:

| Helper                                      | Module                        | Contract                                                                                                                                                                                                                                                                           |
| ------------------------------------------- | ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `errorResponse(code, message, request_id?)` | `src/lib/errors.ts`           | **Only path** for HTTP error envelopes. Returns `{code, message, request_id, retryable, docs_url}`. Inline `{error: ...}` objects are banned; a grep gate enforces this.                                                                                                           |
| `getClientIp(c)`                            | `src/lib/client-ip.ts`        | **Only path** for caller IP extraction. Returns `string \| null` — never `'unknown'`. Callers must handle `null` explicitly (e.g., reject the request or treat as anonymous).                                                                                                      |
| `securityHeadersMiddleware`                 | `src/lib/security-headers.ts` | Global Hono middleware. Sets HSTS, Permissions-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and a default CSP on every response. Route-specific CSP overrides are honored via header-presence check — set your CSP before this middleware writes the default. |
| `runColdStartChecks(c, format)`             | `src/api-entry.ts`            | Single source of truth for cold-start gating on both `/mcp` and `/admin/mcp`. Runs `validateRequiredConfig()` and `verifySaltIntegrity()`. Do not duplicate cold-start logic in new routes.                                                                                        |
| `checkAdminSession(stored, ip)`             | `src/lib/admin-auth.ts`       | Admin cookie validator with IP binding. Expects stored value as `{"ip": "<ip>"}` JSON; rejects legacy bare `'valid'` strings.                                                                                                                                                      |
| `CLOUD_METADATA_HOSTNAMES`                  | `src/lib/constants.ts`        | Canonical list of cloud IMDS hostnames blocked by both `SSRF_HOSTNAME_RE` (gateway proxy) and `isWebhookUrlSafe` (webhooks). Add a new cloud provider here; update the corresponding regex in `src/mcp/gateway/constants.ts` `SSRF_HOSTNAME_RE`. |
| `scrubPii`                                  | `src/lib/pii.ts`              | UUID redaction runs BEFORE IPv6 redaction — prevents IPv6 regex from corrupting UUID hex sequences. Do not reorder the redaction steps. |

## What Not to Do

- Do not add `node:` imports — this runs on Cloudflare Workers (V8 isolates), not Node.js.
- Do not parallelize the HMAC -> replay -> rate-limit sequence in `sphyr_net`. The ordering is load-bearing.
- Do not add a new module-level `CryptoKey` cache entry for per-request values (e.g. per-session nonces). The existing module-level cache in `crypto.ts` is intentional for stable secrets (`HMAC_SECRET`, `HMAC_SECRET_PREV`) but must not be extended to values that are unique per request or session.
- Do not store secrets in `wrangler.api.toml` or any other Wrangler config, or commit `.dev.vars`. Use `wrangler secret put`. When adding new runtime secrets, manually add their type signatures to `src/env-runtime-secrets.d.ts` so the TypeScript compiler recognizes them (as `wrangler types` exclusively captures plain text configuration).
- **No bare `!` non-null assertions on regex matches or array indexes.** Use explicit null narrowing or early-return. Implicit reasoning chains rot when guards are later refactored.
