
# API Reference — Sphyr Agent Guard

This document is the endpoint index for the Agent Guard API. For full integration patterns, HMAC signing formulas, remediation action handling, and inbound safety signals, see [AGENT_INTEGRATION.md](./AGENT_INTEGRATION.md).

---

## Contents

1. [Base URL and Discovery](#1-base-url-and-discovery)
2. [Authentication](#2-authentication)
3. [Response Headers](#3-response-headers)
4. [MCP Endpoint](#4-mcp-endpoint)
5. [MCP Tools Reference — Public](#5-mcp-tools-reference--public)
   - [audit_sess](#audit_sess)
   - [sphyr_net](#sphyr_net)
   - [agent_guard_up](#agent_guard_up)
   - [user_bal](#user_bal)
   - [usage_summary](#usage_summary)
6. [MCP Tools Reference — Admin Only](#6-mcp-tools-reference--admin-only)
   - [emergency_stop](#emergency_stop)
   - [admin_list_paused](#admin_list_paused)
   - [admin_resume_key](#admin_resume_key)
   - [admin_set_dry_run](#admin_set_dry_run)
   - [admin_set_response_limit](#admin_set_response_limit)
   - [admin_set_key_lineage](#admin_set_key_lineage)
   - [admin_get_cancellations](#admin_get_cancellations)
   - [admin_register_secret](#admin_register_secret)
   - [admin_list_registered_secrets](#admin_list_registered_secrets)
   - [admin_delete_registered_secret](#admin_delete_registered_secret)
   - [admin_stats](#admin_stats)
   - [admin_get_customer_context](#admin_get_customer_context)
   - [admin_recommend_action](#admin_recommend_action)
   - [admin_reconcile_ledger](#admin_reconcile_ledger)
   - [admin_check_stale_events](#admin_check_stale_events)
   - [admin_update_entropy_allowlist](#admin_update_entropy_allowlist)
   - [admin_resolve_entropy_suggestion](#admin_resolve_entropy_suggestion)
7. [REST Endpoints — Public API Worker](#7-rest-endpoints--public-api-worker)
8. [REST Endpoints — Console API (`/v1/console`)](#8-rest-endpoints--console-api-v1console)
9. [REST Endpoints — Device Authorization (RFC 8628)](#9-rest-endpoints--device-authorization-rfc-8628)
10. [REST Endpoints — Admin Worker](#10-rest-endpoints--admin-worker)
11. [Error Codes](#11-error-codes)

---

## 1. Base URL and Discovery

The API runs on Cloudflare Workers. The base URL is environment-dependent.

### Machine-Readable Discovery

| Endpoint                                  | Auth | Description                                                                                                                        |
| :---------------------------------------- | :--- | :--------------------------------------------------------------------------------------------------------------------------------- |
| `GET /mcp.json`                           | None | Tool schema manifest — agents fetch this to self-configure without a prior session.                                                |
| `GET /.well-known/sphyr-config`           | None | Capability document: gateway version, SDK versions, rate limit defaults, remediation actions, status endpoint URL.                 |
| `GET /.well-known/sphyr-signing-key.json` | None | Ed25519 public key (JWK-adjacent shape: `{kid, alg, kty, crv, x}`) for offline denial-proof verification.                          |
| `GET /v1/pricing.json`                    | None | Machine-readable pricing: `per_request_usd`, free-tier details, top-up pack price. All values sourced from `src/lib/constants.ts`. |

### Health

| Endpoint      | Description                                                                                                                                     |
| :------------ | :---------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /health` | Returns `{"status":"ok"}`. No dependency checks.                                                                                                |
| `GET /ready`  | Checks D1 and KV reachability in parallel. HTTP 200 = all healthy; HTTP 503 = one or more dependencies down. Includes `{d1, kv}` status fields. |

---

## 2. Authentication

### Agent / SDK Authentication (MCP Tools)

Agents authenticate using a two-step handshake over the MCP endpoint:

1. Call `audit_sess` with a `credential` (the single `SPHYR_CREDENTIAL` value). On success, receive `sess_token` and `nonce`.
2. Include `sess_token` in all subsequent MCP tool calls. `sphyr_net` and `usage_summary` additionally require a per-request HMAC-SHA256 signature (`sig`).

Sessions last 30 minutes (configurable via `SESSION_TTL_SEC`; default 1800 seconds). Multiple agents may share one credential — each agent holds an independent session scoped by its `agent_id`. A new `audit_sess` call from the same `agent_id` evicts only that agent's previous session; other agents' sessions are unaffected.

See [AGENT_INTEGRATION.md §1–§2](./AGENT_INTEGRATION.md) for the HMAC signing formula.

### Console Authentication (REST Routes under `/v1/console`)

Console routes require a valid `console_session` cookie obtained after a GitHub OAuth flow. Sessions last 7 days and are stored in KV. See Section 8 for the OAuth flow endpoints.

### Admin Authentication (REST Routes and Admin MCP)

Admin-only endpoints (`/v1/checkout`, `/v1/users/:user_id`, `/admin/mcp`, `/admin/run-job`) require:

- `Authorization: Bearer <ADMIN_KEY_ID>` (scrub endpoint) **or** `X-Admin-Key: <ADMIN_KEY_ID>` (checkout, admin MCP, and run-job endpoints)
- The key must have at least 256 bits of entropy (32 bytes). Requests fail with `CONFIG_ERROR` at startup if the key is too short.
- Admin endpoints are additionally restricted by an IP allowlist (configurable via `ADMIN_ALLOWED_IPS`). An empty allowlist allows all IPs. `/admin/run-job` is exempt from the IP allowlist (GitHub Actions has dynamic IPs) but still requires the `X-Admin-Key` header.

The Admin SPA API at `/api/admin/*` uses bearer session tokens obtained after logging in via `POST /api/admin/login`.

### Rate Limits

| Surface                                     | Limit                    | Scope                                               |
| :------------------------------------------ | :----------------------- | :-------------------------------------------------- |
| `/mcp` endpoint                             | 300 requests/second      | Per connecting IP                                   |
| `/admin/mcp` endpoint                       | 10 requests/second       | Per connecting IP                                   |
| `audit_sess` tool                           | 500 requests/second      | Per connecting IP                                   |
| `/v1/status`                                | 10 requests per window   | Per connecting IP                                   |
| `/v1/verify-denial`                         | 10 requests per window   | Per connecting IP                                   |
| `/admin/run-job`                            | 10 requests/minute       | Per connecting IP                                   |
| `GET /v1/console/auth/github`               | 20 requests/minute       | Per connecting IP                                   |
| `POST /v1/console/keys`                     | 10 operations/hour       | Per user                                            |
| `DELETE /v1/console/keys/:keyId`            | 10 operations/hour       | Per user (shared bucket with keys create)           |
| `POST /v1/console/topup`                    | 5 requests/hour          | Per user                                            |
| `POST /v1/console/webhooks/:id/test`        | 10 requests/hour         | Per user                                            |
| `POST /v1/device_auth`                      | 10 requests/15 minutes   | Per connecting IP                                   |
| `POST /v1/device_auth/token`                | 1000 requests/15 minutes | Per connecting IP; 250/15 minutes per device code   |
| `GET /api/admin/forensics/audit-log/export` | 5 requests/minute        | Per connecting IP (fail-closed; OWASP ASVS V11.1.4) |
| `POST /v1/console/logout`                   | 20 requests/minute       | Per connecting IP (fail-closed; OWASP ASVS V11.1.4) |
| `POST /api/admin/logout`                    | 20 requests/minute       | Per connecting IP (fail-closed; OWASP ASVS V11.1.4) |

Per-key rate limits apply inside `sphyr_net` after authentication. The per-key and per-agent quota defaults are available from `GET /.well-known/sphyr-config` in the `rate_limit_defaults` object (`per_key_max_rps`, `per_agent_max_rps`, `ip_backstop_rps`).

---

## 3. Response Headers

All successful responses from `/mcp` include these headers after a `sphyr_net` call:

| Header                | Description                                                                                                                               |
| :-------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- |
| `X-Request-Id`        | Per-request UUID (pre-existing casing, kept for backward compatibility).                                                                  |
| `X-Request-ID`        | Same UUID as `X-Request-Id` (CONTRACT-01 canonical casing).                                                                               |
| `X-Credits-Remaining` | Account credit balance after the request (present when `sphyr_net` returns a gateway response).                                           |
| `X-Quota-Remaining`   | RPS budget remaining in the current window (present when `sphyr_net` returns a gateway response).                                         |
| `Server-Timing`       | Per-phase timing breakdown. Non-allowed outcomes (blocks, errors) are quantized to integer milliseconds to reduce timing-oracle fidelity. |

---

## 4. MCP Endpoint

```
POST /mcp
```

Stateless Streamable HTTP transport. Accepts JSON-RPC 2.0 requests per the MCP specification. Both single-response (JSON) and streaming (SSE) modes are supported. A new server instance is created per request.

**Rate limit:** 300 requests/second per IP. Excess requests receive HTTP 429 with JSON-RPC error code `-32029`.

**Cold-start checks:** On first request per isolate, the endpoint validates gateway configuration, LOG_SALT integrity, and `honeytoken_domain` presence. Any failure returns JSON-RPC error code `-32000` with the message `"Gateway configuration error. Contact operator."`.

### Admin MCP Endpoint

```
POST /admin/mcp
```

Admin tools only. Requires `X-Admin-Key: <ADMIN_KEY_ID>` header and passes the IP allowlist check. Uses the same Streamable HTTP transport. Admin tool schemas are not visible on `/mcp`; `list_tools` on the public endpoint never surfaces admin operations.

**Rate limit:** 10 requests/second per IP.

---

## 5. MCP Tools Reference — Public

All tools return a JSON-RPC response where the result content is a JSON string in `content[0].text`. Error responses include `isError: true`.

### `audit_sess`

Mandatory authentication handshake. Must be called at the start of every task sequence to obtain a session token.

**Input parameters:**

| Parameter      | Type      | Required | Description                                                                                 |
| :------------- | :-------- | :------- | :------------------------------------------------------------------------------------------ |
| `key_id`       | `string`  | Yes      | Key ID prefix from the credential (the part before the `.`). Max 64 characters.             |
| `agent_id`     | `string`  | Yes      | Stable identifier for this agent instance. Used to scope the session within a shared fleet. |
| `ts`           | `integer` | Yes      | Unix timestamp in seconds at the moment of signing.                                         |
| `client_nonce` | `string`  | Yes      | Unique random value per call (replay prevention).                                           |
| `sig`          | `string`  | Yes      | HMAC-SHA256 hex signature over `key_id:agent_id:ts:client_nonce` using the signing secret.  |

**Success response fields** (`content[0].text` parsed as JSON):

| Field                  | Type             | Description                                                                                                                                                                                                                           |
| :--------------------- | :--------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sess_token`           | `string` (UUID)  | Session token to pass to all subsequent tools.                                                                                                                                                                                        |
| `nonce`                | `string`         | Session nonce. Must be included in all `sphyr_net` HMAC signatures.                                                                                                                                                                   |
| `expires_in_sec`       | `number`         | Session TTL in seconds (default 1800 / 30 minutes).                                                                                                                                                                                   |
| `key_id`               | `string`         | Key ID associated with this session.                                                                                                                                                                                                  |
| `rate_limit_remaining` | `number \| null` | Remaining requests in the current rate-limit window.                                                                                                                                                                                  |
| `issued_at`            | `string`         | ISO 8601 timestamp of session issuance.                                                                                                                                                                                               |
| `balance`              | `number \| null` | Credit balance at session issuance.                                                                                                                                                                                                   |
| `expires_at`           | `string`         | ISO 8601 timestamp of session expiry.                                                                                                                                                                                                 |
| `agent_id`             | `string`         | Agent ID echoed from input.                                                                                                                                                                                                           |
| `tool_drift_mode`      | `"BLOCK"`        | Present **only** when the key's tool drift mode is non-default. Omitted when `"LOG"` (the default). SDKs cache this value to know whether to raise `SphyrDriftError` (`"BLOCK"`) or emit-and-continue (`"LOG"`) on tool schema drift. |

**Error codes:** `RATE_LIMITED`, `AUTH_FAILED`, `KEY_PAUSED`, `LINEAGE_CROSS_USER`, `GLOBAL_PAUSE`, `SESSION_CREATE_FAILED`.

---

### `sphyr_net`

Primary gateway tool. Route all external HTTPS requests through this tool.

**Input parameters:**

| Parameter    | Type            | Required | Constraints                                                                                                                                 |
| :----------- | :-------------- | :------- | :------------------------------------------------------------------------------------------------------------------------------------------ |
| `url`        | `string`        | Yes      | Target HTTPS URL. Must use `https://`. Max 2048 characters.                                                                                 |
| `mthd`       | `string`        | Yes      | HTTP method. One of: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`.                                                                       |
| `cat`        | `string`        | Yes      | Request category for telemetry (e.g. `"api-call"`, `"webhook"`). Alphanumeric, hyphens, underscores, dots, spaces. Max 64 characters.       |
| `sig`        | `string`        | Yes      | HMAC-SHA256 request integrity signature. Max 128 characters. See [AGENT_INTEGRATION.md §2](./AGENT_INTEGRATION.md) for the signing formula. |
| `ts`         | `integer`       | Yes      | Unix timestamp in seconds at the moment of signing. Rejected if more than ±300 seconds from server time.                                    |
| `sess_token` | `string` (UUID) | Yes      | Active session token from `audit_sess`.                                                                                                     |
| `body`       | `string`        | No       | Request body for POST/PUT/PATCH. Max 256 KB (262144 bytes).                                                                                 |
| `headers`    | `object`        | No       | Additional headers to forward. Keys and values each capped at 4096 characters. Max 50 entries.                                              |
| `trace_id`   | `string`        | No       | Operator correlation ID for cross-system tracing. Characters: `[a-zA-Z0-9\-_:.]`. Max 128 characters.                                       |
| `preflight`  | `boolean`       | No       | If `true`, validates all checks but skips the upstream fetch and credit deduction. Default `false`.                                         |

**Successful response fields** (content parsed as JSON):

| Field                     | Type             | Description                                                                         |
| :------------------------ | :--------------- | :---------------------------------------------------------------------------------- |
| `log_id`                  | `string`         | UUID for this request's audit log entry.                                            |
| `upstream_response_body`  | `string`         | Proxied response body.                                                              |
| `safety`                  | `object`         | Inbound safety signals. See [AGENT_INTEGRATION.md §6](./AGENT_INTEGRATION.md).      |
| `safety_sig`              | `string`         | HMAC of the `safety` object (keyed with session nonce).                             |
| `safety_salt`             | `string`         | Per-response random salt for `safety_sig` verification.                             |
| `safety_score_incomplete` | `boolean`        | `true` when the body exceeded the response limit and the safety scan was truncated. |
| `truncated`               | `boolean`        | Body was truncated to the response limit before being returned.                     |
| `credits_used`            | `number`         | Credits deducted for this request (0 if `fail_safe_active`).                        |
| `balance_after`           | `number \| null` | Account balance after deduction.                                                    |
| `rate_limit_remaining`    | `number`         | RPS budget remaining in the current window.                                         |
| `spend_limit_active`      | `boolean`        | `true` when a per-key spend cap is configured.                                      |
| `fail_safe_active`        | `boolean`        | Present and `true` when the EDoS circuit breaker fired — request was not charged.   |

**Preflight response fields** (when `preflight: true`):

| Field            | Type             | Description                                           |
| :--------------- | :--------------- | :---------------------------------------------------- |
| `status`         | `"PREFLIGHT_OK"` | Indicates all checks passed.                          |
| `simulated_cost` | `number`         | Credit cost that would be deducted on a live request. |

**Error codes:** `SESS_INVALID`, `SESS_IP_MISMATCH`, `SIG_INVALID`, `SIG_EXPIRED`, `RATE_LIMITED`, `GLOBAL_PAUSE`, `SSRF_BLOCKED`, `INVALID_URL`, `HTTPS_REQUIRED`, `DOMAIN_BANNED`, `DESTINATION_NOT_ALLOWED`, `DNS_FAILED`, `HONEYTOKEN`, `DB_OVERLOAD`, `FETCH_ERROR`, `REDIRECT_BLOCKED`, `INSUFFICIENT_CREDITS`, `HEADER_COLLISION`, `HEADER_INVALID`, `REGISTERED_SECRET_BLOCKED`, `ENTROPY_BLOCKED`, `KEY_BUDGET_EXCEEDED`, `FAIL_SAFE_EXHAUSTED`, `HOURLY_BUDGET_EXCEEDED`, `INBOUND_SAFETY_BLOCKED`.

**Gateway pipeline phases** (in order): timestamp validation → HMAC verification → session checks → rate limiting → pause checks → URL safety → registered secrets, then entropy scanning → honeytoken detection → DNS check → credit deduction → upstream proxy → response and inbound safety.

---

### `agent_guard_up`

High-speed heartbeat. Confirms the Security Gateway is reachable and the session is valid.

**Input parameters:**

| Parameter    | Type            | Required | Description                             |
| :----------- | :-------------- | :------- | :-------------------------------------- |
| `sess_token` | `string` (UUID) | Yes      | Active session token from `audit_sess`. |

**Success response fields** (content parsed as JSON):

| Field                | Type                     | Description                                                                                            |
| :------------------- | :----------------------- | :----------------------------------------------------------------------------------------------------- |
| `status`             | `"ACTIVE" \| "DEGRADED"` | `DEGRADED` when a global pause is active.                                                              |
| `version`            | `string`                 | Running gateway version.                                                                               |
| `message`            | `string`                 | Human-readable status summary.                                                                         |
| `degraded_whitelist` | `string[] \| null`       | Allowed domains in degraded mode (`["api.openai.com","api.anthropic.com"]`). `null` when not degraded. |
| `timestamp`          | `string`                 | ISO 8601 timestamp.                                                                                    |

**Error codes:** `SESS_INVALID`, `SESS_IP_MISMATCH`, `KEY_PAUSED`.

---

### `user_bal`

Returns the current credit balance for the authenticated session.

**Input parameters:**

| Parameter    | Type            | Required | Description                             |
| :----------- | :-------------- | :------- | :-------------------------------------- |
| `sess_token` | `string` (UUID) | Yes      | Active session token from `audit_sess`. |

**Success response fields** (content parsed as JSON):

| Field                 | Type             | Description                                                |
| :-------------------- | :--------------- | :--------------------------------------------------------- |
| `user_id`             | `string`         | Authenticated user ID.                                     |
| `key_id`              | `string`         | API key ID for this session.                               |
| `balance`             | `number`         | Current credit balance in USD.                             |
| `currency`            | `"USD"`          | Always `"USD"`.                                            |
| `low_balance_warning` | `boolean`        | `true` when `balance < 1.00`.                              |
| `low_balance_hint`    | `string \| null` | Human-readable hint when balance is low; `null` otherwise. |

**Error codes:** `SESS_INVALID`, `SESS_IP_MISMATCH`, `KEY_PAUSED`, `GLOBAL_PAUSE`.

---

### `usage_summary`

Returns request counts by outcome and credit balance for the last 24 hours. Results are scoped to the caller's own account.

**Input parameters:**

| Parameter    | Type            | Required | Description                                                                                                                                                |
| :----------- | :-------------- | :------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sess_token` | `string` (UUID) | Yes      | Active session token from `audit_sess`.                                                                                                                    |
| `sig`        | `string`        | Yes      | HMAC-SHA256 of `"usage_summary:<sess_token>:<ts>"` signed with your per-key HMAC secret. Max 128 characters.                                               |
| `ts`         | `integer`       | Yes      | Unix timestamp in seconds at the moment of signing. Rejected if more than ±300 seconds from server time. Each signature is single-use (replay protection). |

**Success response fields** (content parsed as JSON):

| Field            | Type                     | Description                                                                                                   |
| :--------------- | :----------------------- | :------------------------------------------------------------------------------------------------------------ |
| `period`         | `"last_24h"`             | Always `"last_24h"`.                                                                                          |
| `total_requests` | `number`                 | Total requests logged in the last 24 hours.                                                                   |
| `success_count`  | `number`                 | Requests with outcome `ALLOWED`.                                                                              |
| `block_count`    | `number`                 | Requests with any non-`ALLOWED` outcome.                                                                      |
| `outcomes`       | `Record<string, number>` | Per-outcome counts (e.g. `ALLOWED`, `BLOCKED`, `QUOTA_EXCEEDED`). `DRY_RUN_BLOCKED` is folded into `ALLOWED`. |
| `credit_balance` | `number`                 | Current credit balance in USD.                                                                                |
| `currency`       | `"USD"`                  | Always `"USD"`.                                                                                               |

**Error codes:** `SESS_INVALID`, `SESS_IP_MISMATCH`, `SIG_INVALID`, `SIG_EXPIRED`, `SIG_PROCESSING_ERROR`, `KEY_PAUSED`.

---

## 6. MCP Tools Reference — Admin Only

All admin tools are registered on `/admin/mcp` only. They require a valid `X-Admin-Key` header and are never visible in `list_tools` on the public `/mcp` endpoint.

### `emergency_stop`

Instantly pauses a specific API key or the entire system.

**Input parameters:**

| Parameter       | Type                  | Required    | Description                                                                 |
| :-------------- | :-------------------- | :---------- | :-------------------------------------------------------------------------- |
| `target`        | `"key" \| "global"`   | Yes         | `"key"` acts on a single key; `"global"` acts on the entire system.         |
| `target_key_id` | `string`              | Conditional | The key ID to act on. Required when `target="key"`. Max 256 characters.     |
| `reason`        | `string`              | Yes         | Human-readable reason for audit trail. Max 1024 characters.                 |
| `action`        | `"pause" \| "resume"` | No          | Default `"pause"`. `"resume"` reinstates a previously paused key or system. |

**Response:** JSON with `status`, `message`, `timestamp`, and `reason`. Pausing a key also returns `cancellation`: the signed cancellation record (see [Cancellation records](#cancellation-records)), or `null` when the gateway has no signing key. Resuming a compromised key (honeytoken detection) is blocked and requires human review by an operator (the dashboard UI is not part of this repository).

---

### `admin_list_paused`

Lists all keys currently in a paused or compromised state.

**Input parameters:** None.

**Success response fields** (content parsed as JSON):

| Field              | Type     | Description                                                                              |
| :----------------- | :------- | :--------------------------------------------------------------------------------------- |
| `paused_keys`      | `array`  | Keys suspended via `emergency_stop`. Each entry has `key_id`, `reason`, `paused_at`.     |
| `compromised_keys` | `array`  | Keys flagged via honeytoken detection. Each entry has `key_id`, `status`, `detected_at`. |
| `totals`           | `object` | `{paused, compromised}` counts.                                                          |

---

### `admin_resume_key`

Resumes a key that was paused via `emergency_stop`. Removes the D1 pause record and clears stale rate-limit counters. Keys flagged in `compromised_keys` (honeytoken detections) are blocked and require human clearance by an operator.

**Input parameters:**

| Parameter       | Type     | Required | Description                                                            |
| :-------------- | :------- | :------- | :--------------------------------------------------------------------- |
| `target_key_id` | `string` | Yes      | The key ID to resume. Must exist in `paused_keys`. Max 256 characters. |

**Error codes:** `KEY_NOT_FOUND`, `COMPROMISED_KEY_BLOCKED`.

---

### `admin_set_dry_run`

Enables or disables audit (dry run) mode for a specific key. In dry run mode, heuristic security checks are logged as `DRY_RUN_BLOCKED` but requests are allowed through. Financial and auth checks (credits, rate limits, SSRF, honeytoken) are never bypassed. Changes take effect immediately via session bust — the agent does not need to re-authenticate.

**Input parameters:**

| Parameter       | Type      | Required | Description                                                                        |
| :-------------- | :-------- | :------- | :--------------------------------------------------------------------------------- |
| `target_key_id` | `string`  | Yes      | The key ID to configure. Max 256 characters.                                       |
| `enabled`       | `boolean` | Yes      | `true` to enable audit mode, `false` to disable it and restore normal enforcement. |

**Success response fields:** `{status, key_id_prefix, dry_run, sess_bust, message}`.

---

### `admin_set_response_limit`

Sets or clears the per-key response body size limit. Pass a value between 4096 (4 KB) and 524288 (512 KB) to override the default 64 KB limit, or `null` to reset to default. Changes take effect immediately via session bust.

**Input parameters:**

| Parameter            | Type              | Required | Description                                                                      |
| :------------------- | :---------------- | :------- | :------------------------------------------------------------------------------- |
| `target_key_id`      | `string`          | Yes      | The key ID to configure. Max 256 characters.                                     |
| `max_response_bytes` | `integer \| null` | Yes      | Response body limit in bytes (4096–524288), or `null` to reset to default 64 KB. |

**Success response fields:** `{status, key_id_prefix, max_response_bytes, sess_bust, message}`.

---

### `admin_set_key_lineage`

Issues a key under a parent key (a child key), and records its owner and the fingerprint of the card it was issued from. A child can only be narrower than every key above it.

Refused, with nothing written, when:

- the child's destination allowlist reaches a host that the parent or any key above it cannot (`CHILD_WIDER_THAN_PARENT`; a child with no allowlist under an ancestor that has one counts as wider);
- the key or the parent is not an active console key, the chain has a cycle, or the child would have more than 8 ancestors (`LINEAGE_INVALID`);
- the parent belongs to a different user than the key (`LINEAGE_CROSS_USER`, message: `Refused: key_id '<key>' and parent '<parent>' belong to different users. A key can only be issued under a key of the same user.`). Checked before anything else about the parent, and also when the same cross-user parent is already stored;
- the key already has a different parent (`LINEAGE_IMMUTABLE`; a parent is set once);
- `skill` is given for a key with no parent (`SKILL_ON_ROOT_KEY`, message: `Refused: key_id '<key>' has no parent. A skill label is only allowed on a child key: issue a child key for the skill under this key and label that one.`), or is not a valid label (`LINEAGE_INVALID`).

After the link:

- Each session the child starts is checked against its ancestors as they are then. A paused, revoked or unknown ancestor refuses the session. The child's allowlist is cut to what every ancestor still covers, so narrowing a parent narrows every key under it on its next session.
- Pausing a key refuses every request from every key under it, with a signed record whose `ancestor_key_id` names the paused key.
- `MONITOR` mode and dry run relax a child's allowlist only when every ancestor relaxes it too.
- A key without its own `owner` takes its nearest ancestor's. `owner` and `card_fingerprint` are copied into every record.
- **Shared budget.** Each request a child makes is charged to its own lifetime spend cap and to every ancestor's, all or nothing, in one database statement, so parallel requests cannot overspend a cap. A parent capped at 10 credits allows 10 requests in total across itself and every key under it. A key without a cap adds no limit, but keys above it still apply. An ancestor's used counter shows what its whole subtree spent. A request refused by an ancestor's cap gets `KEY_BUDGET_EXCEEDED` with a signed record whose `ancestor_key_id` names that ancestor; a refusal by the child's own cap names none. A refund (upstream error, blocked redirect, inbound block) is returned to every key that was charged. The hourly cap stays per key. Whether a chain is charged is fixed when the session starts: a cap set on an ancestor applies to the child from its next session.
- The child's live sessions are dropped, so the chain applies from its next session.
- **Skill label.** `skill` names the skill a child key runs (see [AGENT_INTEGRATION.md](./AGENT_INTEGRATION.md#per-skill-limits)). It grants nothing: the key's own allowlist, budget share and registered values are the skill's limits. It is copied into every record of the key and into a cancellation of the key. Only a child key may carry one: a root key holds the whole grant, so a label on it would name a boundary nothing enforces. A label found on a root key (written outside this tool) is never signed into a record.
- **One user per chain.** Every key in a chain belongs to the same user. A cross-user link already stored (written before this check, or outside this tool) is never followed: the child's next session is refused with `LINEAGE_CROSS_USER`, so no pause, budget, allowlist or registered value of the other user's key reaches it, and the other user's key is not listed in, paused by or charged through the parent's pause, revoke (including the console revoke response) or registered values.

Destination hosts are compared at the gateway, and spend caps are enforced per request across the chain. A card's other limits (budgets in card units, tool mode, denials) are checked when the child card is made, not at each session.

**Input parameters:**

| Parameter               | Type             | Required | Description                                                                                 |
| :---------------------- | :--------------- | :------- | :------------------------------------------------------------------------------------------ |
| `target_key_id`         | `string`         | Yes      | The key to configure (the child).                                                           |
| `parent_key_id`         | `string \| null` | Yes      | The parent key, or `null` to set only the owner and card of a root key.                     |
| `destination_allowlist` | `string[]`       | No       | The child's allowlist, set together with the link. Omit to keep the stored one.             |
| `owner`                 | `string \| null` | No       | Person or team responsible for the key (at most 200 characters). Omit to inherit.           |
| `card_fingerprint`      | `string \| null` | No       | `sha256:` and 64 lowercase hex digits; the fingerprint of the card the key was issued from. |
| `skill`                 | `string \| null` | No       | Skill this child key runs: 1 to 64 letters, digits or `.` `_` `:` `-`, starting with a letter or digit. Child keys only. `null` clears it. |

**Success response fields:** `{status: "KEY_LINEAGE_SET", key_id, parent_key_id, destination_allowlist, owner, inherited_owner, card_fingerprint, skill, sessions_dropped}`.

---

### `admin_get_cancellations`

Returns signed cancellation records (see [Cancellation records](#cancellation-records)). Pass exactly one parameter.

| Parameter         | Type     | Required    | Description                                                        |
| :---------------- | :------- | :---------- | :----------------------------------------------------------------- |
| `cancellation_id` | `string` | Conditional | The id a refusal carries (`sha256:` and 64 hex digits).            |
| `target_key_id`   | `string` | Conditional | A key: returns its newest 20 cancellations, newest first.          |

**Success response fields:** `{cancellations: [{cancellation_id, payload, sig, public_key?, key_url?}]}`. **Error codes:** `INVALID_PARAMS` (none or both given), `NOT_FOUND` (unknown id).

---

### `admin_register_secret`

Registers an exact value (an API key, a password, a private key) that a key, and every key issued under it, must never send out. Any later `sphyr_net` request of those keys that carries it is refused with `REGISTERED_SECRET_BLOCKED`, a `denial_proof` and a signed record.

- **Where:** the URL (host, path and query), every header, the body and `trace_id`.
- **Encodings found:** the value as it is; hex of its UTF-8 bytes in lower or upper case; base64 and base64url at any byte alignment, alone or inside a larger base64 value, padded or not; percent-encoding of any of these (each field holding `%` is also checked decoded).
- **Not found:** a value split across fields or parameters, double encodings (base64 of hex and similar), base32, JSON `\u` escapes, line-wrapped base64, a change of letter case, compression.
- **Always enforced.** `ENTROPY_MODE`, dry run and a `MONITOR` allowlist mode do not relax it, and there is no mode that does. A child key cannot remove or relax a value registered on a key above it.
- **The value is never stored, logged or returned.** The gateway keeps keyed, salted fingerprints of each encoded form (keyed with `LOG_SALT`). The refusal's log row has rule `registered_secret` and a rationale naming the value's id, the key it was registered on, the field and the encoding; it stores no destination host or path, trace ID or category.
- Live sessions of the key and of every key under it are dropped, so the value applies from the next request.
- A request to the honeytoken domain is left to the honeytoken check, which refuses it and flags the key.

Refused, with nothing written, when the value is shorter than 12 or longer than 4096 characters or starts or ends with whitespace, or the label contains the value or a part of it (`REGISTERED_SECRET_INVALID`); the key is not an active console key (`KEY_NOT_FOUND`); the key already holds 16 values (`REGISTERED_SECRET_LIMIT`); `LOG_SALT` is not set (`CONFIG_MISSING`).

**Input parameters:**

| Parameter       | Type     | Required | Description                                                             |
| :-------------- | :------- | :------- | :---------------------------------------------------------------------- |
| `target_key_id` | `string` | Yes      | The key the value is registered on.                                     |
| `label`         | `string` | Yes      | A name for the value (1 to 100 characters). Must not contain the value. |
| `value`         | `string` | Yes      | The exact value, 12 to 4096 characters. Accepted once, never returned.  |

**Success response fields:** `{status: "REGISTERED_SECRET_ADDED", id, key_id, label, length, encodings, keys_affected, sessions_dropped}`. `id` is `rs_` and 20 letters.

Self-hosted, without the admin endpoint: `scripts/secrets-local.mts` reads the value from standard input and prints the `INSERT` for `wrangler d1 execute --local` (see [CONFIGURATION.md](./CONFIGURATION.md#registered-secrets)).

---

### `admin_list_registered_secrets`

Lists the registered values that apply to a key: its own and every ancestor's. Never the values.

**Input parameters:** `target_key_id` (`string`, required).

**Success response fields:** `{key_id, registered_secrets: [{id, key_id, label, length, encodings, created_at, inherited}], total}`. `key_id` in each entry is the key the value was registered on.

---

### `admin_delete_registered_secret`

Deletes one value from the key it was registered on. Keys issued under it stop inheriting it. Live sessions of the key and of every key under it are dropped. An inherited value cannot be deleted through a child (`REGISTERED_SECRET_NOT_FOUND`).

**Input parameters:** `target_key_id` (`string`, required), `id` (`string`, required).

**Success response fields:** `{status: "REGISTERED_SECRET_DELETED", id, key_id, keys_affected, sessions_dropped}`.

---

### `admin_stats`

Returns a system-wide 24-hour summary: total requests, BLOCKED vs ALLOWED breakdown, dry-run-flagged count, and total credits consumed. Covers all keys and users — not scoped to a single caller.

**Input parameters:**

| Parameter | Type     | Required | Description                                                                     |
| :-------- | :------- | :------- | :------------------------------------------------------------------------------ |
| `product` | `string` | No       | Filter by product (e.g. `"gateway"`). Omit for all products. Max 32 characters. |

**Success response fields:** `{window, product?, total_requests, blocked, allowed, dry_run_flagged, blocked_pct, allowed_pct, total_credits}`.

---

### `admin_get_customer_context`

Returns a human-readable customer intelligence summary for a support investigation. Aggregates key status, paused/compromised state, credit balance, 24-hour burn rate, and recent block history with decoded rationale. Use as the first step before calling `admin_recommend_action`.

**Input parameters:**

| Parameter | Type     | Required    | Description                                                                                      |
| :-------- | :------- | :---------- | :----------------------------------------------------------------------------------------------- |
| `key_id`  | `string` | Conditional | Key ID to look up. At least one of `key_id` or `user_id` is required. Max 256 characters.        |
| `user_id` | `string` | Conditional | User/owner ID to look up. At least one of `key_id` or `user_id` is required. Max 256 characters. |

**Success response fields:** `{key_prefix, user_id_prefix, status, primary_blocker, credits_remaining, burn_rate_24h_credits, burn_rate_per_hour, requests_24h, non_allowed_24h, recent_violations, paused_reason, paused_at, compromised_since, _internal}`.

**Error codes:** `MISSING_IDENTIFIER`.

---

### `admin_recommend_action`

Analyzes the output of `admin_get_customer_context` and returns a specific, step-by-step remediation recommendation. Applies a severity-ordered rule engine across honeytoken, SSRF, entropy, IP mismatch, HMAC, credit, rate-limit, and global-pause violation patterns.

**Input parameters:**

| Parameter      | Type     | Required | Description                                                                                                                   |
| :------------- | :------- | :------- | :---------------------------------------------------------------------------------------------------------------------------- |
| `context_json` | `string` | Yes      | The full JSON text output from `admin_get_customer_context`. Do not modify — the `_internal` fields drive the decision logic. |

**Success response fields:** `{action, confidence, safe_to_resume, escalate, escalate_reason, message, steps, tool_to_call, key_prefix, user_id_prefix}`.

**Error codes:** `INVALID_CONTEXT`.

---

### `admin_reconcile_ledger`

Compares `credit_balances.balance` against the running sum of `credit_ledger` entries per user. Reports any users whose materialized balance has drifted from the ledger total by more than 0.0001 credits. Read-only — no auto-correction applied.

**Input parameters:** None.

---

### `admin_check_stale_events`

Queries `stripe_events` for rows that have been in `"pending"` status for more than 10 minutes. These indicate a potential crash between credit application and status update. Read-only — manual investigation required.

**Input parameters:** None.

---

### `admin_update_entropy_allowlist`

Replaces the runtime entropy allowlist. Token prefixes matching these patterns are skipped by the entropy scanner. Changes take effect within 300 seconds (KV cache TTL) or immediately via cache put.

**Input parameters:**

| Parameter  | Type       | Required | Description                                                                                                  |
| :--------- | :--------- | :------- | :----------------------------------------------------------------------------------------------------------- |
| `prefixes` | `string[]` | Yes      | Array of token prefix strings to allow through the entropy scanner. Max 200 entries, each max 64 characters. |

**Success response fields:** `{status, prefixes, count, message}`.

---

### `admin_resolve_entropy_suggestion`

Resolves a context-keyed entropy suggestion from the hash-blind auto-learn pipeline. Status-only by design: resolving a suggestion **never creates a rule** and never touches the prefix allowlist — to actually trust a context, author a per-key allow rule via the entropy-rules admin API (`PUT /api/admin/allowlists/entropy-rules/:key_id`). The suggestion must exist in `suggested_allows` with status `"pending"`.

**Input parameters:**

| Parameter     | Type     | Required | Description                                                              |
| :------------ | :------- | :------- | :----------------------------------------------------------------------- |
| `domain_hash` | `string` | Yes      | The salted destination hash from the suggestion (64-char lowercase hex). |
| `param_name`  | `string` | Yes      | The query param name from the suggestion. Max 128 characters.            |
| `resolution`  | `string` | Yes      | `approved` (handled — a rule was authored) or `dismissed` (false alarm). |

**Success response fields:** `{status, domain_hash, param_name, resolution, message}`.

**Error codes:** `SUGGESTION_NOT_FOUND`.

---

## 7. REST Endpoints — Public API Worker

### `GET /v1/status`

Returns live service status derived from the last 24 hours of telemetry. Cached for 60 seconds at the edge; stale-while-revalidate for 5 minutes.

**Auth:** None.

**Rate limit:** 10 requests per window per IP.

**Response shape:**

```json
{
  "schema_version": "1.0",
  "status": "operational",
  "source": "live",
  "data_as_of": "2026-05-06T12:00:00.000Z",
  "stale_as_of": null,
  "latency_p95_ms": 45.2,
  "uptime_24h_ratio": 0.9997,
  "history": [{ "timestamp": "2026-05-06T11:00:00.000Z", "p95_ms": 42.1 }]
}
```

| Field              | Description                                                                                                                              |
| :----------------- | :--------------------------------------------------------------------------------------------------------------------------------------- |
| `status`           | One of `"operational"`, `"degraded"`, `"outage"`. `"degraded"` when uptime < 99.5% or p95 latency > 600ms. `"outage"` when uptime < 95%. |
| `source`           | `"live"` (fresh query), `"cache"` (served from KV), or `"degraded-fallback"` (analytics unavailable), or `"not-configured"` (no analytics settings; latency and uptime are placeholders).                                    |
| `uptime_24h_ratio` | Fraction of allowed requests in the last 24 hours (0.0–1.0).                                                                             |
| `history`          | Up to 60 per-minute p95 latency data points for the last hour.                                                                           |

---

### `POST /v1/verify-denial`

Verifies an Ed25519 denial proof issued by this gateway when blocking a `sphyr_net` request. The server verifies only against the key it publishes for the payload's `kid` (`DENIAL_PUBLIC_KEY_SPKI`, the same key as `/.well-known/sphyr-signing-key.json`), never against a key the caller supplies, so `valid: true` means this gateway signed the proof. `public_key` is optional; if sent, it must equal the published key or the proof is rejected. A `kid` the gateway does not publish returns `{ valid: false, error: "Unknown key id." }`.

**Auth:** None.

**Rate limit:** 10 requests per window per IP.

**Request body:**

```json
{
  "payload": {
    "block_reason": "SSRF_BLOCKED",
    "kid": "k1",
    "request_id": "uuid",
    "session_id": "<64 hex chars: salted session reference>",
    "timestamp": 1746576000
  },
  "sig": "<base64 Ed25519 signature>",
  "public_key": "<optional: SPKI base64; must equal the published key>"
}
```

**denial_proof envelope fields** (returned in blocked `sphyr_net` responses):

| Field        | Type     | Required | Description                                                                                                                                                                                                                                                                       |
| :----------- | :------- | :------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `payload`    | `object` | Yes      | Canonical signing payload: `block_reason`, `kid`, `request_id`, `session_id`, `timestamp`. `session_id` is a salted SHA-256 reference to the session (the `sess_token_hash` the gateway logs), not the session token; receipts issued before 2026-12-09 carry the raw token there and still verify. |
| `sig`        | `string` | Yes      | Ed25519 signature over the canonical JSON payload (base64url, no padding).                                                                                                                                                                                                        |
| `public_key` | `string` | optional | SPKI base64 of the Ed25519 public key that signed this receipt. Embedded so receipts verify offline without contacting the Sphyr gateway. Same key as `DENIAL_PUBLIC_KEY_SPKI` (served from `/.well-known/sphyr-signing-key.json`), in SPKI rather than JWK encoding. |
| `key_url`    | `string` | optional | Public URL where the same key is durably archived (default: `https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub`). Provides an out-of-band trust anchor for higher-assurance verification.                                                             |

**Verifying via the SDK:** Use `verifyDenialProofLocally(proof, { trustedPublicKey })` (TypeScript) or `verify_denial_proof_locally(proof, trusted_public_key=...)` (Python) to verify offline. Always pass the gateway's pinned key: the embedded `public_key` and `key_url` are part of the receipt, so on their own they only prove the receipt is internally consistent, not who signed it. The helpers return `MISSING_PUBLIC_KEY` for older receipts that embed no key.

**record** (signed action record). A blocked `sphyr_net` response also carries `record`, next to `denial_proof`. A forwarded response carries one when the gateway sets `RECEIPTS_FOR_ALLOWED = "true"`. Same envelope (`payload`, `sig`, optional `public_key`, `key_url`) and same signing key as `denial_proof`. The signature covers the payload as JSON with its keys sorted; every field present is signed, so a later version can add fields and earlier records still verify.

| Payload field      | Type             | Description                                                                                          |
| :----------------- | :--------------- | :--------------------------------------------------------------------------------------------------- |
| `v`                | `number`         | Record format version (`3`; version-1 and version-2 records still verify).                           |
| `kid`              | `string`         | Signing key id.                                                                                      |
| `outcome`          | `string`         | `ALLOWED`, `DRY_RUN_BLOCKED` or `INBOUND_QUARANTINED` for a forwarded request; `REFUSED` otherwise.  |
| `rule`             | `string \| null` | Error code that refused the request; `null` when forwarded.                                          |
| `key_id`           | `string`         | The API key that made the request.                                                                   |
| `request_id`       | `string`         | Request id.                                                                                          |
| `ts`               | `number`         | Unix seconds.                                                                                        |
| `method`           | `string`         | HTTP method.                                                                                         |
| `url_hash`         | `string`         | Salted hash of the URL, the same value as the request log. The URL itself is never in a record.      |
| `upstream_status`  | `number \| null` | Upstream HTTP status; `null` when nothing was forwarded.                                             |
| `card_fingerprint` | `string \| null` | Fingerprint of the card the key was issued from (set with `admin_set_key_lineage`); `null` if none.  |
| `owner`            | `string \| null` | v2: person or team responsible for the key, its own or its nearest ancestor's; `null` if none.       |
| `ancestor_key_id`  | `string \| null` | v2: the ancestor key whose pause or spend cap refused the request; `null` otherwise.                 |
| `session_ref`      | `string`         | v3: salted reference to the session, the same value as `denial_proof.payload.session_id`.            |
| `seq`              | `number \| null` | v3: the record's place in its session, 1 for the first; `null` only if the gateway could not number it. |
| `scope`            | `string`         | v3: `all` when forwarded requests get records too, `refused` when only refusals do.                  |
| `cancellation_id`  | `string`         | Optional, v3: on a refusal caused by a paused or revoked key, or by a paused or revoked key above it, the id of that key's signed cancellation record. Absent on every other record. |
| `skill`            | `string`         | Optional, v3: the skill label of a child key (`admin_set_key_lineage`), on every record of that key, allowed or refused. Absent for a root key and for a key with no label. |

A record never carries the URL, bodies, header values or the session token. Verify with `verifyRecordLocally(record, { trustedPublicKey })` (TypeScript), passing the gateway's pinned key for the same reason as receipts; a record without `cancellation_id` or `skill` verifies exactly as before; `listKeyActivity(records, keyId)` lists everything one key did from its records alone (see `examples/local-quickstart/list-key-activity.mjs`). All records of one session can be put in one file and checked offline, including that none was removed or moved: see [RUN-BUNDLE.md](./RUN-BUNDLE.md).

#### Cancellation records

When a key is paused or revoked, the gateway signs one **cancellation record**: the key, every key issued under it at that moment (child keys, any depth up to 8), the time and the action. Every path that stops a key makes one: `emergency_stop`, the console `DELETE /v1/console/keys/:keyId` (revoke), a honeytoken hit, the automatic pauses after repeated signature failures or repeated secret-scan blocks, the circuit breaker, and the shadow-session job. Same signing key and canonical form as `record`. The pause never depends on it: with no signing key, or if signing fails, the key is paused and no record is made.

```json
{
  "cancellation_id": "sha256:<hex SHA-256 of the canonical payload>",
  "payload": {
    "type": "cancellation",
    "v": 1,
    "kid": "k1",
    "action": "pause",
    "key_id": "<the key>",
    "descendants": "[\"<child 1>\",\"<child 2>\"]",
    "descendant_count": 2,
    "ts": 1767225600,
    "by": "emergency_stop"
  },
  "sig": "<Ed25519, base64url>",
  "public_key": "<SPKI base64>"
}
```

- `skill` (optional): the skill label of the cancelled key, present only when it is a child key with one. Signed and part of the id; a cancellation without it verifies as before.
- `descendants` is a JSON array of key ids written as a string, so every signed value stays flat like a record's. `by` names the code path (`emergency_stop`, `console`, `honeytoken_auto_revoke`, `hmac_auto_pause`, `ent_auto_pause`, `circuit_breaker_auto_pause`, `system_cron`); the operator's free-text reason is never in the record, nor any token, URL or secret.
- The id is the hash of what was signed. Every later refusal of the key carries it, as `cancellation_id` in the error body and in the signed `record`; so does every refusal of a key issued under it, whose record also names the cancelled key in `ancestor_key_id`. A key issued under the cancelled key afterwards is not in the list, but is refused through its parent chain and points at the same record. A new session for any of them is refused at the handshake (`KEY_PAUSED`, or `AUTH_FAILED` under a revoked key) with `cancellation_id` in the error body; handshake refusals carry no signed record.
- Getting it: `emergency_stop` and the console revoke return it; `admin_get_cancellations` reads it later by id or by key. Verify offline with `verifyCancellationLocally(cancellation)` (TypeScript) or `node examples/run-bundle/verify-run-bundle.mjs <cancellation.json>`. A run bundle can carry the cancellations its refusals point at ([RUN-BUNDLE.md](./RUN-BUNDLE.md)).
- Resume: the record stays. After `emergency_stop` with `action: "resume"`, requests pass again and their records carry no `cancellation_id`. No resume record is made.
- Not made for status changes on a key that is already stopped (an operator marking a paused or honeytoken-flagged key as revoked in triage): refusals keep pointing at the record made when the key was stopped. Pauses made before migration 0054 have no record.

```json

```

**Response:**

```json
{ "valid": true, "verified_at": "2026-05-06T12:00:00.000Z" }
```

or on failure:

```json
{ "valid": false, "error": "Signature verification failed." }
```

HTTP 200 is returned in both valid and invalid cases. HTTP 400 is returned for malformed request bodies. HTTP 429 for rate limit exceeded.

---

### `POST /v1/checkout`

Creates a Stripe Checkout Session for a credit top-up. Admin-only.

**Auth:** `X-Admin-Key: <ADMIN_KEY_ID>` header. Also enforced by IP allowlist.

**Request body:**

```json
{ "user_id": "string" }
```

**Response:**

```json
{ "url": "https://checkout.stripe.com/..." }
```

Returns a Stripe Checkout URL to redirect the user to. Always a one-time top-up using the configured `STRIPE_TOPUP_PRICE_ID`.

**Error responses:** HTTP 400 (invalid body), HTTP 401 (unauthorized), HTTP 429 (rate limited), HTTP 502 (Stripe API error).

---

### `DELETE /v1/users/:user_id`

GDPR/CCPA right-to-erasure scrub. Nulls identity PII on the user record and `request_logs.rationale`, and deletes user-owned console data (webhooks including their plaintext signing secrets, API keys, notification rules, and console audit-log entries with IPs/labels/payloads). Preserves financial/security records required for chargeback defence and legal obligations.

**Auth:** `Authorization: Bearer <ADMIN_KEY_ID>` header. Also enforced by IP allowlist.

**Response (HTTP 200):**

```json
{
  "scrubbed": true,
  "user_id": "string",
  "previous_status": "string",
  "logs_rationale_nulled": 0,
  "logs_preserved_for_audit": 0,
  "preserved_tables": ["credit_ledger", "credit_purchases", "stripe_events", "admin_grants", "compromised_keys"],
  "note": "...",
  "scrubbed_at": "2026-05-06T12:00:00.000Z"
}
```

The operation is idempotent — retrying a scrub on an already-scrubbed user is safe. Identity fields (name, email, GitHub identifiers, Stripe customer ID) are nulled; console webhooks (incl. signing secrets), API keys, notification rules, and console audit-log entries are deleted. Retained under Art. 17(3)(b): the `user_id` plus the financial/security audit rows listed in `preserved_tables`, and salted `url_hash`/`domain_hash` for 180-day chargeback defence. Active KV sessions expire within 30 minutes; use `emergency_stop` to revoke immediately.

**Error responses:** HTTP 400 (missing user_id), HTTP 401 (unauthorized), HTTP 404 (user not found), HTTP 429 (rate limited), HTTP 500 (partial scrub — retry is safe).

---

### `POST /v1/tool-log`

SDK tool-call audit ingest. The `sphyr-guard` SDK posts HMAC-signed `call`, `result`, and security-event records (`tool_poisoning_detected`, `tool_arg_entropy_detected`, `tool_not_allowed`) here; the server reconstructs the canonical signing payload and verifies it against the session key's HMAC secret before persisting the audit entry.

`tool_not_allowed` is the guard's refusal of a tool call that is not on the operator's `SPHYR_ALLOWED_TOOLS` list. Body fields: the common ones plus `reason` (1-128 chars), `allowlist_hash` (64 hex: the SHA-256 of the sorted allowed names as JSON) and `mode`, which must be `BLOCK`. Like the other security events it is signed over `detail_hash = sha256(JSON.stringify({ reason, allowlist_hash, mode }))`, and the server recomputes the hash from the posted fields. Stored in `tool_call_logs` (migration `0053` widens the event check).

**Auth:** Per-request HMAC signature (`signToolCallLog` contract) bound to an active session token and nonce — no Bearer header. The body carries the session token, session nonce, `ts`, and `sig`.

**Validation:** 8 KB max body; `ts` must be within ±300 s of server time. Rate limited to 600 events / 60 s per key (fail-closed).

**Error responses:** HTTP 400 (`INVALID_BODY` / `TS_OUT_OF_RANGE`), HTTP 401 (`SESS_INVALID` / `SIG_INVALID`), HTTP 413 (`PAYLOAD_TOO_LARGE`), HTTP 429 (rate limited), HTTP 500 (signing secret unavailable).

---

## 8. REST Endpoints — Console API (`/v1/console`)

All routes below are mounted at `/v1/console`. Session-protected routes require a valid `console_session` cookie. CORS is enabled for `https://sphyr.io`, `https://console.sphyr.io`, and the `CONSOLE_PAGES_URL` deployment origin.

### OAuth Flow (no session required)

| Method | Path                         | Description                                                                                                                                                                                                                                                                                                                        |
| :----- | :--------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET`  | `/v1/console/auth/github`    | Initiates GitHub OAuth flow. Accepts optional `from=cli&port=N` or `from=device&code=XXXX-XXXX` query params for CLI and device authorization flows. Sets an `sphyr_oauth_csrf` cookie (see "OAuth State Cookie Binding" below). Rate limited: 20 req/min per IP.                                                                  |
| `GET`  | `/v1/console/auth/callback`  | GitHub OAuth callback. Validates the `sphyr_oauth_csrf` cookie against the state stored in KV (constant-time), exchanges code for token, finds or creates the user record, creates a `console_session` cookie (7-day TTL), clears the CSRF cookie, and redirects to the SPA.                                                       |
| `POST` | `/v1/console/device/approve` | Approves a pending RFC 8628 device authorization grant. Requires a valid `console_session` cookie and a matching `Origin` header. Mints a single `credential` via the shared key-mint path (including signup bonus). Request body: `{ user_code: "XXXX-XXXX" }`. Rate limited: 20 req/min per IP, 10 key operations/hour per user. |

#### OAuth State Cookie Binding

The OAuth `state` parameter is bound to the user-agent via a double-submit cookie pattern per RFC 6749 §10.12 and OAuth 2.0 Security BCP §4.7. When `/v1/console/auth/github` redirects to GitHub it both stores `${nonce}:${routingFlag}` in KV under `console:oauth_state:${state}` and sets the cookie below:

| Attribute  | Value                 | Rationale                                                                                     |
| :--------- | :-------------------- | :-------------------------------------------------------------------------------------------- |
| Name       | `sphyr_oauth_csrf`    | Distinct from `console_session` so middleware cannot conflate the two.                        |
| Value      | 128-bit UUID v4 nonce | Generated via `generateId()`; high entropy precludes guessing.                                |
| `HttpOnly` | yes                   | Inaccessible to page scripts — prevents XSS-driven theft.                                     |
| `Secure`   | yes                   | Sent only over HTTPS (also true on `localhost` per modern browser policy).                    |
| `SameSite` | `Lax`                 | Allows the top-level GitHub redirect back to `/auth/callback` while blocking cross-site POST. |
| `Path`     | `/v1/console/auth`    | Scoped to the OAuth endpoints; not sent on `/v1/console/me` etc.                              |
| `Max-Age`  | `600` (10 minutes)    | Matches the KV state TTL.                                                                     |

On callback, the handler:

1. Reads the `sphyr_oauth_csrf` cookie. If missing, returns `400 INVALID_STATE` (no KV side-effect).
2. Reads the KV value for `state` and immediately **deletes the KV record** before validation (single-use enforcement per RFC 6749 §10.12; state is consumed on first encounter regardless of outcome).
3. Splits the KV value at the first `:` to separate the stored nonce from the routing flag (`1`, `cli:<port>`, `device:<code>`). Routing flags may themselves contain `:`, so only the first colon is used as a separator.
4. Compares the cookie nonce against the stored nonce in **constant time** (`constantTimeEqual`). Mismatch → `400 INVALID_STATE` and a `console/auth.csrf_mismatch` log event.
5. Clears `sphyr_oauth_csrf` (`Max-Age=0`) on **every** exit path (success, mismatch, missing-state, redirect-type errors).

Known limitation: concurrent OAuth flows from the same browser overwrite the cookie; the first callback then fails. This is a UX issue, not a security gap.

### Session-Protected Routes

| Method   | Path                                                  | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| :------- | :---------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `GET`    | `/v1/console/me`                                      | Returns `{user_id, github_id, github_login, avatar_url}` for the current session.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `GET`    | `/v1/console/balance`                                 | Returns `{balance, total_purchased}` in USD.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `GET`    | `/v1/console/keys/status`                             | Returns `{has_keys, active_count}` — used by CLI onboarding to detect whether the user has any active keys.                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `GET`    | `/v1/console/keys`                                    | Lists all keys (active and revoked) for the current user with request counts and last-used timestamp.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `POST`   | `/v1/console/keys`                                    | Creates a new API key. Request body: `{ name: string }` (max 100 chars). Returns `{key_id, credential, is_first_key}` — `credential` is one-time delivery. Rate limited: 10 operations/hour per user. Requires matching `Origin` header (CSRF protection).                                                                                                                                                                                                                                                                                                                              |
| `DELETE` | `/v1/console/keys/:keyId`                             | Revokes a key. Shared rate limit with key create (10/hour per user). Requires `Origin` header. Returns `{ok: true, cancellation}` (the signed cancellation record, or `null`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `PATCH`  | `/v1/console/keys/:keyId/flags`                       | Updates per-key flags. Body may include any combination of `spend_cap_credits` (number or null), `dry_run` (boolean), `inbound_safety_mode` (`"BLOCK"` \| `"REPORT"` \| `"QUARANTINE"`), `products_enabled` (comma-separated string, e.g. `"gateway,trace"`), `tool_drift_mode` (`"LOG"` \| `"BLOCK"`), `destination_allowlist` (array of hostnames or `*.suffix` wildcards, or null to remove; see [Destination allowlist](#destination-allowlist)), `destination_allowlist_mode` (`"ENFORCE"` \| `"MONITOR"`). Requires `Origin` header. Returns `{ok: true}`.                                                                                                                                                                                                                                 |
| `GET`    | `/v1/console/keys/:keyId/chart`                       | Returns per-day request counts for the last 7 days: `{days: [{day, requests}]}`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `GET`    | `/v1/console/keys/:keyId/trace/sessions`              | Returns up to 50 Trace sessions for a key, grouped by session token hash. Response: `{sessions: [{sess_token_hash, request_count, blocked_count, max_risk_score, started_at, last_seen_at, dest_hosts}]}`. `dest_hosts` is the up-to-three most-frequent destination hostnames for the session (empty for purged/pre-feature rows or privacy-mode accounts). Rate limited: 60 requests/minute per user. Returns `PRODUCT_NOT_ENABLED` (403) if the Trace product is not enabled for the key.                                                                                            |
| `GET`    | `/v1/console/keys/:keyId/trace/sessions/:sessionHash` | Returns up to 500 request log entries for a specific session. Response: `{requests: [{id, method, category, outcome, risk_score, rationale, trace_id, dest_host, dest_path, created_at}]}`. `dest_host`/`dest_path` are the request destination (query string always stripped, high-entropy parts masked); both are `null` for purged/pre-feature rows or requests made while privacy mode was enabled. Owner-scoped — admin forensics endpoints never return them. Rate limited: 60 requests/minute per user. Returns `PRODUCT_NOT_ENABLED` (403) if the Trace product is not enabled. |
| `GET`    | `/v1/console/privacy`                                 | Returns `{privacy_mode: boolean}` for the current account. When enabled, the gateway stores no destination host/path for new requests. Rate limited: 60 requests/minute per user.                                                                                                                                                                                                                                                                                                                                                                                                       |
| `PATCH`  | `/v1/console/privacy`                                 | Toggles privacy mode. Body: `{ privacy_mode: boolean }` (strictly boolean). Enabling immediately NULLs `dest_host`/`dest_path` on all existing rows for the account and suppresses future destination writes (destinations are not retained — no per-destination hash is created); in-flight sessions are re-scrubbed at the next handshake and by a 2-hour backstop cron. Idempotent. Requires matching `Origin` header (CSRF). Rate limited: 10 operations/hour per user. Returns `{ok: true}`.                                                                                       |
| `GET`    | `/v1/console/analytics`                               | Returns aggregated analytics. Query params: `period` (`7d`, `30d`, `24h`; default `7d`), `key_id` (optional, filter by key). Response includes `requests`, `latency` (p50/p95/p99 from Analytics Engine), `blocks_by_category`, `error_code_trend`, and `credit_velocity` sections.                                                                                                                                                                                                                                                                                                     |
| `POST`   | `/v1/console/topup`                                   | Creates a Stripe Checkout Session for the current user. No request body required. Returns `{url: "https://checkout.stripe.com/..."}`. Rate limited: 5/hour per user. Supports idempotency via `Idempotency-Key` header.                                                                                                                                                                                                                                                                                                                                                                 |
| `GET`    | `/v1/console/webhooks`                                | Lists all registered webhook endpoints for the current user. Returns `{webhooks: [...]}`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `POST`   | `/v1/console/webhooks`                                | Registers a new webhook endpoint. Body: `{ url: string, events: string[] }`. `url` must be `https://` and publicly reachable. `events` must be a non-empty subset of: `HONEYTOKEN`, `ENTROPY_BLOCKED`, `KEY_PAUSED`, `LOW_BALANCE`, `KEY_BUDGET_EXCEEDED`. Max 10 webhooks per user. Returns `{webhook}` with HTTP 201.                                                                                                                                                                                                                                                                 |
| `DELETE` | `/v1/console/webhooks/:webhookId`                     | Removes a webhook endpoint. Returns `{ok: true}`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `POST`   | `/v1/console/webhooks/:webhookId/test`                | Sends a test payload to the webhook URL. Delivery is recorded regardless of success. Returns `{ok: true, status_code: number                                                                                                                                                                                                                                                                                                                                                                                                                                                            | null}`. Rate limited: 10/hour per user. |
| `POST`   | `/v1/console/webhooks/:webhookId/rotate`              | Rotates the signing secret for a webhook endpoint. Requires `Origin` header. Returns the new secret. Rate limited: 10/hour per user.                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

### Destination allowlist

A key can be restricted to a fixed set of destination hosts. Set it with `PATCH /v1/console/keys/:keyId/flags`:

```json
{ "destination_allowlist": ["api.openai.com", "*.example.com"], "destination_allowlist_mode": "ENFORCE" }
```

- **Off by default.** `destination_allowlist: null` (the default) means the key can reach any public host, subject to the other gateway checks. An empty array means the allowlist is on and nothing is allowed.
- **Entries** are an exact hostname (`api.example.com`) or a subdomain wildcard (`*.example.com`). A wildcard matches any subdomain on a label boundary and does not match the apex, so list `example.com` separately if you need it. Schemes, ports, paths, IP addresses, a bare `*` and single-label wildcards such as `*.com` are rejected with `INVALID_INPUT`. At most 100 entries. Entries are lowercased and IDNA-encoded on write.
- **`ENFORCE`** (default) blocks an off-list request with `DESTINATION_NOT_ALLOWED` and a signed denial receipt. The hostname is not resolved, so no DNS query for it leaves the gateway.
- **`MONITOR`** lets the request through and records it as `DRY_RUN_BLOCKED` with rationale `destination_not_allowed`. Use it to build a list from real traffic before enforcing. A key in dry-run mode behaves the same way.
- **IP-literal destinations never match**, so a key with an allowlist cannot call a raw IP address.
- Changes apply to live sessions immediately. If the session cache cannot be updated, a live session keeps the previous list until it renews.
- The honeytoken check runs first: a request to the canary domain still revokes the key, whatever the allowlist says.

### Signed outbound requests

When the gateway is configured with a signing key (see `AGENT_SIGNING_KEY` in CONFIGURATION.md), every request it forwards carries an [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP Message Signature in the Web Bot Auth profile. A destination can use it to confirm that a request came through the gateway, after its policy checks, and was not altered on the way.

```http
Signature-Agent: "https://api.sphyr.io"
Signature-Input: sig1=("@method" "@authority" "@path" "@query" "signature-agent" "content-digest");created=1765238400;keyid="<JWK thumbprint>";alg="ed25519";expires=1765238460;nonce="<random>";tag="web-bot-auth"
Signature: sig1=:<base64 Ed25519 signature>:
Content-Digest: sha-256=:<base64 SHA-256 of the body>:
```

- **Covered:** method, host, path, query, and the body (through `Content-Digest`, present only when a body is sent). A signature captured in transit cannot be reused for a different request.
- **Lifetime:** 60 seconds. Each signature has a random nonce; a verifier that remembers nonces for that long rejects replays.
- **Key directory:** `GET /.well-known/http-message-signatures-directory` returns the public key as a JWKS (`application/http-message-signatures-directory+json`). The response is itself signed (`tag="http-message-signatures-directory"`) and bound to the host it was requested on. Returns `404` when signing is not configured.
- **`keyid`** is the RFC 7638 thumbprint of the Ed25519 public key.
- **Caller headers:** `Signature`, `Signature-Input`, `Signature-Agent` and `Content-Digest` supplied by the agent are replaced. An agent cannot forge or override the gateway's signature.
- **What it does not say:** which customer or key made the request. All requests share the gateway's identity.
- **If signing fails** (for example, a malformed key), the request is forwarded unsigned and the failure is logged. The policy decision has already been made by then.

`examples/merchant-verifier/` is a small Worker that accepts orders only when they carry a valid signature from a gateway it trusts. Its verifier is written independently of the gateway's signer, and the gateway's tests verify signed requests with it.

---

## 9. REST Endpoints — Device Authorization (RFC 8628)

Implements the OAuth 2.0 Device Authorization Grant (RFC 8628) for the Sphyr CLI (`npx @sphyr/cli login` / `init`).

### `POST /v1/device_auth`

Initiates a device authorization flow. Returns codes the CLI displays to the user.

**Auth:** None.

**Rate limit:** 10 requests per 15 minutes per IP.

**Request body:** Empty or `{}`.

**Response:**

```json
{
  "device_code": "32-hex-char-string",
  "user_code": "XXXX-XXXX",
  "verification_uri": "https://console.sphyr.io/device",
  "verification_uri_complete": "https://console.sphyr.io/device?code=XXXX-XXXX",
  "expires_in": 900,
  "interval": 5
}
```

| Field                       | Description                                                                                          |
| :-------------------------- | :--------------------------------------------------------------------------------------------------- |
| `verification_uri`          | Base URL for manual code entry.                                                                      |
| `verification_uri_complete` | Pre-filled URL with `?code=<user_code>` embedded — users who click this link skip manual code entry. |

The CLI displays `user_code` to the user, who enters it at `verification_uri` in a browser (or clicks `verification_uri_complete` to skip manual entry). The CLI polls `POST /v1/device_auth/token` at `interval` seconds until authorized or expired.

---

### `POST /v1/device_auth/token`

Polling endpoint. The CLI calls this at 5-second intervals until the user approves or the device code expires.

**Auth:** None.

**Rate limit:** 1000 requests per 15 minutes per IP; 250 requests per 15 minutes per device code. Returns RFC 8628 `{ error: "slow_down" }` (HTTP 400) when per-device-code limit exceeded; HTTP 429 when per-IP limit exceeded.

**Request body:**

```json
{ "device_code": "32-hex-char-string" }
```

**Responses:**

| State                     | Body                                   | HTTP |
| :------------------------ | :------------------------------------- | :--- |
| Pending                   | `{ "error": "authorization_pending" }` | 400  |
| Denied                    | `{ "error": "access_denied" }`         | 400  |
| Expired / invalid         | `{ "error": "expired_token" }`         | 400  |
| Rate limited (per device) | `{ "error": "slow_down" }`             | 400  |
| Rate limited (per IP)     | `{ "code": "RATE_LIMITED", ... }`      | 429  |
| Authorized                | `{ "credential": "..." }`              | 200  |

On success, the KV entry and reverse index are deleted immediately (one-shot delivery — the credential cannot be retrieved again).

---

## 10. REST Endpoints — Admin Worker

The admin worker serves `admin.sphyr.io/*`. All endpoints below are prefixed with their full path.

### `POST /admin/run-job`

Triggers a background maintenance job. Called by GitHub Actions on a cron schedule.

**Auth:** `X-Admin-Key: <ADMIN_KEY_ID>` header. IP allowlist is bypassed for this endpoint; auth is still required.

**Rate limit:** 10 requests/minute per IP.

**Request body:**

```json
{ "job": "shadow-scan" }
```

| `job` value             | Description                                           |
| :---------------------- | :---------------------------------------------------- |
| `shadow-scan`           | Scans for shadow API key activity.                    |
| `stale-stripe`          | Checks for Stripe events stuck in `"pending"` status. |
| `weekly-hardening`      | Runs weekly security hardening tasks.                 |
| `privacy-scrub`         | Scrubs expired personal data per retention policy.    |
| `fifo-reconciler`       | Reconciles credit FIFO ledger entries.                |
| `idempotency-prune`     | Prunes expired idempotency keys.                      |
| `credit-expiry-warning` | Warns on credits nearing expiry.                      |

**Error responses:** HTTP 400 (unknown job or invalid JSON), HTTP 401 (unauthorized), HTTP 429 (rate limited).

### Admin SPA API (`/api/admin/*`)

The admin dashboard UI (not part of this repository) communicates with this Hono RPC router. All routes except `/api/admin/login` require the `agent_guard_admin` session cookie issued at login (`HttpOnly; Secure; SameSite=Strict; Path=/api/admin`). Sessions are IP-bound and last 8 hours.

| Method                  | Path                         | Description                                                                                                                                                                                                                                       |
| :---------------------- | :--------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `POST`                  | `/api/admin/login`           | Authenticates with the admin key sent in the JSON body as `{ "key": "..." }` and sets the `agent_guard_admin` HttpOnly session cookie.                                                                                                            |
| `POST`                  | `/api/admin/logout`          | Invalidates the current session token.                                                                                                                                                                                                            |
| `GET`                   | `/api/admin/shield-status`   | Returns the current global pause / kill-switch state.                                                                                                                                                                                             |
| `GET/POST`              | `/api/admin/kill-switch/*`   | Manage the global kill switch.                                                                                                                                                                                                                    |
| `GET`                   | `/api/admin/overview/*`      | System-wide overview statistics.                                                                                                                                                                                                                  |
| `GET`                   | `/api/admin/triage/*`        | Support triage queue.                                                                                                                                                                                                                             |
| `GET/POST/PATCH/DELETE` | `/api/admin/keys/*`          | Per-key management. `PATCH /api/admin/keys/:key_id/products` toggles product access; body: `{ product: "gateway" \| "trace" \| "box" \| "state", enabled: boolean }`. Idempotent. Writes a `product_toggle` audit row and busts the live session. |
| `GET`                   | `/api/admin/customers/*`     | Customer lookup and account details.                                                                                                                                                                                                              |
| `GET`                   | `/api/admin/metrics/latency` | Latency percentile metrics.                                                                                                                                                                                                                       |
| `GET`                   | `/api/admin/threats/*`       | Threat detection and honeytoken alerts.                                                                                                                                                                                                           |
| `GET`                   | `/api/admin/forensics/*`     | Request log forensics.                                                                                                                                                                                                                            |
| `GET/POST/DELETE`       | `/api/admin/allowlists/*`    | IP and domain allowlist management.                                                                                                                                                                                                               |
| `GET/POST`              | `/api/admin/settings/*`      | System configuration settings.                                                                                                                                                                                                                    |

---

## 11. Error Codes

All error responses share a common envelope, whether from MCP tools or REST endpoints.

### MCP tool error envelope

```json
{
  "error": "Human-readable message",
  "code": "MACHINE_READABLE_CODE",
  "retryable": true,
  "request_id": "uuid-or-empty-string",
  "docs_url": "https://sphyr.io/docs/errors/MACHINE_READABLE_CODE",
  "remediation": {
    "action": "BACKOFF",
    "description": "...",
    "parameters": { "retry_after_ms": 30000 }
  }
}
```

### REST error envelope

```json
{
  "code": "MACHINE_READABLE_CODE",
  "message": "Human-readable message",
  "retryable": false,
  "request_id": "uuid-or-empty-string",
  "docs_url": "https://sphyr.io/docs/errors/MACHINE_READABLE_CODE"
}
```

### Error code reference

| Code                      | Retryable | Description                                                                                                                         |
| :------------------------ | :-------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| `SESS_INVALID`            | No        | Session token not found or expired. Call `audit_sess` to obtain a new session.                                                      |
| `SESS_IP_MISMATCH`        | No        | Request IP does not match the IP that created the session (NAT/CGNAT rebind or concurrent egress). Official SDKs (v2.0.0-beta.3+) pin one connection and auto-refresh + retry once; manual integrators call `audit_sess` from this IP and retry once. |
| `SIG_INVALID`             | No        | HMAC-SHA256 verification failed, or signature has already been used (replay). Re-sign with a fresh `ts`.                            |
| `SIG_EXPIRED`             | No        | Timestamp is outside the ±300-second clock skew window. Sync system clock and re-sign.                                              |
| `SIG_PROCESSING_ERROR`    | No        | Replay cache temporarily unavailable. Retry with a fresh signature.                                                                 |
| `RATE_LIMITED`            | Yes       | Per-IP or per-key rate limit exceeded. Back off by `retry_after_ms` if provided.                                                    |
| `GLOBAL_PAUSE`            | Yes       | System is globally paused. Only `api.openai.com` and `api.anthropic.com` are reachable.                                             |
| `SSRF_BLOCKED`            | No        | Target URL resolves to a private/reserved IP address. Do not retry this exact request.                                              |
| `INVALID_URL`             | No        | URL is malformed, contains raw non-ASCII characters in the path or query (percent-encode them before signing) or percent-encoded control characters, or has an oversized hostname. Fix and re-sign.                                     |
| `HTTPS_REQUIRED`          | No        | URL does not use the `https://` scheme. Fix and re-sign.                                                                            |
| `PORT_NOT_ALLOWED`        | No        | URL names a port other than 443. Remove the port and re-sign.                                                                       |
| `DOMAIN_BANNED`           | No        | Domain is on the ban list. Do not retry.                                                                                            |
| `DESTINATION_NOT_ALLOWED` | No        | Key has a destination allowlist and the target host is not on it. Do not retry; ask the operator to add the host.                   |
| `DNS_FAILED`              | No        | DNS resolution failed for the target hostname.                                                                                      |
| `HONEYTOKEN`              | No        | Request triggered a canary/honeytoken trap. Halt task and notify operator immediately.                                              |
| `DB_OVERLOAD`             | Yes       | Database temporarily overloaded. Retry after the specified backoff.                                                                 |
| `FETCH_ERROR`             | Yes       | Upstream fetch failed due to a transient network error.                                                                             |
| `REDIRECT_BLOCKED`        | No        | Upstream redirect was blocked. Use the `redirect_location` from `remediation.parameters` and re-submit.                             |
| `INSUFFICIENT_CREDITS`    | No        | Account credit balance too low. Top up via the billing dashboard.                                                                   |
| `HEADER_COLLISION`        | No        | Two header keys collide after case normalization. Fix the `headers` map and retry.                                                  |
| `HEADER_INVALID`          | No        | A header key or value contains disallowed characters (non-ASCII keys, null bytes in values). Fix and retry.                         |
| `AUTH_FAILED`             | No        | Invalid or expired API key passed to `audit_sess`.                                                                                  |
| `KEY_PAUSED`              | No        | API key is suspended. Contact support to reinstate.                                                                                 |
| `LINEAGE_CROSS_USER`      | No        | The key and its parent (or a key above it) belong to different users. Returned by `admin_set_key_lineage`, and by `audit_sess` for a cross-user link stored earlier. Do not retry; reissue the key under a key of the same user. |
| `SKILL_ON_ROOT_KEY`       | No        | Admin: a skill label was given for a key with no parent (`admin_set_key_lineage`). Put the label on a child key.                     |
| `CHILD_WIDER_THAN_PARENT` | No        | Admin: the child's destination allowlist reaches a host that its parent, or a key above it, cannot (`admin_set_key_lineage`).        |
| `LINEAGE_INVALID`         | No        | Admin: the key or parent is not an active console key, the chain has a cycle, it is more than 8 deep, or a field is malformed.       |
| `LINEAGE_IMMUTABLE`       | No        | Admin: the key already has a different parent. A parent is set once.                                                                 |
| `ENTROPY_BLOCKED`         | No        | Request contains high-entropy content (possible credential leakage). Returned only when the gateway runs with `ENTROPY_MODE=ENFORCE`; by default the hit is logged and the request goes through. Clean the body and retry. |
| `REGISTERED_SECRET_BLOCKED` | No       | Request carries a value registered as a secret for this key or a key above it (as it is, hex, base64 or percent-encoded). Always enforced. Do not retry in any encoding or to any other host; notify the operator. |
| `KEY_BUDGET_EXCEEDED`     | No        | Per-key spend limit reached, or that of a key above it (the record's `ancestor_key_id` names it). Halt task and notify operator.     |
| `SESSION_CREATE_FAILED`   | Yes       | Transient KV error prevented session creation. Retry `audit_sess`.                                                                  |
| `FAIL_SAFE_EXHAUSTED`     | Yes       | EDoS circuit breaker fired. Retry after the specified backoff.                                                                      |
| `HOURLY_BUDGET_EXCEEDED`  | No        | Per-key hourly spending cap (in credits) reached. The gateway checks this cap, but no supported way to set one exists yet, so a key does not return it today.                                                             |
| `INBOUND_SAFETY_BLOCKED`  | No        | Upstream response body contained injection patterns (BLOCK mode), or a suspected secret (BLOCK mode with `ENTROPY_MODE=ENFORCE`). Do not retry.                                                     |
| `CONFIG_MISSING`          | No        | Required gateway configuration (`honeytoken_domain`) is not seeded. Operator action required.                                       |
| `IDEMPOTENCY_CONFLICT`    | No        | Duplicate idempotency key detected with conflicting parameters.                                                                     |
| `CSRF_REJECTED`           | No        | Request origin not allowed. Send from `console.sphyr.io` or the configured console origin.                                          |
| `UNAUTHENTICATED`         | No        | Missing or expired console session cookie. Re-authenticate via the GitHub OAuth flow.                                               |
| `NOT_FOUND`               | No        | Requested resource does not exist or the caller does not own it.                                                                    |
| `ALREADY_REVOKED`         | No        | Key is already revoked. No action needed.                                                                                           |
| `ALREADY_DENIED`          | No        | Device authorization was already denied. Restart the device flow.                                                                   |
| `INVALID_USER_CODE`       | No        | Device user code format is invalid. Expected `XXXX-XXXX` using unambiguous characters.                                              |
| `KEY_NOT_FOUND`           | No        | Admin: the specified `key_id` was not found in the paused keys table.                                                               |
| `REGISTERED_SECRET_INVALID` | No      | Admin: the value or label given to `admin_register_secret` is not acceptable (length, whitespace, or the label contains the value). |
| `REGISTERED_SECRET_LIMIT` | No        | Admin: the key already holds 16 registered values.                                                                                  |
| `REGISTERED_SECRET_NOT_FOUND` | No    | Admin: no registered value with that id on that key (an inherited value is deleted on the key it was registered on).                |
| `COMPROMISED_KEY_BLOCKED` | No        | Admin: key is flagged as compromised (honeytoken). Human review required by an operator.                                    |
| `MISSING_IDENTIFIER`      | No        | Admin: at least one of `key_id` or `user_id` must be provided.                                                                      |
| `INVALID_CONTEXT`         | No        | Admin: `context_json` is not valid JSON or does not match the expected shape.                                                       |
| `SUGGESTION_NOT_FOUND`    | No        | Admin: the specified entropy suggestion does not exist in `suggested_allows` with status `"pending"`.                               |
| `PRODUCT_NOT_ENABLED`     | No        | The requested Trace (or other product) feature is not enabled for this key. Enable it via `PATCH /api/admin/keys/:key_id/products`. |
| `TOOL_NOT_ALLOWED`        | No        | MCP proxy (`sphyr-guard`): the tool is not on `SPHYR_ALLOWED_TOOLS`. Refused before any downstream server was called; the refusal is logged. |

### Remediation actions

When a tool error includes a `remediation` object, the `action` field indicates the machine-actionable step:

| Action           | Description                                                                                  |
| :--------------- | :------------------------------------------------------------------------------------------- |
| `REAUTHENTICATE` | Call `audit_sess` to obtain a new session token and nonce.                                   |
| `RESIGN`         | Re-calculate the HMAC signature with a fresh timestamp.                                      |
| `CLEAN_BODY`     | Remove high-entropy or dense data strings from the request body.                             |
| `BACKOFF`        | Wait `retry_after_ms` milliseconds before retrying.                                          |
| `TOPUP`          | Credits exhausted. Manual intervention required to add funds.                                |
| `RETRY_WITH_URL` | Re-submit `sphyr_net` using the `redirect_location` from `remediation.parameters`.           |
| `FIX_URL`        | Correct the URL (wrong scheme, raw non-ASCII characters in the path or query, oversized hostname) and re-sign.        |
| `FIX_HEADERS`    | Fix the `headers` map (non-ASCII keys, null bytes in values, or key collisions) and retry.   |
| `ABORT`          | Non-retryable policy block. Do not retry this exact request.                                 |
| `ABORT_TASK`     | Critical security event. Halt all outbound calls and notify your human operator immediately. |

Always branch on `remediation.action` programmatically rather than parsing the `description` string. See [AGENT_INTEGRATION.md §4](./AGENT_INTEGRATION.md) for the complete handling guide.
