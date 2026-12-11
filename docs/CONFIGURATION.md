
# Configuration

Sphyr Agent Guard uses Cloudflare Workers, configured through `wrangler.api.toml` (non-secret variables and bindings) and Wrangler secrets. There are no `.env` files in a deployment; all runtime configuration is injected through the Workers platform. For local development, `npm run quickstart` writes a git-ignored `.dev.vars` with generated development secrets (see [docs/GETTING-STARTED.md](./GETTING-STARTED.md)).

- **`wrangler.api.toml`** — API worker (`agent-guard-api`), the gateway and the console API. This repository ships it as a template: the default section only, with placeholder resource IDs.
- The admin worker (`agent-guard-admin`, entry `src/admin-entry.ts`) has its own Wrangler config, which is not in this repository. Its variables and secrets are listed below for anyone who runs it.

Both workers share the same D1 database and KV namespace. Each has its own Durable Objects and secret requirements. Step-by-step deployment: [docs/DEPLOYMENT.md](./DEPLOYMENT.md).

---

## Environment Variables (Non-Sensitive)

These are set in the `[vars]` section of the wrangler config file and are safe to commit.

### API Worker (`wrangler.api.toml`)

| Variable                 | Required | Default (dev)                                  | Description                                                                        |
| ------------------------ | -------- | ---------------------------------------------- | ---------------------------------------------------------------------------------- |
| `AGENT_GUARD_VERSION`    | Yes      | `1.0.0-beta.1`                                 | Deployed version string, used in discovery metadata                                |
| `SUPPORTED_SDK_VERSIONS` | Yes      | `["@sphyr/sdk:^1.0.0-beta.1","@sphyr/sdk:^2.0.0-beta.1","sphyr-sdk:^1.0.0-beta.1","sphyr-sdk:^2.0.0-beta.1"]` | JSON array of supported SDK version ranges (discovery metadata at `/.well-known/sphyr-config`). 1.x and 2.x are both wire-compatible; 2.x defaults to fail-closed. |
| `NODE_ENV`               | Yes      | `production`                                   | Runtime environment label                                                          |
| `SESSION_TTL_SEC`        | Yes      | `1800`                                         | KV session token TTL in seconds (30 minutes)                                       |
| `SIGNUPS_OPEN`           | No       | `true`                 | `true` allows new console accounts; any other value closes signups                 |
| `ENTROPY_MODE`           | No       | unset (monitor)                                | The entropy scan on outgoing requests (phase 07) and the secret check on upstream responses (phase 12) block only when this is exactly `ENFORCE`. Unset or any other value is monitor mode: a hit is logged as `DRY_RUN_BLOCKED` and the request or response goes through. On the response side `ENFORCE` blocks only for keys whose `inbound_safety_mode` is `BLOCK` (the default); `REPORT` and `QUARANTINE` behave the same in both modes. Prompt-injection findings follow `inbound_safety_mode` alone. Does not affect the `sphyr-mcp` argument scan (`SPHYR_ENTROPY_SCAN_MODE`), nor registered secrets, which always block (see [Registered secrets](#registered-secrets)) |
| `RECEIPTS_FOR_ALLOWED`   | No       | unset (off)                                    | `true` adds a signed action record (`record`) to every forwarded `sphyr_net` result. Refusals carry a record whenever `DENIAL_SIGNING_KEY` is set. Off by default until its added time is measured in production; `npm run quickstart` turns it on locally |
| `SIGNATURE_AGENT_URL`    | No       | unset   | https origin that serves `/.well-known/http-message-signatures-directory`; sent as `Signature-Agent` on signed requests. Signing is on only when this and the `AGENT_SIGNING_KEY` secret are both set |
| `LOG_RETAIN_DAYS`        | Yes      | `180`                                          | Salted metadata retention window in days (chargeback defence)                      |
| `LOG_RAW_TTL_DAYS`       | Yes      | `30`                                           | Raw rationale purge window in days (dispute evidence)                              |
| `CONSOLE_URL`            | Yes      | `https://console.sphyr.io`                     | Console SPA origin, used in CORS and redirects                                     |
| `DENIAL_PUBLIC_KEY_X`    | Yes      | `REPLACE_WITH_PUBLIC_KEY_X_FROM_KEYGEN_SCRIPT` | Ed25519 public key JWK `x` field served from `/.well-known/sphyr-signing-key.json` |
| `DENIAL_PUBLIC_KEY_SPKI` | Yes | `REPLACE_WITH_SPKI_FROM_KEYGEN_SCRIPT` | Ed25519 public key SPKI base64 form embedded into `denial_proof.public_key` for offline receipt verification |
| `DENIAL_KEY_URL`         | Yes      | `REPLACE_WITH_DURABLE_ARCHIVE_URL`             | URL to the durable public key archive (e.g. `https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub`), embedded into `denial_proof.key_url` |
| `APP_NAME`               | Yes      | `Sphyr Agent Guard`                            | Application display name                                                           |
| `COMPANY_NAME`           | Yes      | `Sphyr`                                        | Company name used in emails and error responses                                    |
| `WEBSITE_URL`            | Yes      | `https://sphyr.io`                             | Public website URL                                                                 |
| `SUPPORT_EMAIL`          | Yes      | `support@sphyr.io`                             | Support contact address                                                            |
| `LEGAL_EMAIL`            | Yes      | `legal@sphyr.io`                               | Legal contact address                                                              |
| `SECURITY_EMAIL`         | Yes      | `security@sphyr.io`                            | Security contact address                                                           |

### Admin Worker

The admin worker shares `AGENT_GUARD_VERSION`, `NODE_ENV`, `APP_NAME`, `COMPANY_NAME`, `WEBSITE_URL`, `SUPPORT_EMAIL`, `LEGAL_EMAIL`, and `SECURITY_EMAIL` with the same values. It does not carry session, log-retention, or denial-signing variables — those belong to the API worker only.

---

## Secrets

Secrets are never stored in config files. For a new deployment, `npm run selfhost:deploy` generates all of them into a git-ignored `.selfhost/secrets.json` and uploads them, with placeholder values for the GitHub sign-in settings that a gateway-only deployment does not use (see [DEPLOYMENT.md](./DEPLOYMENT.md)). `npm run selfhost:secrets` generates them without deploying; upload them with `npx wrangler secret bulk .selfhost/secrets.json -c wrangler.api.toml`. To set one secret:

```bash
wrangler secret put <NAME> --config wrangler.api.toml
```

### API Worker Secrets

| Secret                  | Required | Description                                                                                                                                                                                          |
| ----------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LOG_SALT`              | Yes      | Minimum 32 random bytes. Salts URL and email hashes for GDPR/FTC compliance. Generate: `openssl rand -hex 32`. **Never change after launch** — changing it invalidates all existing hashes, and every registered secret (their fingerprints are keyed with it) must then be registered again.          |
| `ADMIN_KEY_ID`          | Yes      | A high-entropy admin credential (Worker secret, min 32 chars, entropy-validated at startup) granting admin privileges. Controls access to `GET /admin` and the `emergency_stop` tool.                |
| `CF_ACCOUNT_ID`         | No       | Cloudflare account ID (CF Dashboard → Account Home). Used for Analytics Engine SQL queries (`/v1/status`, `/admin/metrics/latency`). Without it and `CF_AE_READ_TOKEN`, `/v1/status` reports `source: "not-configured"`.                                                                          |
| `CF_AE_READ_TOKEN`      | No       | CF API token scoped to `Account \| Account Analytics \| Read` only — nothing else. Rotate with `wrangler secret put CF_AE_READ_TOKEN --config wrangler.api.toml`.                                              |
| `HMAC_KEY_V1`           | Yes      | AES-256-GCM key for encrypting per-key HMAC secrets at rest in D1 (version 1, the initial key). Must be exactly 32 decoded bytes (44 base64 chars). Generate: `openssl rand -base64 32`. For the first deploy, set to the same bytes as your existing `HMAC_ENCRYPTION_KEY`. |
| `HMAC_CURRENT_VERSION`  | Yes      | Integer-as-string pointer to the active write version (e.g. `"1"`). New encryptions stamp this version into the ciphertext envelope (`enc:<n>:<blob>`). Only change during a key rotation — add the new key version to both workers first, then change this value. |
| `HMAC_KEY_V2`, `V3`, …  | No       | Additional versioned keys added during rotation. Only required when rotating; add to BOTH workers before flipping `HMAC_CURRENT_VERSION`. V4+ requires only `wrangler secret put` (no code change). |
| `HMAC_ENCRYPTION_KEY`   | Yes      | **Legacy — retained for the migration window only**, but still unconditionally required at startup (in `REQUIRED_CONFIG`, min 44 base64 chars). Treated as `HMAC_KEY_V1` when `HMAC_KEY_V1` is absent. Remove after the migration window closes. |
| `DENIAL_SIGNING_KEY`    | Yes      | Ed25519 PKCS8 base64-encoded private key for signing post-session denial proofs. Generate with `npx tsx scripts/generate-signing-keypair.ts`, then set via `wrangler secret put DENIAL_SIGNING_KEY`. |
| `AGENT_SIGNING_KEY`     | Optional | Ed25519 PKCS8 base64-encoded private key for signing forwarded requests (RFC 9421, Web Bot Auth). Use a key separate from `DENIAL_SIGNING_KEY`. Generate: `openssl genpkey -algorithm ed25519 -outform DER \| base64 -w0`, then `wrangler secret put AGENT_SIGNING_KEY`. The public key is derived from it and served from the key directory. Forwarded requests are unsigned when absent. |
| `GITHUB_CLIENT_ID`      | Yes      | GitHub OAuth App client ID for `console.sphyr.io` authentication.                                                                                                                                    |
| `GITHUB_CLIENT_SECRET`  | Yes      | GitHub OAuth App client secret for `console.sphyr.io` authentication.                                                                                                                                |
| `CONSOLE_PAGES_URL`     | Optional | Cloudflare Pages deployment URL for the console SPA (e.g. `https://sphyr-console.pages.dev`). Set after `npm run deploy:console`. CORS and console-origin checks skip Pages matching when absent.    |
| `ALERT_WEBHOOK_URL`     | Optional | Webhook POST target for `HONEYTOKEN`, SSRF, and hardening alerts. Accepts Slack, Discord, or PagerDuty webhook URLs. Gateway phases and scheduled hardening jobs no-op when absent.                  |
| `ADMIN_ALLOWED_IPS`     | Optional | Comma-separated IPv4 addresses or CIDR ranges allowed to access `/admin/*` and `/v1/users/*`. Use as a recovery path if you lock yourself out of the admin endpoints.                                      |

### Admin Worker Secrets

| Secret                  | Required | Description                                                                                                                           |
| ----------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `LOG_SALT`              | Yes      | Same value as the API worker (shared salt). Used at runtime for salt integrity checks but not validated in formal startup validation. |
| `ADMIN_KEY_ID`          | Yes      | Same admin key ID as the API worker. Formally validated at admin startup via `validateAdminConfig`.                                   |
| `HMAC_KEY_V1`           | Yes      | Same value and constraints as the API worker. The admin worker needs the full keyring because the credit-expiry-warning cron decrypts webhook channel secrets. Must be deployed in lockstep with the API worker. |
| `HMAC_CURRENT_VERSION`  | Yes      | Same value as the API worker. Must be updated on BOTH workers before deploying either during a rotation. |
| `ADMIN_ALLOWED_IPS`     | Optional | Same as the API worker optional IP allowlist.                                                                                         |
| `ALERT_WEBHOOK_URL`     | Optional | Webhook URL for admin alerts.                                                                                                         |

---

## Startup Validation

The API worker validates required configuration at startup via `src/lib/validate-config.ts`. Missing or misconfigured values log a `startup.missing_secret` error and block the worker from serving requests.

**API worker required at startup** (`validateRequiredConfig`):

- `DENIAL_SIGNING_KEY`
- `DENIAL_PUBLIC_KEY_X`
- `DENIAL_PUBLIC_KEY_SPKI` (must not be left as a `REPLACE_WITH_*` sentinel placeholder; the unreplaced value is rejected at startup)
- `DENIAL_KEY_URL` (must be a valid URL; invalid value is rejected at startup)
- `HMAC_ENCRYPTION_KEY` (legacy; minimum 44 base64 chars, still unconditionally required at startup)
- `HMAC_KEY_V1` (minimum 44 base64 chars, decodes to exactly 32 bytes)
- `HMAC_CURRENT_VERSION` (minimum 1 char; must be a valid positive integer)
- `LOG_SALT` (minimum 32 bytes)
- `GITHUB_CLIENT_ID`
- `GITHUB_CLIENT_SECRET`

**Admin worker required at startup** (`validateAdminConfig`):

- `ADMIN_KEY_ID`

---

## Client-Side Configuration (SDK & `sphyr-mcp` binary)

The variables above configure the **gateway**. Separately, the **SDKs** (`@sphyr/sdk`, `sphyr-sdk`)
and the **`sphyr-mcp`** MCP binary read client-side configuration on the agent operator's machine.

**Credential resolution precedence** (SDK `SphyrClient` / `auto_instrument` / `autoInstrument`):
explicit constructor args → `SPHYR_*` env vars → `~/.sphyr/config.json`. Run `npx @sphyr/cli login`
to populate `~/.sphyr/config.json` (`0600`) via the device flow with no manual key copy-paste.

| Variable / file | Used by | Purpose |
| --------------- | ------- | ------- |
| `SPHYR_CREDENTIAL` | SDK + `sphyr-mcp` | Single credential. Required (or via config file). |
| `SPHYR_MCP_URL` | SDK + `sphyr-mcp` | Gateway URL. Defaults to `https://api.sphyr.io/mcp`. |
| `~/.sphyr/config.json` | SDK | `{ credential, mcp_url }`, written by `npx @sphyr/cli login` (`0600`). Auto-loaded when args/env absent. |
| `SPHYR_DOWNSTREAM` | `sphyr-mcp` | **Optional** JSON array of downstream MCP servers to wrap. Absent → proxy-mode (`sphyr_net` only); present → also guards those servers **at the tool-call layer** (tool-description poisoning + argument-entropy scanning). Note: this does **not** intercept the HTTPS requests a downstream server makes internally — instrument that service with the SDK for HTTP-layer coverage. |
| `SPHYR_INJECTION_SCAN_MODE` | `sphyr-mcp` | `BLOCK` (default) \| `LOG` — tool-description poisoning scan. |
| `SPHYR_ENTROPY_SCAN_MODE` | `sphyr-mcp` | `BLOCK` (default) \| `LOG` — tool-call **argument** entropy scan (blocks credential exfiltration before forwarding). |
| `SPHYR_ALLOWED_TOOLS` | `sphyr-mcp` | **Optional** tool grants for the wrapped servers. Unset (default): every downstream tool is listed and forwarded. Set: a comma list (`files__read_file,files__list_dir`) or JSON array of `<server>__<tool>` names; only those are listed, and a call to any other tool is refused with `TOOL_NOT_ALLOWED` before it reaches the downstream server and audited as a signed `tool_not_allowed` event. Exact, case-sensitive match. **Set but empty (`""` or `[]`) refuses every downstream tool.** Guard's own tools (`sphyr_net` and the controls) are not governed. Malformed value: the guard exits at startup. Read once at startup. Needs migration `0053` on the API Worker's database before the event can be stored. |
| `SPHYR_ENTROPY_ALLOWLIST` | `sphyr-mcp` | Optional JSON array of known-safe high-entropy token prefixes (suppresses false positives). |

**Fail-mode (security posture).** SDK auto-instrumentation is **fail-closed by default**: if the
gateway is unreachable, instrumented requests raise `SphyrNetworkError` rather than passing through
unscreened. Set `failClosed: false` (TS) / `fail_closed=False` (Python) to prioritize app uptime over
strict enforcement. The SDK is **not** protective until `auto_instrument()` / `autoInstrument()` is
called. Running out of credits also blocks (`INSUFFICIENT_CREDITS`) — a security requirement.

---

<a name="registered-secrets"></a>

## Registered secrets

An operator can register exact values a key must never send out: an API key, a password, a private key. Every key issued under that key (`admin_set_key_lineage`) inherits them. A `sphyr_net` request that carries one, in the URL, a header, the body or `trace_id`, as it is, hex, base64 or base64url encoded (at any byte alignment) or percent-encoded, is refused with `REGISTERED_SECRET_BLOCKED` and a signed record. Unlike the entropy scan this is an exact match, so it never fires on a value nobody registered, and it is always enforced: `ENTROPY_MODE`, dry run and `MONITOR` modes do not relax it, and a child key cannot remove a value registered above it.

- **Storage:** table `registered_secrets` (migration `0052_registered_secrets.sql`). The value is never stored: each encoded form gets a keyed, salted HMAC tag (key derived from `LOG_SALT`), a keyed 30-bit search anchor and its length. At most 16 values per key, 12 to 4096 characters each.
- **When it applies:** values are copied into a key's session at `audit_sess`, together with every ancestor's. The admin tools drop the live sessions of the key and of every key under it, so a change applies from the next request.
- **Cost:** none for a key without registered values. Otherwise one pass over the URL, headers, body and trace ID per request, whatever the number of values; a candidate position is confirmed with one HMAC. At most 64 confirmations per request, past which the request is refused.
- **Fail closed:** a stored row that cannot be read refuses the session; a key with registered values is refused every request if `LOG_SALT` is missing.
- **Not found:** a value split across fields or parameters, double encodings, base32, JSON escapes, line-wrapped base64, a change of letter case.

Manage them with the admin MCP tools `admin_register_secret`, `admin_list_registered_secrets` and `admin_delete_registered_secret` ([API.md](./API.md#admin_register_secret)). On a local gateway without the admin endpoint:

```bash
# The value is read from standard input, never from the command line. LOG_SALT must be the gateway's.
node scripts/secrets-local.mts --key <key_id> --label "billing API key" --dev-vars .dev.vars < value.txt > row.sql
npx wrangler d1 execute <database> --local -c wrangler.api.toml --file row.sql
```

The script prints only the row (fingerprints, never the value). The key's next session picks it up.

---

<a name="rate-limits"></a>

## Rate Limits

Agent Guard enforces three independent rate-limit tiers. Each tier fires independently — hitting your per-agent ceiling does not affect other agents on the same key.

| Tier | Limit | Scope | When it fires |
|---|---|---|---|
| Per-agent | 10 req/s | Each individual agent process | Per-agent ID assigned at session start |
| Per-key | 100 req/s | All agents sharing one credential combined | Total throughput across your fleet for this key |
| Pre-auth (IP) | 500 req/s | Unauthenticated handshake requests from one IP | Protects the auth endpoint; rarely reached in practice |

**Fleet sizing:** A single key supports up to 10 agents running at full throughput (10 req/s × 10 = 100 req/s combined). Beyond 10 concurrent agents, either rate the agents below 10 req/s each or use multiple keys.

**On a 429 response:** The response body contains `retry_after_ms` — the number of milliseconds to wait before retrying. Respect this value. Do not retry in a tight loop; exponential backoff on top of `retry_after_ms` is safe.

**Note:** Prior to (v0.27.0), the gateway enforced an undocumented 5 req/s per-IP ceiling for all traffic. This has been replaced by the three-tier system above. The old limit is no longer in effect.

### Additional Tiers for NAT-Heavy Fleets

Two further tiers apply after authentication and at the MCP entry gate. These are not counted against your per-key quota but can limit throughput when many agents egress from the same IP address:

| Tier | Limit | Scope | When it fires |
|---|---|---|---|
| Post-auth per-IP (`gn_ip_rps`) | 300 req/s | All authenticated gateway traffic from a single IP | Fires on **authenticated** requests — a NAT-shared fleet of ~3 full-speed keys from one egress IP can hit this |
| MCP entry gate (`mcp_ip_rps`) | 300 req/s | Unauthenticated traffic to the MCP entry endpoint per IP | Distinct from the 500 req/s `Pre-auth (IP)` backstop; applies specifically to the MCP route before auth |

**NAT fleet advice:** If your agents share a corporate VPN, cloud NAT gateway (AWS Lambda, GitHub Actions, Vercel), or similar egress, the post-auth per-IP 300 req/s ceiling is the effective maximum for all agents from that IP combined — regardless of how many keys they use.

The complete, machine-readable tier list is published at `/.well-known/sphyr-config` under `rate_limit_layers` (e.g. `gn_ip_rps`, `mcp_ip_rps`):

```bash
curl -sS https://api.sphyr.io/.well-known/sphyr-config | jq '.rate_limit_layers'
```

---

## Cloudflare Bindings

Both workers use Cloudflare platform bindings declared in their respective wrangler config files. These are not environment variables — they are injected as typed objects into the `Env` interface at runtime.

### D1 Database

| Binding | Database         | Purpose                                                     |
| ------- | ---------------- | ----------------------------------------------------------- |
| `DB`    | `agent_guard_db` | Users, credits, request logs, suggested bans, config        |

Create: `wrangler d1 create agent_guard_db`

### KV Namespace

| Binding    | Purpose                                                      |
| ---------- | ------------------------------------------------------------ |
| `SESSIONS` | 30-minute session tokens for sub-millisecond edge validation |

Create: `wrangler kv namespace create SESSIONS`

### Analytics Engine Datasets

| Binding            | Dataset            | Worker      | Purpose                                                                                   |
| ------------------ | ------------------ | ----------- | ----------------------------------------------------------------------------------------- |
| `ANALYTICS`        | `gateway_outcomes` | API only    | Per-request outcome counters (ALLOWED, BLOCKED, HONEYTOKEN, QUOTA_EXCEEDED, HMAC_INVALID) |
| `PIPELINE_LATENCY` | `pipeline_latency` | API + Admin | Per-phase and total pipeline latency for every gateway request                            |

Analytics Engine bindings are optional — emit functions no-op when the binding is absent.

### Durable Objects

| Binding         | Class            | Owner        | Purpose                                                                 |
| --------------- | ---------------- | ------------ | ----------------------------------------------------------------------- |
| `SESSION_GUARD` | `SessionGuardDO` | API worker   | SQLite-backed session coordination                                      |
| `ADMIN_GUARD`   | `AdminGuardDO`   | Admin worker | Rate limiting for admin endpoints. Optional in the API worker (not in the public template); without it admin sign-in there is refused |
| `AUDIT_LOG`     | `AuditLogDO`     | API worker   | Serializes hash-chain audit-log inserts for the `/v1/tool-log` sink     |

---

## Environments

`wrangler.api.toml` in this repository has a single (default) section. To add a staging or production environment, add `[env.<name>]` sections that repeat the bindings and `[vars]` with that environment's resource IDs, and pass `--env <name>` to Wrangler. Secrets are set per environment. Deploy steps: [docs/DEPLOYMENT.md](./DEPLOYMENT.md).

List currently set secrets:

```bash
npm run secret:list
# equivalent: wrangler secret list --config wrangler.api.toml
```

---

## Node.js Version

Local tooling (wrangler, tsx, vitest) requires Node 22 or newer (Node 24 Active LTS recommended; pinned in `.nvmrc`):

```
engines: { "node": ">=22.0.0" }
```

Use nvm to switch: `nvm use` (reads `.nvmrc` if present, otherwise use `nvm use 24`).
