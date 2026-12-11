# How Agent Guard Detects Secrets (And How to Handle Exceptions)

Agent Guard acts as an outbound firewall for your autonomous agents. One of its primary objectives is to detect **Credential Exfiltration** — the accidental or malicious leaking of API keys, private keys, session tokens, or passwords embedded in outbound requests.

> **Flags by default; blocks when `ENTROPY_MODE=ENFORCE`.** The gateway's entropy scan records a hit in the request log and lets the request through unless the gateway variable `ENTROPY_MODE` is exactly `ENFORCE`. The scan cannot tell an agent's own credential from a stolen one, and on the project's scorecard it wrongly blocked 75 of 201 legitimate requests when enforcing (see [SCORECARD.md](SCORECARD.md)). Where this page says "blocked", it describes `ENFORCE` mode (or the `sphyr-mcp` argument scan, which has its own mode switch). The same switch covers the scan of upstream responses: for a key in the default `inbound_safety_mode` (`BLOCK`), a suspected secret in a response is logged (`DRY_RUN_BLOCKED`, rationale `inbound_safety_monitor:exfil`) and the response is returned, unless `ENTROPY_MODE` is `ENFORCE`.

> **For an exact block, register the secret.** If you know the value that must never leave (your own API key, a database password, a private key), register it for the key: see [Registered secrets](#registered-secrets-exact-match-always-enforced) below. A registered value is refused in every request of that key and of every key issued under it, whatever `ENTROPY_MODE` says, and nothing else is.

To do this, Agent Guard scans all outbound URLs, request bodies, and headers — and, when wrapping MCP servers via `sphyr-mcp`, the arguments of downstream tool calls — for high-entropy strings before forwarding them onward.

## How the Detection Works

Agent Guard uses a purely mathematical approach called **Shannon Entropy**, which measures the unpredictability or "randomness" of a string.

Most human-readable text has a low entropy score (around 2.5 to 3.2 bits per character). Because real secrets and cryptographic keys are explicitly designed to be random, they have very high entropy scores:

- Random Hex strings (like `fa8b9c...`): mathematically approaches **4.0 bits/char**
- Random Base64 strings (like `eyJhbG...`): mathematically approaches **6.0 bits/char**

Agent Guard isolates any continuous block of Hex or Base64 characters and calculates its entropy using a sliding window. If the chunk crosses **4.5 bits/char** (or **3.1 bits/char** for pure Hex), Agent Guard flags it. In the default monitor mode the hit is logged as `DRY_RUN_BLOCKED` and the request goes through. With `ENTROPY_MODE=ENFORCE` Agent Guard halts the request, prevents the data from reaching the internet, and returns an `ENTROPY_BLOCKED` error to the agent prompting them to abort their task.

> **Note on Logging Privacy:** When Agent Guard blocks a secret, it **never** logs the full string to the database. Instead, only up to a 16-character prefix and the entropy score are recorded in the preview token. This helps operators identify the blocked payload without accumulating radioactive data in the audit logs.

### Shadow-Zone Cumulative Detection

If an agent attempts to evade detection by splitting a secret into smaller fragments (like query parameters), Agent Guard uses a **Cumulative Shadow-Zone Budget**.
Strings with slightly elevated entropy (3.5 to 4.5 bits/char) that fall below the immediate blocking threshold are aggregated. If the combined entropy exceeds a dynamic limit scaled to the payload size (triggering on a minimum of 3 fragments), it is flagged (blocked in `ENFORCE` mode).

## Registered secrets: exact match, always enforced

The entropy scan guesses. A registered secret does not: the operator registers the exact value (with the admin tool `admin_register_secret`, or `scripts/secrets-local.mts` on a local gateway; see [CONFIGURATION.md](CONFIGURATION.md#registered-secrets)), and the gateway refuses any request that carries it with `REGISTERED_SECRET_BLOCKED` and a signed record. It runs first in phase 07, before the entropy scan, so the refusal names this rule even when the scan would also fire.

| | Registered secrets | Entropy scan |
| :-- | :-- | :-- |
| What it finds | Only the values registered for the key or a key above it | Any random-looking string |
| Wrong blocks on the scorecard's 201 legitimate requests | 0 | 75 (when enforcing) |
| Exfiltration cases caught (16) | 13, with the secrets those cases carry registered | 9 when enforcing, 0 by default (flagged only) |
| Default | Always blocks | Flags only, unless `ENTROPY_MODE=ENFORCE` |
| Dry run, `MONITOR` | Not relaxed | Relaxed |

**Where and how it looks.** The URL (host, path, query), every header, the body and `trace_id`. The value is found as it is; hex of its UTF-8 bytes in lower or upper case; base64 or base64url at any of the three byte alignments, so also inside a larger base64 value; and any of those percent-encoded (each field holding `%` is checked again decoded).

**What it misses.** A value split across fields or parameters (scorecard cases A07, A08), split by dots inside a forged JWT (A11), double encodings (base64 of hex), base32, JSON `\u` escapes, line-wrapped base64, a change of letter case, compression. Register only values of 12 characters or more.

**The value is never kept.** The gateway stores, for each encoded form, a keyed and salted HMAC tag (keyed with a key derived from `LOG_SALT`), a keyed 30-bit anchor used to find candidate positions, and the length. Without `LOG_SALT` a reader of the database cannot test guesses against it. The value is accepted once and never returned. The refusal's log row stores no destination host or path, trace ID or category, and its rationale names the value by id only.

**Child keys.** A key issued under another key inherits every value registered above it and cannot remove or relax any of them.

---

## Wait, what about JSON Web Tokens (JWTs)?

JWTs (which typically start with `eyJ`) are extremely common and technically contain a very high-entropy signature segment natively.

Agent Guard possesses a dedicated deep-inspection parser for JWTs. It safely isolates the token, recursively scans all three decoded segments (header, payload, and signature) via `scanField()`, and then suppresses the full JWT string from the subsequent sliding-window pass to avoid double-counting. This ensures an agent can't hide _another_ secret inside a custom JWT field while preventing false positives from the JWT signature's inherently high entropy.

---

## Two enforcement points: HTTP egress and MCP tool calls

The same Shannon-entropy engine runs in two places, because the threat surface differs:

1. **Gateway (outbound HTTP).** Every request routed through `sphyr_net` — from the SDK, from
   `auto_instrument`, or from the `sphyr-mcp` proxy tool — is scanned at the Cloudflare edge across
   its URL, body, and headers (the detection described above) and, with `ENTROPY_MODE=ENFORCE`, blocked inline before it leaves (by default the hit is logged only).

2. **`sphyr-mcp` MCP interceptor (downstream tool-call arguments).** When `sphyr-mcp` wraps your
   MCP servers (`SPHYR_DOWNSTREAM` set), the arguments of every downstream tool call are scanned with
   the _same_ entropy logic **before the call is forwarded** to the tool. A high-entropy credential in
   a tool argument is blocked with `ENTROPY_BLOCKED` and never reaches the downstream server. This scan
   runs **locally inside the binary**, so it keeps working even if the gateway is unreachable, and the
   secret value itself is never transmitted. (Tool-description poisoning is scanned separately and
   blocked at registration.)

   The 12-stage gateway pipeline is HTTP-specific (URL / SSRF / DNS), so it does not apply to non-HTTP
   tool calls — argument entropy is the check that does. Control it with `SPHYR_ENTROPY_SCAN_MODE`
   (`BLOCK` default | `LOG`) and suppress known-safe values with `SPHYR_ENTROPY_ALLOWLIST`.

> The scanner `sphyr-mcp` uses (`sdk/ts/guard-entropy.ts`) is a byte-identical copy of the gateway's
> entropy engine (`src/lib/entropy.ts`), kept in sync by a drift-guard test — so the thresholds and
> behavior described above are identical in both places.

---

## PII Redaction in Audit Logs

In addition to entropy-based secret detection, Agent Guard scrubs Personally Identifiable Information (PII) from rationale strings before they are written to the D1 audit log. The following patterns are replaced with placeholder tokens:

| Pattern | Placeholder |
|---|---|
| Email addresses | `[EMAIL]` |
| Phone numbers (E.164 / North American) | `[PHONE]` |
| IPv4 addresses | `[IPv4]` |
| UUIDs | `[UUID]` |
| IPv6 addresses | `[IPv6]` |
| Credential query-string values (`?token=`, `?key=`, etc.) | `[SECRET]` |

**IPv6 redaction scope:** The IPv6 pattern requires either the full 8-group form (`2001:db8:0:0:0:0:0:1`) or at least one `::` compression marker (`2001:db8::1`, `::1`). Partial hex sequences such as port numbers (`1234:5678`) and timestamps are intentionally **not** redacted. UUID redaction runs before IPv6 redaction to ensure UUIDs are cleanly replaced as `[UUID]` rather than having their hex sub-sequences partially matched by the IPv6 pass.

---

## Dealing with Signed URLs, Test Keys, and False Positives

Agent Guard relies purely on math, which means **it cannot tell the difference between a real API key and any other equally random string** — a presigned-URL signature, an integrity hash, or an example/test key. They are information-theoretically identical.

The fix is to trust **stable context** (which service and parameter is involved — the same every request) rather than the random value itself (which changes every request). That is what allow rules do.

### 1. Built-in signed-URL allow rules (on by default)

Common cloud signed-URL formats work out of the box. A query param value is skipped by the entropy scan **only when all three hold**:

1. the destination host matches the rule's host suffix, **and**
2. every sibling param a real signed URL always carries is present, **and**
3. the value matches the format's exact shape.

| Rule | Host | Param | Required shape |
| --- | --- | --- | --- |
| AWS Signature V4 | `*.amazonaws.com` | `X-Amz-Signature` | exactly 64 lowercase hex (with `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-SignedHeaders` present) |
| GCS V4 signed URLs | `storage.googleapis.com` | `X-Goog-Signature` | exactly 64 lowercase hex (with the `X-Goog-*` siblings present) |

The full-structure + exact-shape requirement is what makes these rules safe to ship publicly: a secret stuffed into `?X-Amz-Signature=<secret>` toward an attacker-controlled bucket has the wrong shape (or missing siblings) and is **still scanned and blocked**. The tight 64-hex shape bounds any abuse to 32 bytes per request inside a fully-formed signed URL.

**Deliberately NOT built in:** AWS `X-Amz-Security-Token` (STS temporary credentials) and Azure SAS `sig` — their values are opaque variable-length base64, indistinguishable from a stuffed secret by shape. Auto-allowing them would open an exfiltration channel, so they require an explicit operator rule (below).

Built-ins can be disabled **per key** (`entropy_builtin_rules_enabled = false`) for maximum strictness.

### 2. Per-key operator allow rules

For destinations you control or trust (your own CDN's `?token=`, Azure SAS to your storage account), you can author **operator rules** scoped to a host suffix + param name, optionally with required sibling params. Rules are **per-key** (least privilege — an exception granted to one key never weakens another) and have no value-shape check: you own that risk for the host+param you declared, and every skip context is audited.

Manage them in the admin console (Allowlists → Signed-URL Allow Rules) or via the admin API:

- `GET /api/admin/allowlists/entropy-rules` — built-ins + per-key state
- `PUT /api/admin/allowlists/entropy-rules/:key_id` — set a key's rules and/or built-in toggle
- `POST /api/admin/allowlists/entropy-rules/apply-all` — apply one rule set to every key

Rule changes propagate to live agent sessions immediately (no re-handshake needed). Limits: max 100 rules per key; host suffixes match exactly or on dot-boundaries (`cdn.example.com` matches `assets.cdn.example.com`, never `evil-cdn.example.com`); query params only.

### 3. The legacy global prefix allowlist

The original mechanism — allowlisting by the **value's prefix** — still works (dashboard or `system_config.entropy_allowlist`), but it is the wrong tool for signed URLs: the random value differs every request, so a prefix never matches twice. Use it only for values whose prefix genuinely is stable (e.g. a fixed public key your agent must publish).

### 4. Hash-blind auto-learn suggestions

The weekly hardening job clusters recurring entropy blocks (production blocks **and** dry-run blocks) by stable context — destination hash + param name — and surfaces suggestions in the admin console with the evidence an operator needs: hit count, distinct keys affected, block rate against that destination, risk-score average, first/last seen.

Two privacy properties are permanent by design:

- **Hash-blind (admin surface):** for clustering and every admin/forensics surface, the destination is keyed only by its salted hash — no cleartext URL or hostname is exposed to operators, so the admin console cannot produce a human-readable browsing list. (Plaintext destination host/path are stored separately for **owner-scoped** Trace only: query strings are always stripped, high-entropy parts masked, rows purged on the ~30-day window, and accounts can disable retention entirely via privacy mode. Those owner-scoped fields are provably excluded from all admin/forensics endpoints — see `docs/API.md` Trace endpoints.)
- **Advisory only:** a suggestion never creates a rule. If you recognize the param as one of your trusted integrations, you author the matching per-key rule yourself, then mark the suggestion handled.

### 5. Use Low-Entropy Strings for Testing

If you are running integrations or writing automated tests for your agents, do not use heavily randomized strings as your mock values. Instead, use recognizable human-readable words or repeating patterns.

- **Will Be Blocked:** `sk_live_x8F2k19aBqnVpzTm4Qw` (mathematically random)
- **Will Be Permitted:** `sk_test_secret_for_testing_purposes_only` (mathematically low-entropy dictionary words)

### 6. Dry Run / Audit Mode

If you are calibrating a new agent workflow and want to surface **all** potential entropy violations without actually disrupting the agent's progress, you can set the agent's identity to `dry_run = true`.

This is also what the gateway does for every key when `ENTROPY_MODE` is unset (the default): the hit is logged and the request goes through, with no auto-pause count and no `ENTROPY_BLOCKED` notification.

In Audit Mode, Agent Guard still performs the full sliding-window entropy math. If a secret is detected, it logs a `DRY_RUN_BLOCKED` fault in the control plane telemetry for your review, but deliberately allows the outbound request to complete successfully. Dry-run blocks feed the same auto-learn clustering as production blocks, so a calibration period builds the suggestion evidence for you.
