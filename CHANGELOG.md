# Changelog

## Unreleased — 2026-12-09 — Grants per skill

**One child key per skill.** To give a skill its own limits, issue a child key for it with
`admin_set_key_lineage` and its own hosts, and label it with `skill`. The skill gets only what its
key allows, and the guard that runs it gets only its tools. Every signed record of the key, and a
cancellation of it, carries the `skill` label. A label is only allowed on a child key
(`SKILL_ON_ROOT_KEY` otherwise): a root key holds the whole grant, so a label on it would separate
nothing. A host that runs every skill under one key cannot separate them; MCP calls do not say which
skill made them. Run bundles carry the label too. Migration `0055` adds the column.

## Unreleased — 2026-12-09 — Key lineage stays within one user

**Same user only.** `admin_set_key_lineage` now refuses to issue a key under a key of a different
user, with `LINEAGE_CROSS_USER`. A cross-user link stored before this change is never followed: the
child's session is refused with the same code, and the parent's pause, revoke, spend cap,
allowlist and registered values do not reach the other user's key. A cancellation record, and the
console revoke response, list only the revoking user's keys.

## Unreleased — 2026-12-09 — Proof of cancellation

**Signed cancellation.** When a key is paused or revoked, by an operator, from the console, or
automatically (honeytoken, repeated signature failures or secret-scan blocks, the circuit breaker),
the gateway now signs one cancellation record: the key, every key issued under it at that moment,
the time, and whether it was a pause or a revoke. Same key and canonical form as action records. Its
id is the hash of what was signed.

**Every later refusal points at it.** A refused request from the key, or from any key issued under
it, carries the cancellation's id in its error body and its signed record (`cancellation_id`). A key
issued under the cancelled key afterwards is refused through its parent chain and points at the same
record. `emergency_stop` and the console revoke return the record; `admin_get_cancellations` reads it
later. Resuming a key keeps the record.

**Offline check.** `verifyCancellationLocally` in the TypeScript SDK, and
`examples/run-bundle/verify-run-bundle.mjs` given a cancellation file; a run bundle can carry the
cancellations its refusals point at. The Python SDK does not verify them yet.

**Database.** Migration `0054` adds the `key_cancellations` table. Apply it before deploying the API
Worker.

## Unreleased — 2026-12-09 — Tool grants: the MCP proxy refuses tools that are not on a list

**Tool grants.** The TypeScript MCP proxy (`sphyr-mcp`) can now be given the list of downstream
tools an agent may call, in `SPHYR_ALLOWED_TOOLS` (a comma list or a JSON array of
`<server>__<tool>` names). Tools off the list are hidden from the agent's tool list, and a call to
one is refused before it reaches the downstream server, with a signed entry in the audit log. Names
match exactly, case included. An empty list refuses every downstream tool. With the variable unset
nothing changes. It matches tool names, not arguments, and does not cover the proxy's own
`sphyr_net` tool, which the key's destination allowlist limits. The Python SDK has no MCP proxy, so
it has no tool grants.

**Database.** Migration `0053` lets the audit table store the new `tool_not_allowed` event. Apply it
before deploying the API Worker.

## Unreleased — 2026-12-09 — Shared budget: a child key spends from its parent's cap

**Shared budget.** A key issued under another key now spends from every cap above it. Each request
is charged to the key's own spend cap and to every ancestor's in one all-or-nothing database
statement, so a parent capped at 10 credits allows 10 requests in total across all the keys under
it, even when they run in parallel. A key without a cap adds no limit of its own; the keys above it
still apply.

**Named in the record.** A request refused because an ancestor's cap is reached gets
`KEY_BUDGET_EXCEEDED` with a signed record whose `ancestor_key_id` names that ancestor. A refund
(upstream error, blocked redirect, inbound block) goes back to every key that was charged. Keys with
no parent behave as before. The hourly cap stays per key. No database migration.

## Unreleased — 2026-12-09 — Registered secrets: an exact block for values a key must never send

**Registered secrets.** An operator can register exact values (an API key, a password, a private
key) that a key must never send out, with the admin tool `admin_register_secret` or, locally, with
`scripts/secrets-local.mts`. Any later request of that key, or of any key issued under it, that
carries one in the URL, a header, the body or the trace ID is refused with
`REGISTERED_SECRET_BLOCKED` and a signed record. The value is found as it is, hex encoded, base64 or
base64url encoded (alone or inside a larger base64 value) and percent-encoded. It is always enforced:
`ENTROPY_MODE`, dry run and monitor modes do not relax it, and a child key cannot remove what a key
above it registered.

**The value is never stored.** The gateway keeps keyed, salted fingerprints of each encoded form,
derived from `LOG_SALT`, and the refusal's log row leaves out the destination, trace ID and category.
The value is accepted once and never returned.

**Measured.** With the secrets the scorecard's 16 exfiltration cases carry registered, 13 of 16 are
refused (the 3 misses split the secret across parameters or dots) and 0 of 201 legitimate requests
are blocked. See `docs/SCORECARD.md`. Database migration `0052_registered_secrets.sql`.

---
## Unreleased — 2026-12-09 — One file per run, verified offline

**Run bundles.** All the signed records of one session (forwarded and refused) can be put in one
file and checked offline with `node examples/run-bundle/verify-run-bundle.mjs <file>`, using only the
keys in `public-keys/`. An edited, removed or moved record makes the check fail. Records move to
version 3, adding `session_ref`, `seq` (the record's place in its session) and `scope`; versions 1 and
2 still verify. The file has no signature of its own and cannot show that nothing happened after its
last record: see `docs/RUN-BUNDLE.md`.

---
## Unreleased — 2026-12-09 — Child keys that can only be narrower, with a named owner

**Child keys.** An operator can issue a key under a parent key with the admin tool
`admin_set_key_lineage`. A child can only be narrower: the tool refuses a child whose destination
allowlist reaches a host that the parent, or any key above it, cannot. Each time the child starts a
session the chain is checked again as it is then, so narrowing a parent narrows every key under it,
and pausing or revoking a key stops every key under it. Chains are at most 8 keys deep.

**Owner on every record.** A key can carry an owner (a person or team) and the fingerprint of the
card it was issued from. Both are copied into every signed record, which moves to version 2. Version
1 records still verify. A key with no parent behaves exactly as before. Database migration
`0051_key_lineage.sql`.

---
## Unreleased — 2026-12-09 — Refusal receipts no longer carry the session token

**Refusal receipts.** `denial_proof.payload.session_id` is now a salted reference to the session
(64 hex characters), not the session token. The token is a bearer credential, and a receipt is meant
to be handed to others. The signed form is unchanged, the same 5 keys in the same order, so every
verifier (`POST /v1/verify-denial`, `verifyDenialProofLocally`, `verify_denial_proof_locally`) keeps
working without a change, and receipts issued earlier still verify.

**Upgrade note.** If your code read `session_id` from a receipt as a session token, use the token
your client already holds instead. Receipts issued before this change contain the token: treat them
as sensitive until that session has expired.

---
## Unreleased — 2026-12-09 — Entropy scan is monitor-by-default; correctly encoded non-ASCII URL paths pass

**Entropy scan.** The scan now blocks only when the gateway variable `ENTROPY_MODE` is exactly
`ENFORCE`. Unset, or any other value, it records the hit in the request log and lets the request
through. Reason, from the 237-case scorecard (`docs/SCORECARD.md`): the scan wrongly blocked 75 of
201 legitimate requests, 56 of 78 that carried the agent's own credential, and caught 9 of 16
exfiltration cases. In the default configuration 0 of 201 legitimate requests are wrongly blocked
and 20 of 20 destination attacks are still blocked.

**Secrets in upstream responses.** The same switch now covers the secret check on upstream
responses. For a key whose `inbound_safety_mode` is `BLOCK` (the default), a suspected secret in a
response is logged and the response is returned, unless `ENTROPY_MODE` is `ENFORCE`. Prompt-injection
findings still block under `BLOCK`; `REPORT` and `QUARANTINE` are unchanged.

**URL paths.** A correctly percent-encoded non-ASCII path or query (such as `/caf%C3%A9`) is
allowed. Raw non-ASCII in the path or query, and percent-encoded control characters, are still
refused with `INVALID_URL`.

**Upgrade note.** If you relied on the entropy block, on requests or on responses, set `ENTROPY_MODE = "ENFORCE"`.

---
## v2.0.0-beta.1 — 2026-05-29 — One MCP tool, per-call enforcement, fail-closed by default

**One clean MCP tool.** `sphyr-proxy` and `sphyr-guard` are now a single `sphyr-guard` binary.
`SPHYR_DOWNSTREAM` is optional — without it you get the `sphyr_net` guarded-HTTP tool (the former
proxy); with it, `sphyr-guard` also wraps your existing MCP servers. The old `sphyr-proxy` binary has
been **removed** — update your MCP config to `sphyr-guard` (it's a drop-in replacement).

**Stops secret exfiltration through MCP tools.** When wrapping downstream servers, `sphyr-guard` now
scans tool-call **arguments** for credentials/secrets and **blocks the call before it reaches the
tool**, not just after. (Tool-description poisoning blocking is unchanged.)

**Breaking: fail-closed by default.** If the Sphyr gateway is unreachable, auto-instrumented requests
now **block** instead of passing through unscreened — the right default for a security product. To
keep the old uptime-first behavior, pass `failClosed: false` (Node) / `fail_closed=False` (Python).
Manual `.call()` is unaffected. Running out of credits already blocks and is unchanged.

**One-command sign-in.** `npx sphyr-guard login` signs you in via your browser and stores credentials
in `~/.sphyr/config.json` (owner-only `0600`). After that, `auto_instrument()` / `autoInstrument()`
work with **no arguments** — no copy-pasting keys. Precedence is explicit args → `SPHYR_*` env vars →
config file. Note: the SDK only protects traffic once you call `auto_instrument()`.

**SDK versions:** `@sphyr/sdk@2.0.0-beta.1`, `sphyr-sdk==2.0.0b1`.

---

## v1.1.0-beta.1 — 2026-05-28 — Self-Contained Denial Receipts

**New: receipts now embed the signing public key.** Every `denial_proof` envelope returned by the gateway now includes `public_key` (SPKI base64) and `key_url` (pointer to the durable public archive at `github.com/Sphyr/agent-guard/public-keys`). Receipts are independently verifiable using only the receipt itself and a standard Ed25519 verifier — no network call to Sphyr required, even after key rotation or service discontinuation.

**New SDK helpers:**
- TypeScript `@sphyr/sdk@1.1.0-beta.1` — `verifyDenialProofLocally(proof)`
- Python `sphyr-sdk==1.1.0-beta.1` — `verify_denial_proof_locally(proof)`

Both helpers use the embedded public key, run entirely offline, and return a structured result rather than throwing.

**New: public key archive.** `github.com/Sphyr/agent-guard/public-keys/` mirrors every signing key with a signed Git tag. The archive is the durable trust anchor: if Sphyr discontinues operations, customers can continue verifying receipts using the archived keys.

**Backward compatibility:** Receipts issued before Phase 134 do not have `public_key`/`key_url`. SDK helpers return `MISSING_PUBLIC_KEY` for these — fall back to `POST /v1/verify-denial` with the public key from `/.well-known/sphyr-signing-key.json`. No on-the-wire breaking change.

---

## Post-launch patch — 2026-05-22

### TypeScript SDK

- **Fixed: instrumented POST requests (and any request with headers) failed silently before reaching the gateway.** A Zod v4.3.6 regression (`z.record(valueSchema)` single-argument form crashes at runtime) caused `SphyrClient.call()` to throw `TypeError: Cannot read properties of undefined (reading '_zod')` on the client side. The request never left the process. The fix is in `sdk/contract/schema.ts`; rebuild your bundle or reinstall `@sphyr/sdk` to pick it up.

---

## v1.0.0-beta.1 - 2026-05-22

First public release of Sphyr Agent Guard. This is a beta — the API is stable and the product is ready for real workloads, but we're gathering feedback before declaring 1.0.0 stable.

**What ships in this release:**

- **Gateway pipeline** — 12-phase request pipeline enforcing HMAC signatures, rate limits, IP allowlists, URL safety, entropy checks, DNS pinning, honeytoken detection, and credit-based spend controls
- **SDKs** — Python (`sphyr-sdk`) and TypeScript (`@sphyr/sdk`) with HMAC signing, tool schema drift detection, and auto-instrumentation
- **Security hardening** — independent security review fully remediated; IPv6 allowlist validation, KV cache integrity, tool drift memory cap, CI/CD least-privilege, redirect forensics, user ID pseudonymization
- **Test coverage** — ~400 tests across 6 workspaces including mutation testing on cryptographic primitives and architecture invariant tests
- **Supply chain** — SBOM (CycloneDX), Dependabot, secret scanning, SAST, nightly drift detection

Report issues at [sphyr.io/security](https://sphyr.io/security) or via GitHub Issues.
