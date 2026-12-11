# Changelog

All notable changes to the `@sphyr/sdk` TypeScript SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added

- **Skill labels.** Records and cancellations of a child key issued for one skill carry the
  optional signed field `skill`; they verify with the existing functions, and records without it
  verify as before. `buildRunBundle` copies `skill` into the bundle header when the records carry
  it, `verifyRunBundle` requires every record to match it (`HEADER_MISMATCH`, field `skill`), and
  the summary carries `skill` when present. `RunBundle.skill?` and `RunBundleSummary.skill?` added.
- **Cancellation records.** `verifyCancellationLocally(cancellation, { trustedPublicKey? })`
  checks a gateway cancellation record offline (signature, every field, `descendants` matching
  `descendant_count`, and `cancellation_id` equal to the payload hash; returns the descendant list),
  and `cancellationIdOf(payload)` computes the id. Types `Cancellation`, `CancellationPayload`,
  `CancellationVerifyResult`. A refusal record may carry the new optional signed field
  `cancellation_id`; records without it verify as before. Run bundles may carry `cancellations`:
  `buildRunBundle(records, { cancellations })` keeps the ones the session's records point at, and
  `verifyRunBundle` reports `CANCELLATION_INVALID` and `CANCELLATION_MISMATCH`; its summary gains
  `cancellations` and `unresolvedCancellations` (an added field on the summary object).
- **Tool grants in `sphyr-mcp` (`SPHYR_ALLOWED_TOOLS`).** Optional list of the downstream tools an
  agent may call: a comma list or JSON array of `<server>__<tool>` names, matched exactly and
  case-sensitively. Unset keeps today's behaviour. When set, tools not on the list are left out of
  `tools/list`, and a call to one is refused with `TOOL_NOT_ALLOWED` before it reaches the
  downstream server and audited as a signed `tool_not_allowed` event (HMAC over `detail_hash`, sent
  even while audit logging is paused). A set but empty value refuses every downstream tool. A
  malformed value stops the guard at startup. `sphyr_net` and guard's control tools are not
  governed. `parseAllowedTools` is exported from `guard-config`. The audit endpoint must know the
  event (API migration `0053`); an older endpoint returns 400 and the guard warns. TypeScript only:
  the Python SDK has no MCP guard.

- **Run bundles.** `buildRunBundle(records, { sessionRef? })` puts one session's records in order in
  one file; `verifyRunBundle(bundle, { k1: spki })` checks it offline: every record signed by a
  trusted key, one session, and the numbers 1..n in order (an edited, removed or moved record
  fails). See `docs/RUN-BUNDLE.md`.
- **Records v3.** `verifyRecordLocally` accepts version 3 (`session_ref`, `seq`, `scope`); versions 1
  and 2 still verify.

## [2.0.0-beta.3] - 2026-07-02

### Fixed

- **`SESS_IP_MISMATCH` on concurrent fan-out.** Concurrent requests previously opened parallel
  sockets that, on NAT/CGNAT/multi-homed hosts, could egress from different IPs — tripping the
  server's session-IP binding (first request succeeded, the rest failed). Gateway traffic is now
  pinned to a single HTTP/2 connection (Node ≥ 20, HTTPS; via `undici`), so concurrent calls share
  one egress IP while HTTP/2 multiplexing keeps long proxied calls parallel. Additionally, `sphyrNet`
  now refreshes the session and retries **once** on `SESS_IP_MISMATCH` (bounded, mirroring the
  existing `SESS_INVALID` retry). Non-Node runtimes fall back to plain `fetch` + the retry backstop.
  No server change.

- **Replay-cache collision on rapid identical requests.** `sphyrNet` now defaults `traceId` to a
  fresh UUIDv4 per request when the caller doesn't supply one. Because the per-request signature's
  only other per-call variance is `ts` (one-second granularity), two byte-identical requests to the
  same URL within the same second previously produced an identical signature and the second was
  rejected by the gateway's replay cache (`SIG_INVALID`). A per-request `traceId` (a signed,
  transmitted field) makes each signature unique. No server change. Explicit `traceId` values are
  passed through unchanged.

### Added

- **`pinConnection` option and `close()`.** `SphyrClient` and `autoInstrument()` accept
  `pinConnection` (default `true`); set it `false` to disable single-connection pinning (e.g. behind
  a TLS-inspection proxy that strips ALPN h2). `AgentGuardClient.close()` releases the pinned
  connection's keep-alive sockets so short-lived processes exit promptly. New runtime dependency:
  `undici` (lazily imported on Node only; externalized from the bundle; browser builds stub it out).

- **Handshake prewarm at `autoInstrument()`.** The session handshake now begins at instrumentation
  time (fire-and-forget, non-blocking) so the first real request no longer pays the full handshake
  round-trip. Opt out with `autoInstrument({ prewarm: false })`. Failures are silent — the lazy
  path still establishes the session on first request.

### Changed

- **MINOR BREAKING CHANGE** (`guard-verify --json`): `handshake.balance` is now always present in
  the `--json` output and is `null` when the balance is unavailable (previously the key was omitted
  entirely when null/unavailable). Consumers that checked `'balance' in handshake`
  for key presence must now check `handshake.balance !== null` instead. The numeric-balance case is
  unchanged: when the balance is available, `handshake.balance` is a number.

  **Approved by** (reverses omit-on-null decision in favor of
  explicit-null JSON consistency across the schema contract).
