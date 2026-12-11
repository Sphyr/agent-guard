# Performance Architecture — Sphyr Agent Guard

_This document explains the performance characteristics and design rationale of the
`sphyr_net` critical path. It exists because performance audits have repeatedly
questioned the serial I/O ordering — this document is the canonical answer._

---

## Design Principle: Security-First Ordering

Sphyr Agent Guard is a **security gateway**, not a routing proxy. The `sphyr_net` tool performs HMAC verification, DNS-over-HTTPS pinning, entropy scanning, replay detection, credit metering, and inbound safety scanning on every request. The I/O operations in the critical path are **intentionally serialized** where security invariants require it. This is not a performance defect — it is the core security architecture.

### What "Serialized by Design" Means

Each sequential `await` in `sphyr_net` exists because the **result of the previous step is a prerequisite** for the next, either as a data dependency or as a security ordering constraint. The ordering was reviewed across multiple security audits (v0.5.x through v0.6.0) and each constraint is documented inline in the source code.

---

## Critical Path — Step-by-Step with Rationale

### Phase 1: Authentication (Serial — Data Dependencies)

| Step | Operation                           | Type    | Why Serial                                                          |
| :--- | :---------------------------------- | :------ | :------------------------------------------------------------------ |
| ①    | `KV: sess:{token}`                  | KV read | Needed to extract `nonce` for HMAC verification                     |
| ②    | Timestamp window check              | CPU     | Must precede HMAC to fast-fail expired requests without crypto work |
| ③    | SHA-256 body + headers              | CPU     | Needed to build HMAC payload                                        |
| ④    | HMAC verify (current + prev secret) | CPU     | Needs `nonce` from ①, hashes from ③                                 |

**Why this cannot be parallelized:** Step ④ requires `session.nonce` from step ①.
Without the session, we use a dummy nonce and the verification always fails — but
it must still run in constant time to prevent timing-oracle attacks (see
`phases/02-hmac.ts` lines 19-22).

### Phase 2: Replay & Identity (Serial — Security Invariants)

| Step | Operation               | Type     | Why Serial                                                                                                                                                                                 |
| :--- | :---------------------- | :------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ⑤    | `KV: replay:{sig}` GET  | KV read  | Must be **blocking** to close the race between concurrent replays                                                                                                                          |
| ⑥    | `KV: replay:{sig}` PUT  | KV write | Must complete before proceeding — `waitUntil` would open a replay window                                                                                                                   |
| ⑦    | `KV: key_sess:{key_id}` | KV read  | **Must follow HMAC** — positioned after ④ to prevent unauthenticated timing probes (`phases/03-session-checks.ts` — the `key_sess:{key_id}:{agent_id}` KV read, commented 'Positioned AFTER HMAC to prevent unauthenticated timing probes')                                                                |
| ⑧    | Rate limit (2 DO RPCs)  | DO       | **Must follow HMAC** — prevents unauthenticated counter-poisoning. **Must precede D1** — prevents authenticated abusers from forcing D1 reads at scale (`phases/04-rate-limit.ts` line 23) |

**Why this cannot be parallelized:** Each step has an explicit security ordering
annotation in the source. The rate limiter's position between HMAC and D1 is
described as "load-bearing — do not move without security review."

### Phase 3: Policy Checks (Partially Parallel)

| Step | Operation                                  | Type    | Notes                                                                               |
| :--- | :----------------------------------------- | :------ | :---------------------------------------------------------------------------------- |
| ⑨    | `isGloballyPaused` + `isKeyPaused`         | KV/D1   | **Already parallelized** via `Promise.all` (line 23 of `phases/05-pause-checks.ts`) |
| ⑩    | URL parse + SSRF hostname regex            | CPU     | Instant — no I/O                                                                    |
| ⑪    | `saltedHash(hostname)`                     | CPU     | `crypto.subtle.digest` — sub-millisecond                                            |
| ⑫    | Ban check (`KV: ban:{hash}` → D1 fallback) | KV/D1   | Needs `domainHash` from ⑪                                                           |
| ⑬    | SSRF hostname regex loop                   | CPU     | Instant — no I/O                                                                    |
| ⑭    | Entropy scan                               | CPU     | **Synchronous** — no I/O, runs in microseconds                                      |
| ⑮    | DNS resolution (`resolveViaDoH`)           | KV/HTTP | Needs `urlObj.hostname` from ⑩. KV cached (5m TTL)                                  |
| ⑯    | Honeytoken config                          | KV/D1   | `getSystemConfig` — KV cached (300s TTL)                                            |

**What is already optimized:**

- ⑨ uses `Promise.all` for global and per-key pause checks
- ⑮ uses KV caching (5m TTL) to avoid DNS-over-HTTPS round-trips on repeat domains
- ⑯ uses KV read-through caching (300s TTL) to avoid D1 reads

**What has been evaluated and deemed not worth parallelizing:**

- Steps ⑫, ⑮, and ⑯ are technically independent after ⑪ and could be
  `Promise.all`'d. However:
  - On KV cache hit (the common case), each takes ~2-5ms. Parallelizing saves
    ~5ms on the happy path.
  - On KV cache miss, DNS resolution (⑮) dominates at 15-40ms. Parallelizing
    the ban check with DNS would save ~5ms of overlap.
  - The cost is increased code complexity, reduced auditability, and harder-to-
    reason-about error handling. For a security gateway where the source code is
    the primary audit artifact, **readability is a security property**.
  - The entropy scan (⑭) is pure CPU and runs synchronously in microseconds. It
    is not a parallelization candidate — it adds zero I/O wait.

### Phase 4: Billing (Serial — Conditional Dependency)

| Step | Operation                | Type     | Why Serial                                                              |
| :--- | :----------------------- | :------- | :---------------------------------------------------------------------- |
| ⑰    | `checkAndDeductKeySpend` | D1 write | Conditional — only runs if spend limits configured                      |
| ⑱    | `adjustCredits`          | D1 write | Must succeed before proxy — agent is charged before the request is sent |

**Why these are not batched:** If ⑰ fails (spend cap exceeded), ⑱ must not run.
If ⑱ fails (insufficient credits), ⑰ must be refunded. The refund paths
(`refundKeySpend`) assume independent reversibility. Batching would require
restructuring the entire refund isolation model.

### Phase 5: Proxy + Response (Inherently Serial)

| Step | Operation                          | Type | Notes                                                 |
| :--- | :--------------------------------- | :--- | :---------------------------------------------------- |
| ⑲    | `fetch(upstream)`                  | HTTP | Hard timeout: 15s. Original URL; private IPs refused.                    |
| ⑳    | Stream read with 64 KB default cap | I/O  | Chunk-by-chunk reader with stall timeout              |
| ㉑   | Inbound safety scan                | CPU  | Runs on the body buffer (up to 512 KB per-key) — fast |
| ㉒   | Safety sig (`signHmac`)            | CPU  | Signs safety metadata with session nonce              |

---

## Existing Optimizations

These patterns are already implemented and align with Cloudflare best practices:

### 1. Smart Placement (`wrangler.api.toml`)

```toml
[placement]
mode = "smart"
```

Moves Worker execution to the PoP closest to D1, reducing D1 round-trip latency
from 50-400ms (cross-region) to 5-30ms (co-located).

### 2. KV Read-Through Caching

- `getSystemConfig()` caches D1 config values in KV with 300s TTL
- `isKeyPaused()` checks KV `key_paused:{keyId}` before falling back to D1
- `resolveViaDoH()` caches DNS results in KV with 300s TTL
- Ban check reads KV `ban:{domainHash}` before falling back to D1

### 3. Non-Blocking Telemetry

All non-critical writes use `ctx.waitUntil()`:

- Security alert webhooks (`dispatchSecurityAlert`)
- Credit ledger inserts (`insertCreditLedger`)
- DNS cache writes
- Inbound fragment buffer writes
- Final success log on the happy path

### 4. Durable Object Rate Limiter

`rate-limit.ts` makes two sequential `SessionGuardDO` RPCs (`checkRateLimit()`) — one per-key quota check and one per-IP gate — replacing the previous two sliding-window KV reads + one KV write per check. The DO provides atomic fixed-window counters, eliminating the TOCTOU race and reducing KV write pressure.

### 5. Native Web Crypto

`crypto.ts` exclusively uses `crypto.subtle` — the hardware-accelerated
Web Crypto API built into the Workers runtime. No polyfills.

### 6. Module-Level Isolate Caches

`crypto.ts` maintains three module-level caches in V8 isolate memory:

**Ed25519 keys** (`_ed25519PrivKeyCache`, `_ed25519PubKeyCache`) — `Map<string, CryptoKey>`.
These keys are constant per deploy, so caching is safe. `crypto.subtle.importKey()` runs at most
once per isolate lifetime per key, saving ~1-4ms per warm request.

**HMAC secrets** (`_hmacSecretCache`) — `Map<string, string>`. Caches the decrypted
HMAC signing secret string for each `key_id`, eliminating the sequential D1 read + AES-256-GCM
decrypt on every `sphyr_net` and `usage_summary` request. HMAC secrets are immutable per
`key_id` (written once at key creation; rotation = revoke + create new `key_id`), so no TTL
is needed. Expected ~60ms improvement at p50 on warm isolates. Sentinel values (`'0'.repeat(64)`)
are never cached to allow retry on transient D1 or decryption failures.

**The HMAC key cache (`_hmacKeyCache`) was removed.** `signHmac` and `verifyHmac` now
always call `crypto.subtle.importKey()` fresh per invocation (~1-4ms cost always paid).
All production callers pass per-request/per-session/per-customer secrets — caching
these would create an isolate warm/cold timing side-channel. Security correctness takes
priority over the per-call latency saving. (Note: this is the `CryptoKey` object cache,
distinct from `_hmacSecretCache` above which caches the plaintext secret string, not the key.)

### 7. Single-Pass Entropy Scanner

`entropy.ts` accumulates shadow-zone entropy inline during the sliding-window pass,
eliminating the previous second full iteration over all tokens. For tokens shorter
than the window size (16–31 chars), `shannonEntropy()` is called once and reused for
both the per-token check and shadow accumulation (previously called twice). Saves
~3-10ms CPU on max-size payloads with many Base64 tokens.

### 8. Streaming Response Reader

The response reader (default 64 KB, configurable per-key 4 KB–512 KB):

- Reads chunk-by-chunk via `getReader()` — never buffers the full response
- Cancels the upstream connection at the limit (`reader.cancel()`)
- Has a per-chunk stall timeout (5s) to guard against Slowloris body attacks
- Protects against the 128 MB Worker memory limit

---

## Realistic Latency Budget

Measured against Cloudflare KV p99 < 5ms (post-2025 architecture) and D1 with
Smart Placement (5-30ms per query):

| Phase                 | Estimated Latency | Notes                                                                        |
| :-------------------- | :---------------- | :--------------------------------------------------------------------------- |
| Auth (①-④)            | 5-15ms            | 1 KV read + CPU crypto                                                       |
| Replay (⑤-⑥)          | 5-10ms            | 1 KV read + 1 KV write                                                       |
| Coherence (⑦)         | 2-5ms             | 1 KV read                                                                    |
| Rate Limit (⑧)        | 6-16ms            | 2 Durable Object RPCs (`SessionGuardDO.checkRateLimit()` × per-key + per-IP) |
| Policy (⑨-⑯)          | 10-30ms           | 2 checks parallelized, rest KV-cached                                        |
| Billing (⑰-⑱)         | 10-25ms           | 1-2 D1 writes (conditional)                                                  |
| **Total Gateway Tax** | **~40-95ms**      | Before upstream fetch                                                        |

### Industry Comparison

| Gateway Type                                                           | Typical p50 | Notes                                   |
| :--------------------------------------------------------------------- | :---------- | :-------------------------------------- |
| Edge routing proxy                                                     | 1-5ms       | No auth, no signing, no safety scanning |
| Feature-rich API gateway (Kong, Tyk)                                   | 8-25ms      | Auth + rate limiting + logging          |
| **Security gateway with HMAC + SSRF + DNS check + entropy + safety** | **30-80ms** | The category Sphyr Agent Guard occupies |

Sphyr Agent Guard's 40-95ms overhead is within range for a security gateway of this
feature density. The overhead beyond a simple routing proxy is the cost of:
HMAC verification, DNS-over-HTTPS pinning, KV-backed replay detection, per-key
spend cap enforcement, entropy scanning, and inbound safety scanning.

---

## SDK Baseline Benchmarks

> **Scope: CPU + local I/O floor only.** These numbers are NOT end-to-end production latency.
> See `tests/sdk/sdk-baseline.json` and `tests/sdk/sdk-baseline-python.json` for raw data and caveats.

### Measured Results (N=100, `wrangler dev` localhost, `preflight=true`)

| SDK                  | p50   | p95    | p99    | min   | max    |
| :------------------- | :---- | :----- | :----- | :---- | :----- |
| JavaScript (Node.js) | 8ms   | 10ms   | 12ms   | 5ms   | 12ms   |
| Python (3.x)         | 7.5ms | 13.9ms | 55.9ms | 5.8ms | 55.9ms |

The Python p99 spike (55ms) is TCP connection pool setup on the first hit within the timing window — not gateway overhead. Subsequent requests settled to ~7ms.

### What These Numbers Actually Measure

These benchmarks passed `preflight=true` to the SDK, which causes the gateway to run Phases 01–10 and **exit before the proxy** (Phase 11) and response (Phase 12).

**Included in measurement:**

- SDK signing (HMAC-SHA256 payload construction + signing)
- JSON-RPC envelope packaging and HTTP POST to the local gateway
- Phase 01: Timestamp window check (CPU)
- Phase 02: HMAC verification — 2× `crypto.subtle.verify` + `sha256` (CPU)
- Phase 02: Replay detection — 1 KV read + 1 KV write (local memory in `wrangler dev`)
- Phase 03: Session coherence check — 1 KV read (local memory)
- Phase 04: Rate limiting — 2 Durable Object RPCs (`SessionGuardDO.checkRateLimit()` per-key + per-IP, local memory in `wrangler dev`)
- Phase 05: Pause checks — KV/D1 reads (local memory/SQLite)
- Phase 06: URL safety + SSRF regex (CPU)
- Phase 07: Entropy scan (CPU)
- Phase 08: DoH DNS resolution — KV cached after warmup (local memory)
- Phase 09: Honeytoken check — KV/D1 (local memory/SQLite)
- Phase 10: Preflight early exit — 1 D1/KV write (local)

**Excluded from measurement:**

- Phase 11: Upstream proxy fetch (explicitly skipped by `preflight=true`)
- Phase 12: Response body scanning and safety signature
- Credit deduction via `adjustCredits` D1 write
- Key spend cap check via `checkAndDeductKeySpend` D1 write
- Real Cloudflare KV latency (replaced by local memory — actual: 2–5ms per op)
- Real D1 latency with Smart Placement (replaced by local SQLite — actual: 5–30ms per write)
- Session/credential validation (D1-backed `console_keys` lookup; amortized over the session, no external HTTPS round-trip)
- Cold DNS-over-HTTPS resolution (warmed by 5 iterations — cold hit adds ~15–40ms)

### Why the Numbers Appear Much Lower Than the Latency Budget

The pipeline performs approximately **10 KV operations** and **1–3 D1 writes** per
full request. With real Cloudflare infrastructure each of those carries real I/O cost:

| Component                                 | Local (measured) | Production (estimated) |
| :---------------------------------------- | :--------------- | :--------------------- |
| SDK signing + HTTP packaging              | ~2ms             | ~2ms                   |
| KV operations (~10 ops × 2–5ms)           | ~0.2ms (memory)  | **20–50ms**            |
| D1 log + credit write (×2)                | ~0.5ms (SQLite)  | **10–30ms**            |
| HMAC + entropy (CPU)                      | ~1ms             | ~1ms                   |
| DNS-over-HTTPS (KV cache hit)             | ~0.1ms (memory)  | **2–5ms**              |
| Session auth (D1 `console_keys`, amortized over session) | 0ms (mock)       | ~0ms (amortized)       |
| **Total (happy path, warm)**              | **~8ms**         | **~35–90ms**           |

The **40–95ms total gateway tax** in the latency budget table above remains the correct internal planning figure. The SDK baseline numbers validate that circuit-level crypto and packing overhead is negligible (~2ms), but do not represent production end-to-end reality.

### When to Replace These Baselines

Replace the baseline files with real production data once the first Worker deployment is live. Recommended approach: run the same benchmark scripts against the production MCP endpoint with `BENCH_SDK_MCP_URL` set accordingly, `preflight=false`, and a real API key. This will capture the full pipeline including proxy, billing, and real I/O.

---

## Frequently Raised Optimizations — Considered & Rejected

### "Start DNS resolution before HMAC verification"

**Rejected.** DNS requires `urlObj.hostname`, which requires URL parsing, which
happens after SSRF hostname pre-filtering. Starting DNS for unauthenticated
requests would waste DoH quota and create a DoS amplification vector where
attackers can force the gateway to issue DNS-over-HTTPS requests to
Cloudflare/Google without presenting a valid signature.

### "Parallelize rate limiting with pause checks"

**Rejected.** The rate limiter is explicitly positioned after HMAC verification
(to prevent unauthenticated counter-poisoning) and before D1 pause checks (to
prevent authenticated abusers from forcing D1 reads at scale). This ordering is
annotated as "load-bearing" in the source code. See `phases/04-rate-limit.ts` line 23.

### "Combine all D1 writes into a single batch"

**Rejected.** The credit deduction (`adjustCredits`) and spend cap check
(`checkAndDeductKeySpend`) have a conditional dependency: if the spend cap fails,
credits must not be deducted. The refund paths assume they can reverse each
operation independently. Batching would break refund isolation.

### "Cache CryptoKey imports at module level"

**Partially implemented.** Ed25519 keys (`_ed25519PrivKeyCache`, `_ed25519PubKeyCache`)
are cached at module level — they are constant per deploy and safe to cache. The HMAC
key cache (`_hmacKeyCache`) was removed: all production callers of `signHmac`/`verifyHmac`
pass per-request/per-session/per-customer secrets, making caching a timing side-channel
risk. The ~1-4ms importKey cost is now always paid for HMAC operations. Security
correctness takes priority. See Existing Optimizations §6.

### "Combine session + replay into a single KV JSON object"

**Rejected.** The replay key must be keyed on `sig` (to detect replays of the same
signature). The session is keyed on `sess_token`. They have different key spaces
and different TTLs. Combining them is architecturally impossible.

---

## KV Write Budget

On the Cloudflare Free plan, KV is limited to **1,000 writes/day**.

A successful `sphyr_net` request performs **0-2 KV writes** (both replay cache and rate limit counters have moved to Durable Object storage, significantly reducing KV write pressure):

1. `frag:{sess_token}` — inbound fragment buffer (via `waitUntil`, conditional)
2. `dns:<saltedHash>` — DNS cache (via `waitUntil`, conditional on cache miss)

> **Note:** Replay cache (`sig:*` entries via `SessionGuardDO.claim()`) and rate limit counters (`rps:*`) are both stored in `SessionGuardDO` Durable Object storage — neither writes to KV. See `src/durable-objects/session-guard.ts`.

A `usage_summary` call performs **0 KV writes** — its replay protection uses `SESSION_GUARD` Durable Object (`claim()` with a 300s TTL, matching `TIMEOUTS.CLOCK_SKEW_WINDOW_SEC`).

This means the free tier KV write limit is only consumed by fragment buffering and DNS cache misses. Under typical workloads the effective request ceiling is well above **~500 requests/day**. This is a platform constraint, not a code deficiency.
On the paid plan ($5/month), writes cost $5.00 per million — approximately
$0.015 per 1,000 requests.

---

## When to Revisit This Document

- If Cloudflare introduces D1 read replication (reduces D1 read latency globally)
- If Cloudflare introduces Durable Object-based replay dedup
- If p95 gateway latency exceeds 150ms as measured via production telemetry
- If a new feature adds I/O to the critical path

---

### Security Headers Overhead

`securityHeadersMiddleware` (A6) sets 6 response headers (HSTS, Permissions-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Content-Security-Policy) on every response — approximately 250 bytes of header data. This is synchronous string assignment with no I/O and no measurable latency impact on the critical path.

---

_Last updated: 2026-04-29 — accuracy pass: re-anchored gateway phase citations to `src/mcp/gateway/phases/`, fixed duplicate section numbering. Note: scheduled cron jobs (weekly hardening, overage reconciliation, shadow-token scan, stale-event check) now run via GitHub Actions rather than Cloudflare scheduled triggers — the critical-path latency analysis above is unaffected._
