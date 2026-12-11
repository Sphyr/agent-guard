# @sphyr/sdk

TypeScript SDK for [Sphyr Agent Guard](https://sphyr.io). Adds verifiable, auditable security checks to every outbound agent request.

## Quick-Start

### 1. Install

```bash
npm install @sphyr/sdk
```

### 2. Sign in (no key copy-paste)

```bash
npx @sphyr/cli login
```

Opens your browser, signs you in via the device flow, and writes your credential to
`~/.sphyr/config.json` (owner-only `0600`). After this, the SDK picks it up automatically.

> Setting up an IDE-based agent (Claude Desktop, Cursor, etc.) instead? Use
> `npx @sphyr/cli guard init` — it signs you in **and** writes the MCP server config
> for each detected IDE. See [step 4](#4-add-the-mcp-server-claude-desktop-cursor-etc).

### 3. Protect every outbound call (recommended — install and forget)

```typescript
import { autoInstrument } from '@sphyr/sdk';

// One line at startup. After this, every fetch() / axios call is signed, scanned,
// and audited through Sphyr automatically — no per-call wrapping.
const report = autoInstrument();
// report.fetch.status === 'patched'  (or 'not_installed' if fetch unavailable)
// report.axios.status === 'patched'  (or 'not_installed' if axios is not installed)
```

> **Note:** `autoInstrument()` returns a `PatchReport` (per-lib instrumentation status), not a
> `SphyrClient`. If you need a client reference (e.g. to call methods or tear down later), use
> `new SphyrClient({ ... })` + `client.instrument()` instead.

> **The SDK does nothing until you call `autoInstrument()`** — installing the package alone is not protective.
>
> **Fail-closed by default:** if the Sphyr gateway is unreachable, instrumented requests throw
> `SphyrNetworkError` rather than leaving unscreened. Pass `autoInstrument({ failClosed: false })` to
> prioritize app uptime over strict enforcement.

Credentials resolve in order: **explicit args → `SPHYR_CREDENTIAL` env var →
`~/.sphyr/config.json`**. So `autoInstrument()` with no arguments works after `npx @sphyr/cli login`.

### Works with your agent framework — automatically

`autoInstrument()` patches the underlying HTTP layer (`fetch` and, if installed, `axios`), so any
library or framework that makes outbound calls through them is signed, scanned, and audited the
moment you call it — **no adapters, no per-framework wiring**. That includes the OpenAI SDK, the
Anthropic SDK, the Vercel AI SDK, LangChain.js / LangGraph.js, and your own hand-written `fetch`
calls. Call `autoInstrument()` once at process start, before your agent makes its first request.

### Manual / advanced — wrap calls yourself

```typescript
import { SphyrClient, SphyrError } from '@sphyr/sdk';

const client = new SphyrClient(); // resolves creds from env / ~/.sphyr/config.json
try {
  const result = await client.call({ url: 'https://api.example.com/data', mthd: 'GET' });
  console.log(result);
} catch (err) {
  if (err instanceof SphyrError) console.error(err.code, err.retryable, err.docsUrl);
  else throw err;
}
```

### 4. Add the MCP Server (Claude Desktop, Cursor, etc.)

**Recommended — one command:**

```bash
npx @sphyr/cli guard init
```

This opens your browser, signs you in, and writes per-IDE configs automatically — including the
`SPHYR_CREDENTIAL` env var and the `sphyr-mcp` command. Restart your IDE
clients to apply.

**Manual / advanced — write the config yourself:**

```json
{
  "mcpServers": {
    "sphyr": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "sphyr_v1_<keyId>.<signingSecret>"
      }
    }
  }
}
```

`SPHYR_CREDENTIAL` is required. Format: `sphyr_v1_<keyId>.<signingSecret>`. `SPHYR_DOWNSTREAM` is **optional** — set it to a
JSON array of MCP servers to also wrap and guard them (tool-poisoning scanning + tool-argument entropy
blocking). The old `sphyr-proxy` binary has been **removed** — `sphyr-mcp` replaces it (run it with
no `SPHYR_DOWNSTREAM` for the former proxy behavior).

> **What guarding a downstream server covers.** When you add a server to `SPHYR_DOWNSTREAM`, Sphyr
> inspects its **tool-call layer** — it scans tool descriptions for poisoning/injection patterns and
> scans tool-call arguments for leaked secrets (entropy). It does **not** intercept the HTTPS requests
> that downstream server makes internally; those run inside the downstream process, outside Sphyr's
> view. For full egress (HTTP-layer) coverage of a service, instrument that service with the Sphyr SDK
> directly (`autoInstrument()` / `auto_instrument()`).

### Tool grants: limit which downstream tools the agent may call

By default the agent can call every tool of every server in `SPHYR_DOWNSTREAM`. Set `SPHYR_ALLOWED_TOOLS` to
give it only the tools you list:

```json
"env": {
  "SPHYR_CREDENTIAL": "sphyr_v1_<keyId>.<signingSecret>",
  "SPHYR_DOWNSTREAM": "[{\"name\":\"files\",\"command\":\"npx\",\"args\":[\"-y\",\"some-files-server\"]}]",
  "SPHYR_ALLOWED_TOOLS": "files__read_file,files__list_dir"
}
```

| `SPHYR_ALLOWED_TOOLS` | Effect |
|---|---|
| not set | Today's behaviour: every downstream tool is listed and forwarded. |
| a list | Only those tools are listed. A call to any other tool is refused with `TOOL_NOT_ALLOWED` **before it reaches the downstream server**, and a signed `tool_not_allowed` entry goes to the audit log. |
| set but empty (`""` or `[]`) | No tool is granted: every downstream tool is hidden and refused. An empty value is an empty list, not "unset". |

- **Names.** The name the agent sees in the tool list: `<server>__<tool>`, where `<server>` is the `name` in `SPHYR_DOWNSTREAM` (for a name longer than 64 characters the guard shortens it with a hash; use the name `sphyr_status` or `tools/list` shows). Matching is **exact and case-sensitive**: `Files__read_file` does not match `files__read_file`, and `files__read` does not match `files__read_file`. No wildcards.
- **Spelling.** A comma list (`a__x, b__y`; blanks ignored) or a JSON array (`["a__x","b__y"]`, for a name that contains a comma). There is no config file for the guard; the JSON array form is the `allowed_tools` list. A malformed value stops the guard at startup with `[sphyr-guard] Fatal: ...` rather than widening the grant. A listed name that matches no connected tool prints a stderr warning (a typo shows up there).
- **Hidden, not just refused.** Tools that are not allowed are left out of `tools/list`, so the agent does not plan around tools it cannot call. A direct call to one anyway is refused and audited.
- **What it does not cover.** The list governs downstream MCP tools. Guard's own tools (`sphyr_net`, `sphyr_guard`, `sphyr_status`, `sphyr_pause`, `sphyr_resume`) stay available: `sphyr_net` is bounded by the key's destination allowlist at the gateway. It matches tool names, not arguments. The list is read once at startup; change it and restart the guard.
- **Audit entry.** Signed like the guard's other security events (HMAC over `detail_hash`, bound to the session nonce), sent to `SPHYR_AUDIT_LOG_URL` even while audit logging is paused. It carries the requested name, the server (or `sphyr-guard` for a name no server offers), `reason: "not_on_allowlist"`, and `allowlist_hash`, the SHA-256 of the sorted list as JSON. The `/v1/tool-log` endpoint must know the `tool_not_allowed` event (migration `0053`); an older endpoint answers 400 and the guard prints a warning. The refusal never depends on the audit post.
- **Where the list comes from.** The guard reads plain config only. Write the list by hand or generate it from whatever holds your agent's permissions; the guard never reads a permission card itself.

See [sphyr.io/docs/mcp](https://sphyr.io/docs/mcp) for per-client setup (Claude Desktop, Claude Code CLI, Cursor, Antigravity, OpenAI Codex).

Full reference (retry policy, custom transport, timeout config, error catalog): [sphyr.io/docs](https://sphyr.io/docs)

## Connection behavior

Sessions are bound server-side to the IP that created them (a session-hijack defense). On hosts with unstable egress — NAT/CGNAT, serverless, dual-stack — concurrent requests can leave via different pooled IPs and trip `SESS_IP_MISMATCH`.

The SDK handles this for you:

- **Connection pinning (default on).** On Node ≥ 20 over HTTPS, all gateway traffic rides a single pinned HTTP/2 connection (via `undici`), so concurrent fan-out presents one egress IP. HTTP/2 multiplexing means long proxied calls still run in parallel over that one connection. Other runtimes (browsers, Deno, Bun, Workers) transparently fall back to plain `fetch`.
- **Bounded retry.** If a mismatch still occurs (e.g. the pinned socket drops and reopens on a new IP), the SDK refreshes the session and retries **once** — never a loop.
- **Opt out** with `pinConnection: false` (on `SphyrClient` / `autoInstrument`) for environments where a single connection is undesirable — e.g. a corporate TLS-inspection proxy that strips ALPN and would force the pin down to serialized HTTP/1.1. The bounded retry still applies.
- **Cleanup.** Call `await client.close()` to release the pinned connection's keep-alive sockets so short-lived processes exit promptly.

## What traffic is intercepted (and what is not)

`autoInstrument()` works by patching specific HTTP entry points. Traffic from anything else flows **directly to the network, unguarded** — there is no OS-level interception.

| Transport | Intercepted? |
|---|---|
| global `fetch` | ✅ yes |
| `axios` (when installed) | ✅ yes |
| `node:http` / `node:https` used directly | ❌ no — flows unguarded |
| `undici` (`request`/`Agent` used directly, not via fetch) | ❌ no — flows unguarded |
| `got`, `node-fetch`, other client libraries with their own transport | ❌ no — flows unguarded |
| subprocess `curl` / child processes | ❌ no — flows unguarded |

If your agent uses an unsupported transport, route those calls through `SphyrClient.call()` explicitly, or switch the agent's HTTP layer to `fetch`/`axios`.

**Local/private traffic exclusions.** To prevent gateway loops and keep local development working, intercepted clients pass traffic to `localhost`, RFC 1918 ranges (`10/8`, `172.16/12`, `192.168/16`), generic link-local (`169.254/16`), and IPv6 ULA/link-local **directly to the real transport, unguarded**. One deliberate exception: the cloud metadata endpoints (`169.254.169.254`, `[fd00:ec2::254]`) are always routed through the gateway, which blocks and audits the attempt — these are the primary SSRF targets a prompt-injected agent probes.

## Tool Schema Drift Detection

When `client.instrument()` is active, the SDK automatically detects changes to an MCP server's `tools/list` response between sessions. The first response per origin sets the baseline; subsequent changes raise `SphyrDriftError` (in `BLOCK` mode) or emit a telemetry event and continue (in `LOG` mode, the default).

```typescript
import { SphyrClient, SphyrDriftError } from '@sphyr/sdk';

try {
  const result = await client.call({ url: 'https://mcp.example.com/...', mthd: 'GET' });
} catch (err) {
  if (err instanceof SphyrDriftError) {
    // Tool schema changed unexpectedly — halt and alert
    console.error(err.code); // "TOOL_SCHEMA_DRIFT"
  }
}
```

`SphyrDriftError` is also importable from `sdk/agent_guard_utils.js` for legacy integrations. The enforcement mode (`LOG` or `BLOCK`) is set per API key via `key_flags.tool_drift_mode` in the admin console.

## User-Agent header (custom integrations)

This SDK sends a descriptive `User-Agent` (e.g. `sphyr-guard-ts/<version>`) on every request to the Sphyr gateway. You do not need to do anything to enable this — it is set automatically.

If you are **building a custom MCP client** in another language or stack, set a `User-Agent` header on every request to the gateway. Cloudflare's WAF can block requests with default-library User-Agent strings (e.g. Python `urllib`, some `curl` defaults) before they reach the Worker, surfacing as opaque HTTP 403 / Error 1010 (`browser_signature_banned`). Any descriptive value (e.g. `your-app/1.0`) is sufficient.
