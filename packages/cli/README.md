
# @sphyr/cli

Sphyr platform CLI. Currently ships Agent Guard commands; additional product groups will be added as they launch.

Part of the [Sphyr Agent Guard monorepo](../../README.md).

## Commands

```
sphyr login              Sign in to Sphyr (device flow — writes ~/.sphyr/config.json)
sphyr guard init         Interactive setup wizard — writes IDE MCP configs
sphyr guard verify       Connectivity check (delegates to @sphyr/sdk sphyr-mcp)
sphyr guard run          STDIO↔HTTP bridge — used directly in IDE MCP config entries
```

> **`sphyr guard verify`** delegates to the `sphyr-mcp` binary from `@sphyr/sdk` — it performs
> a real HMAC handshake and `agent_guard_up` round-trip, reports gateway reachability and
> per-library instrumentation status, and supports `--json` for CI output.

## Installation

Designed to be used via `npx` without a permanent install:

```bash
npx @sphyr/cli login
```

To install globally:

```bash
npm install -g @sphyr/cli
```

## Quick start — Claude Desktop setup

The recommended way to configure Claude Desktop is to run the interactive setup wizard, which writes the correct config automatically:

```bash
npx @sphyr/cli guard init
```

The wizard writes a config entry that routes through the `sphyr-mcp` command from `@sphyr/sdk`, which signs every outbound request with HMAC. The resulting entry looks like:

```json
{
  "mcpServers": {
    "sphyr": {
      "command": "npx",
      "args": ["-y", "-p", "@sphyr/sdk", "sphyr-mcp"],
      "env": {
        "SPHYR_CREDENTIAL": "your-credential"
      }
    }
  }
}
```

`SPHYR_DOWNSTREAM` is optional — add a JSON array of MCP servers to also wrap and guard them
(tool-poisoning + tool-argument-entropy blocking). The old standalone `sphyr-proxy` binary has been
**removed**; `sphyr-mcp` replaces it (`init` rewrites any legacy `sphyr-proxy` and `sphyr-guard` IDE entries automatically).

> **Note:** The `init` wizard configures the unified SDK binary (`sphyr-mcp` from `@sphyr/sdk`). The `sphyr guard run` command in *this* CLI package is a simpler STDIO↔HTTP bridge intended for development and advanced manual setups.

## Sign in for SDK use (`login`)

If you are using the Python or TypeScript SDK directly (not just the IDE MCP integration), run:

```bash
npx @sphyr/cli login
```

This runs the device flow and writes your credential to `~/.sphyr/config.json` (owner-only `0600`).
The SDKs then auto-load it — `auto_instrument()` / `autoInstrument()` work with no arguments and no
manual key copy-paste. Credential precedence: explicit args → `SPHYR_*` env vars → `~/.sphyr/config.json`.

## Headless environments (SSH, containers, CI)

If you are running in a terminal without a browser — SSH session, Docker container, GitHub Codespaces, or a CI environment — use the device flow:

```bash
npx @sphyr/cli guard init
```

The wizard will print a short authorization code (e.g. `J3K9-M7PQ`) and a URL:

```
◆  Authorization code: J3K9-M7PQ
→  Open: https://console.sphyr.io/device
```

Open the URL on any device, log in with GitHub if prompted, enter the code, and click **Authorize**. The CLI will detect the approval within 5 seconds and write your IDE configs automatically.

`sphyr guard init` also auto-detects headless environments: if `stdin` is not a TTY (e.g., piped input or a non-interactive shell), the device flow starts automatically.

### Behind a corporate NAT or VPN

If many users on your network run `sphyr guard init` from a shared egress IP (corporate VPN, NAT'd office network, CI fleet, GitHub Codespaces region), the API may transiently rate-limit polling requests from that IP and respond with `HTTP 429 Too Many Requests` and a `Retry-After` header. The CLI handles this automatically: it sleeps for the server-specified duration and resumes polling without surfacing an error.

## Environment variables

| Variable              | Required                 | Default                    | Description                                                           |
| --------------------- | ------------------------ | -------------------------- | --------------------------------------------------------------------- |
| `SPHYR_CREDENTIAL`    | Yes (injected by `init`) | —                          | Single credential passed through to the Agent Guard HTTP endpoint     |
| `AGENT_GUARD_MCP_URL` | No                       | `https://api.sphyr.io/mcp` | Override the upstream MCP endpoint (dev/staging only; must use HTTPS) |

The bridge enforces HTTPS for `AGENT_GUARD_MCP_URL` and will throw at startup if a non-HTTPS URL is provided.

## Source structure

```
packages/cli/
  index.js                    # Entry point — two-level command dispatch
  src/
    commands/
      guard.js                # runGuard()  — STDIO↔HTTP bridge
      init.js                 # runInit()   — interactive setup wizard
      login.js                # runLogin()  — device-flow sign-in → ~/.sphyr/config.json
      verify.js               # runVerify() — delegates to @sphyr/sdk sphyr-mcp verify
    lib/
      ide-clients.js          # IDE_CLIENTS registry, config read/merge/write helpers
      url-guard.js            # HTTPS/SSRF URL validation for AGENT_GUARD_MCP_URL
```

## Supported IDE clients

The `init` wizard detects and can configure:

- Claude Desktop
- Cursor
- VS Code (via Cline / Roo extension)
- Antigravity
- Zed
- Windsurf

## Development

This package has no build step — it is plain ES module JavaScript targeting Node >= 22.

```bash
# From the monorepo root
nvm use
npm ci

# Run the bridge against the live API
AGENT_GUARD_MCP_URL=https://api.sphyr.io/mcp node packages/cli/index.js guard run

# Run the init wizard
node packages/cli/index.js guard init

# Sign in
node packages/cli/index.js login
```

## Tests

Tests are not yet present in this package. The `init` wizard and bridge logic are covered by integration tests in the root `tests/` directory.

## License

MIT

## Prerequisites

- `Node.js >= 22.0.0` (enforced by the package `engines` field). Node 24 (the current Active LTS) is supported and recommended. Use [nvm](https://github.com/nvm-sh/nvm) and run `nvm use` from the monorepo root to match the pinned `.nvmrc` baseline.
- When invoking via `npx`, ensure the Node.js version in your shell is 22 or newer — `npx` inherits the active Node version and will fail with an engines mismatch error on older releases.
