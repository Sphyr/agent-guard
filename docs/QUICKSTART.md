# Quick Start

Get from zero to your first Sphyr-protected request in five steps.

> **This page uses the hosted service, which is not accepting signups (December 2026).** To run the gateway on your own machine with no account, follow [Getting started](./GETTING-STARTED.md#local-quickstart-a-blocked-request-in-three-commands).

---

## Step 1: Install

**TypeScript / Node.js:**

```bash
npm install @sphyr/sdk
```

**Python:**

```bash
pip install sphyr-sdk
```

---

## Step 2: Sign in

```bash
npx @sphyr/cli login
```

This opens `console.sphyr.io/device` in your browser, completes GitHub OAuth, and writes your `SPHYR_CREDENTIAL` to `~/.sphyr/config.json` (owner-only permissions). After this command, the SDK picks up your credential automatically — no environment variable setup needed.

> **Running an IDE-based agent (Claude Desktop, Cursor, etc.)?** Use `npx @sphyr/cli guard init` instead — it does the same sign-in **and** writes the `sphyr-mcp` MCP server config for every IDE it detects.

---

## Step 3: Protect every request

Add one line at your process entry point:

```typescript
import { autoInstrument } from '@sphyr/sdk';

// One line at startup — all fetch() calls are now signed and audited
autoInstrument();
```

`autoInstrument()` takes no arguments. It reads `SPHYR_CREDENTIAL` from `~/.sphyr/config.json` (written by Step 2), or from the `SPHYR_CREDENTIAL` environment variable if you set it explicitly.

---

## Step 4: Make your first request

Your agent code is unchanged:

```typescript
const response = await fetch('https://api.example.com/data');
```

> **What just happened?** `autoInstrument()` transparently intercepted this `fetch()` call, signed it with HMAC-SHA256 using your `SPHYR_CREDENTIAL`, and routed it through the Sphyr gateway. The gateway ran SSRF protection, entropy-based secret exfiltration detection, and replay prevention checks — then forwarded the request to the target. Your calling code saw nothing change; the response arrived as normal.

---

## Step 5: Verify it's working

Open [console.sphyr.io](https://console.sphyr.io) and navigate to **Trace**. The request you just made should appear within a few seconds, with its outcome, rule matches, and timing.

Prefer the CLI? Run:

```bash
npx @sphyr/cli guard verify
```

This performs an authenticated handshake with the Sphyr gateway and prints a table showing whether your credential is valid, the gateway is reachable, and instrumentation is active.

---

## Programmatic key provisioning

For scripts and CI/CD pipelines that need keys without a browser login, you can provision a key programmatically against the console API. This requires a valid `console_session` cookie from an existing authenticated session (e.g., obtained after running `npx @sphyr/cli guard init` in a terminal).

```bash
curl -s -X POST https://api.sphyr.io/v1/console/keys \
  -H 'Content-Type: application/json' \
  -H 'Origin: https://console.sphyr.io' \
  -b 'console_session=<your-session-token>' \
  --data '{"name": "ci-pipeline-key"}' | jq . > result.json

# Response (one-time delivery — store the credential immediately):
# {
#   "key_id": "sphyr_v1_...",
#   "credential": "sphyr_v1_<keyId>.<signingSecret>",
#   "name": "ci-pipeline-key",
#   "is_first_key": false
# }
```

> **CSRF requirement:** This endpoint enforces CSRF protection — you must include the `Origin: https://console.sphyr.io` header. A bare `curl` with only the `Cookie:` header will receive `403 CSRF_REJECTED`. This endpoint is intended for authenticated scripting by a logged-in user (for example, from a terminal after `npx @sphyr/cli guard init`) — not for unattended CI runners that cannot complete a browser login.

The credential is delivered **once** and is not retrievable again. Store it immediately as an environment secret in your CI system:

```bash
export SPHYR_CREDENTIAL="$(jq -r .credential result.json)"
```

Do not store `SPHYR_CREDENTIAL` inline in shell history (e.g., `export SPHYR_CREDENTIAL=sphyr_v1_...` typed directly). Use the `jq` extraction pattern above or your CI platform's secret manager.

---

## Python?

The Python SDK provides the same one-line instrumentation:

```python
from sphyr_sdk import auto_instrument

auto_instrument()
```

Same credential resolution order — `SPHYR_CREDENTIAL` env var or `~/.sphyr/config.json` is read automatically after Step 2. No arguments needed.

For the full Python SDK reference, including async usage, manual client configuration, and retry policy: [sdk/python/README.md](../sdk/python/README.md).

---

## Next steps

- **Full wire-protocol and autonomous remediation reference:** [docs/AGENT_INTEGRATION.md](./AGENT_INTEGRATION.md)
- **REST API reference (all endpoints, error codes, headers):** [docs/API.md](./API.md)
- **Console, key management, and usage:** [console.sphyr.io](https://console.sphyr.io)
