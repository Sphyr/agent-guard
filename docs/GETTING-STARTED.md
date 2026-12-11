# Getting Started — Sphyr Agent Guard

This guide covers prerequisites, repository setup, and the first run for developers working on the Agent Guard gateway. If you are an operator deploying Agent Guard to production for the first time, see [docs/CONFIGURATION.md](./CONFIGURATION.md) for secrets configuration and environment setup.

---

## Prerequisites

| Requirement            | Version                | Notes                                                                                  |
| :--------------------- | :--------------------- | :------------------------------------------------------------------------------------- |
| **Node.js**            | `>=22.0.0`             | Enforced by `engines` in `package.json`. Node 24 (Active LTS) recommended. Use nvm.    |
| **nvm**                | Any                    | Reads the pinned version from `.nvmrc` (Node 24).                                      |
| **Wrangler CLI**       | Installed via `npm ci` | Cloudflare Workers toolchain — no separate global install needed.                      |
| **Cloudflare account** | Not needed locally     | Only needed to deploy. Local development and the quickstart run entirely in Miniflare. |

Switch to the correct Node version before anything else:

```bash
nvm use
```

---

## Installation Steps

**1. Clone the repository:**

```bash
git clone https://github.com/Sphyr/agent-guard.git
cd agent-guard
```

**2. Install all workspace dependencies:**

```bash
npm ci
```

This installs dependencies for the root workspace and all sub-workspaces (`apps/*`, `packages/*`).

**3. Generate types and build the SDK:**

```bash
npm run setup
```

This runs `wrangler types` to generate `worker-configuration.d.ts` from `wrangler.api.toml`, which TypeScript needs to resolve the Workers bindings, and builds the TypeScript SDK that the demo and some tests import.

---

## Local quickstart: a blocked request in three commands

No account, no hosted service and no Cloudflare login are needed. Everything runs on your machine.

```bash
npm run quickstart                            # 1. local secrets, database, and an API key
npm run dev                                   # 2. the gateway, on http://127.0.0.1:8787
node examples/local-quickstart/demo.mjs       # 3. in a second terminal
```

`npm run quickstart`:

- writes `.dev.vars` with freshly generated development secrets (it never overwrites an existing file);
- applies `schema.sql` to the local D1 database;
- creates a local user and an API key whose destination allowlist is `example.com` in `ENFORCE` mode;
- writes the credential to `.quickstart.env` (git-ignored).

The demo sends two requests through the gateway with that key:

1. `https://example.com/` is on the allowlist and is forwarded. This one needs internet access.
2. `https://not-on-the-list.test/` is not, so the gateway blocks it with `DESTINATION_NOT_ALLOWED` and returns a signed denial receipt. The demo then verifies the receipt's Ed25519 signature against the key the gateway publishes at `/.well-known/sphyr-signing-key.json`.

Expected output for step 2 and 3 of the demo:

```text
2. A destination that is not on the allowlist
  GET https://not-on-the-list.test/
  -> blocked: DESTINATION_NOT_ALLOWED

3. The denial receipt
  reason:     DESTINATION_NOT_ALLOWED
  request id: <uuid>
  signature:  valid against the gateway key
```

To change what the key may reach, edit `ALLOWED_HOSTS` in `scripts/quickstart-local.ts` and run `npm run quickstart` again; it replaces the key.

---

## Two-minute demo

After the quickstart, one more command tells the whole product story on your machine: a parent key with limits and a registered secret, two child keys for two skills, a refused host, a refused secret, a budget the children share, a pause that stops both, and run files checked offline (then one byte changed, and the check fails).

```bash
npm run quickstart       # once
npm run dev              # the gateway, in one terminal
npm run demo             # in a second terminal (node examples/demo/run-demo.mjs)
```

It takes seven steps and about ten seconds. Each prints one plain line and the evidence; every refusal comes from the running gateway and carries a signed record that the script verifies against the gateway's published key. Pausing a key and linking children are admin tools, so the demo starts the admin Worker for the length of the run if one is not already answering. Without internet the demo says so, shows the gateway letting a request through to `DNS_FAILED`, and uses a labelled stand-in for the budget step. Details and the list of what it writes: [examples/demo/README.md](../examples/demo/README.md).

---

## Running the pieces separately

Start the API worker in local development mode (Miniflare):

```bash
npm run dev
```

This runs `wrangler dev -c wrangler.api.toml` and serves the gateway on `http://127.0.0.1:8787`. Confirm it responds:

```bash
curl -sS http://127.0.0.1:8787/ready
```

You should receive `{"d1":"ok","kv":"ok"}`. A request to `/mcp` that returns `Gateway configuration error. Contact operator.` means the local secrets or the database seed are missing: run `npm run quickstart`.

To start the customer console SPA:

```bash
npm run dev:console
```

To apply only the schema to the local database:

```bash
npm run db:init:local
```

---

## Common Setup Issues

**Wrong Node version**

Symptoms: `engines` field mismatch warning, or `wrangler` fails to start.

Fix:

```bash
nvm install   # installs the version pinned in .nvmrc (Node 24)
nvm use
```

**`wrangler types` fails on first run**

Symptoms: `worker-configuration.d.ts` is missing; TypeScript reports unresolved bindings.

Fix: Run `npm run setup` before running `tsc` or your editor's type checker. The generated file is required for Workers binding types.

**Gateway returns `Gateway configuration error. Contact operator.`**

Symptoms: `/ready` is fine but every `/mcp` request returns HTTP 500 with that message.

The gateway refuses traffic until its required secrets and the `honeytoken_domain` setting exist. Fix:

```bash
npm run quickstart
```

**Signing keys**

`npm run quickstart` generates a development Ed25519 keypair for denial receipts and stores it in `.dev.vars`. For a deployment, generate a keypair with `npx tsx scripts/generate-signing-keypair.ts` and follow [docs/CONFIGURATION.md](./CONFIGURATION.md).

---

## Next Steps

| Document                                    | What it covers                                                                                            |
| :------------------------------------------ | :-------------------------------------------------------------------------------------------------------- |
| [docs/ARCHITECTURE.md](./ARCHITECTURE.md)   | Surface split (API Worker / Admin Worker / Console SPA), component diagram, and 12-phase gateway pipeline |
| [docs/CONFIGURATION.md](./CONFIGURATION.md) | Deployment, secrets configuration, admin tooling, and environment variables                               |
| [CONTRIBUTING.md](../CONTRIBUTING.md)       | Branch conventions, DCO sign-off, coding standards, and PR process                                        |
| [docs/TESTING.md](./TESTING.md)             | Test framework setup, workspace-specific test commands, and coverage requirements                         |
| [AGENTS.md](../AGENTS.md)                   | Architecture invariants, canonical helpers, and guidance for AI coding agents                             |
