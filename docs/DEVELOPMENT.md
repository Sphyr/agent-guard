
# Sphyr Agent Guard — Development Guide

This guide covers local setup, available build scripts, code style requirements, branch conventions, and the PR process for contributors to Sphyr Agent Guard.

For prerequisites, first-run instructions and the local quickstart, see [docs/GETTING-STARTED.md](./GETTING-STARTED.md). See also [CONTRIBUTING.md](../CONTRIBUTING.md). For testing strategy, see [docs/TESTING.md](./TESTING.md).

---

## Local Setup

**Node version:** Node.js 22 or newer is required. The `engines` field in `package.json` enforces `>=22.0.0`; `.nvmrc` pins the dev/CI baseline to Node 24 (Active LTS). Use nvm:

```bash
nvm use
```

The `.nvmrc` file pins version `24` so `nvm use` with no argument picks the correct version.

**Install dependencies:**

```bash
npm ci
```

**Generate Cloudflare types** (required after a fresh clone — the Workers runtime types depend on the generated `worker-configuration.d.ts`):

```bash
npm run setup
```

`setup` runs `wrangler types --config wrangler.api.toml && npm --prefix sdk/ts run build` — it generates Cloudflare binding types into `worker-configuration.d.ts` from `wrangler.api.toml` and builds the TypeScript SDK that the demo and some tests import.

**Local secrets:** run `npm run quickstart`. It writes a git-ignored `.dev.vars` with generated development secrets, sets up the local database and creates an API key. The deployed Worker uses Wrangler secrets instead; the full list is in [docs/CONFIGURATION.md](./CONFIGURATION.md).

**Start a dev server:**

```bash
# API worker (the gateway), on http://127.0.0.1:8787
npm run dev

# Console SPA (customer-facing app at :5174)
npm run dev:console
```

---

## Build Commands

| Command                       | Description                                                                         |
| ----------------------------- | ----------------------------------------------------------------------------------- |
| `npm run dev`, `dev:api`      | Start the API worker via `wrangler dev -c wrangler.api.toml`                        |
| `npm run dev:console`         | Start console SPA dev server                                                        |
| `npm run build:console`       | Build console SPA                                                                   |
| `npm run setup`               | Generate Cloudflare binding types and build the TypeScript SDK (after a fresh clone) |
| `npm run quickstart`          | Local `.dev.vars`, local database and an API key (see GETTING-STARTED)              |
| `npm run cf-typegen`          | Re-generate `worker-configuration.d.ts` from `wrangler.api.toml`                    |
| `npm run typecheck`           | `wrangler types` then `tsc --noEmit`                                                |
| `npm run check:schema`        | Verify `schema.sql` and D1 migration files are mutually consistent                  |
| `npm run lint`                | ESLint over `src/`, `tests/`, `examples/` and `apps/console/src`                    |
| `npm run format`              | Prettier write over `src/` and `examples/`                                          |
| `npm run format:check`        | Prettier check                                                                      |
| `npm run migrate`             | Run D1 migrations against the local database (`-- --remote` for a remote one)      |
| `npm run db:init`             | Apply `schema.sql` to the remote D1 database                                        |
| `npm run db:init:local`       | Apply `schema.sql` to the local D1 database                                         |
| `npm run secret:list`         | List Wrangler secrets configured on the API worker                                  |
| `npm run tail`                | Stream live Worker logs via `wrangler tail`                                         |
| `npm run deploy`              | Deploy the API worker (see [DEPLOYMENT.md](./DEPLOYMENT.md))                        |
| `npm run deploy:console`      | Deploy console SPA via Wrangler Pages                                               |
| `npm test`                    | Run the full Vitest suite (api worker pool)                                         |
| `npm run test:node`           | Node-pool tests (fast; what CI of the public repository runs)                       |
| `npm run test:console`        | Console SPA tests                                                                   |
| `npm run scorecard`           | Accuracy scorecard (see [SCORECARD.md](./SCORECARD.md))                             |
| `npm run test:coverage`       | Run full suite with Istanbul coverage                                               |
| `npm run test:watch`          | Vitest in watch mode                                                                |
| `npm run test:mutation`       | Stryker mutation tests (covers `crypto.ts` + `entropy.ts`)                          |
| `npm run bench:sdk`           | SDK latency benchmark                                                               |
| `npm run test:regression:sdk` | SDK latency regression test                                                         |

---

## Code Style

Three tools enforce code style. All three are checked in CI on every pull request.

### ESLint

- **Config file:** `eslint.config.mjs`
- **Scope:** `src/`, `tests/`, `examples/` and `apps/console/src`
- **Run:** `npm run lint`
- Notable rules:
  - `@typescript-eslint/no-explicit-any`: warn
  - `@typescript-eslint/no-unused-vars`: error (args prefixed `_` are exempt)
  - `max-lines-per-function`: warn at 100 lines (skip blank lines and comments)
  - `no-restricted-syntax` — the following patterns are **errors** to prevent PII leakage via error messages:
    - `throw new Error(\`...${interpolation}\`)`— template-literal arguments to built-in Error subclasses are banned. Use`new SphyrError(code, { context })`from`src/lib/server-error.ts` instead.
    - `throw new Error('...' + variable)` — string-concatenation arguments to built-in Error subclasses are banned for the same reason.
    - Accessing `.message` directly in a catch clause log field — e.g., `{ message: err.message }` — is banned. Wrap with `SphyrError` and pass as `error: sphyrErr`.
    - Calling `.toString()` on an error inside a catch clause is banned; it expands to `err.message` which may contain PII.
  - In test files: `Date.now()` is banned — use `vi.setSystemTime()` with `vi.useFakeTimers()` instead. For non-timing fixture seeding, add `// eslint-disable-next-line no-restricted-syntax -- fixture seeding`.

### Prettier

- **Config file:** `.prettierrc`
- **Key settings:** single quotes, trailing commas (all), 120-character print width, 2-space tabs, semicolons
- **Run (write):** `npm run format`
- **Run (check):** `npm run format:check`

### TypeScript

- **Config:** `tsconfig.json` (root); workspace-specific config in `apps/console/`
- **Run:** `npm run typecheck`
- The typecheck script regenerates `worker-configuration.d.ts` from `wrangler.api.toml` before running `tsc --noEmit`, so binding types are always fresh.

---

## Branch Conventions

- Branch from `main` — it is the sole long-lived branch.
- Use descriptive prefixes: `feat/`, `fix/`, `docs/`, `refactor/`, `test/`
- Keep branches short-lived and scoped to a single logical change.
- All commits must carry a `Signed-off-by` line (DCO requirement). Use `git commit -s`:

```bash
git commit -s -m "feat: your change description"
```

---

## PR Process

1. **Single concern per PR.** One feature, one fix, or one refactor — not a mix.
2. **DCO sign-off required.** Every commit in the branch must have `Signed-off-by: Your Name <email>`.
3. **Tests must pass.** Run the specific test file(s) related to your change before submitting:
   ```bash
   npx vitest run tests/<specific-file>.test.ts
   ```
   Run the full suite before pushing:
   ```bash
   npm test
   ```
4. **Coverage thresholds must hold.** Do not drop below 80% statements/lines/functions or 78% branches.
5. **Security-critical files require extra care.** Changes to `src/mcp/gateway/phases/`, `src/lib/crypto.ts`, or `src/lib/dns.ts` must note the relevant security audit finding in the PR description.
6. **Admin/public MCP server separation is inviolable.** Do not register new tools in `createPublicMcpServer` that expose admin functionality.
7. **Deployment is manual.** Nothing deploys on merge. Deploy with the steps in [DEPLOYMENT.md](./DEPLOYMENT.md).

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full contributing policy, including issue reporting and security vulnerability disclosure.
