# Testing — Sphyr Agent Guard

---

## Framework and Runtime

Tests run under [Vitest](https://vitest.dev/) with the [`@cloudflare/vitest-pool-workers`](https://github.com/cloudflare/workers-sdk/tree/main/packages/vitest-pool-workers) pool. This means every test runs inside a real Cloudflare Workers runtime (Miniflare), not Node.js. Workers APIs (`crypto.subtle`, Durable Objects, KV, D1) are available natively without mocks.

**Cold-start cost:** Miniflare/Workers initialization takes approximately 2 minutes per test file on a typical CI runner. This is a fixed cost of the Workers runtime, not a test-code problem.

**Practical rule:**

- During development: run only the specific test file(s) related to your change. Do not run the full suite after each change.
- Before `git push`: run the full suite once as a regression check.
- Never use `run_in_background` for vitest — it buffers all stdout until process exit, producing zero bytes of visible output until it finishes.

---

## Running Tests

**Single file (preferred during development):**

```bash
nvm use && npx vitest run tests/<specific-file>.test.ts
```

Examples:

```bash
nvm use && npx vitest run tests/sdk/sphyr_hmac_parity.test.ts
nvm use && npx vitest run tests/durable-objects/session-guard.test.ts
nvm use && npx vitest run tests/lib/entropy.test.ts
```

**Full suite (before pushing):**

```bash
nvm use && npm test
```

This runs `vitest run` with the root config (`vitest.config.mts`) which targets `wrangler.api.toml`.

**Watch mode (interactive development):**

```bash
nvm use && npm run test:watch
```

---

## Workspace Test Invocations

The repo has multiple test workspaces. Each has a different invocation path:

| Workspace                | Test command               | Config file                     |
| ------------------------ | -------------------------- | ------------------------------- |
| Root `tests/` (api pool) | `npx vitest run <file>`    | `vitest.config.mts`             |
| `apps/console/`          | `npm run test:console`     | `apps/console/vitest.config.ts` |
| `sdk/python/`            | `cd sdk/python && pytest`  | `sdk/python/pyproject.toml`     |
| `sdk/ts/`                | `npm test --prefix sdk/ts` | `sdk/ts/vitest.config.ts`       |

Single-file invocation per workspace:

- apps/console: `cd apps/console && npx vitest run src/path/to/file.test.tsx`
- sdk/python: `cd sdk/python && pytest tests/test_<name>.py -k <test_name>`

---

## Separate Test Configurations

Some test subsets need their own vitest config because they run in Node rather than the Workers runtime, or measure something other than pass/fail:

| Command                                                           | Config                         | What it covers                             |
| ----------------------------------------------------------------- | ------------------------------ | ------------------------------------------ |
| `npm test`                                                        | `vitest.config.mts`            | API worker — the primary test suite        |
| `npm run test:node`                                               | `vitest.config.node.mts`       | Node-pool tests (fast; no Workers runtime) |
| `npm run scorecard`                                               | `vitest.scorecard.config.mts`  | Accuracy scorecard                         |
| `npx vitest run --config vitest.bench.config.mts`                 | `vitest.bench.config.mts`      | Pipeline latency regression gate           |
| `npx vitest run --config vitest.cold-start-01-entropy.config.mts` | one config per cold-start gate | Cold-start failure gates (below)           |

The cold-start gates each have their own config, because each needs a different broken starting state. Run them one at a time:

- `vitest.cold-start-01-entropy.config.mts` — exercises `adminKeyEntropyMiddleware`
- `vitest.cold-start-03-honeytoken.config.mts` — exercises the honeytoken gateway phase with missing configuration
- `vitest.cold-start-04-salt.config.mts` — exercises salt integrity check edge cases
- `vitest.cold-start-db-state.config.mts` — exercises `getSystemConfig('honeytoken_domain')` with empty D1 and `verifySaltIntegrity` with stale D1 fingerprint

The cold-start tests are excluded from `npm test`; run them separately.

---

## Test File Layout

```
tests/
  helpers/          # Shared test utilities (applySchema, clearKvForKey, resetTestState, fetchMock)
  durable-objects/  # SessionGuardDO and AdminGuardDO tests
  lib/              # Unit tests for src/lib/* modules
  mcp/              # Gateway pipeline and MCP tool tests
  routes/           # HTTP route handler tests
  sdk/              # SDK bundle and integration tests
  jobs/             # Cron job tests
  cold-start/       # Cold-start failure gate test files; each is driven by a root-level vitest.cold-start-*.config.mts, not the default tests/ pool
  cli/              # CLI loopback tests (Node.js pool)
  e2e/              # E2E smoke tests (Node.js pool)
  scorecard/        # Accuracy scorecard corpus and pinned results
```

Test files follow the naming convention `*.test.ts`.

---

## Writing Tests

**Hermeticity:** Each test must seed its own data, mock its own fetches, and clean up KV state. Use `clearKvForKey()` or `resetTestState()` from `tests/helpers/` to clean session and rate-limit state between tests. Files that call `cleanData()` must also call one of these helpers — otherwise state leaks between tests.

**Schema:** Call `applySchema()` in `beforeAll` to initialize the in-memory D1 database for each test file.

**Fetch mocking:** Use the `fetchMock` interceptors from `tests/helpers/fetch-mock.ts` (a custom shim). Drain interceptors between tests to prevent cascade failures.

**Property-based tests:** `fast-check` is available for generative testing (used in `tests/lib/entropy.test.ts` for edge-case scanning).

**Secrets:** Test secrets are injected via `miniflare.bindings` in `vitest.config.mts`. Do not hardcode real secrets. The test `DENIAL_SIGNING_KEY` and `DENIAL_PUBLIC_KEY_X` are test-only values that satisfy `validateRequiredConfig` but are not real production credentials.

**DO stubs:** The `AdminGuardDO` stub is inlined in `vitest.config.mts`; the `SessionGuardDO` stub lives in `tests/helpers/session-guard-stub.mts`. If you change either Durable Object class, update its stub to match.

---

## Coverage

Coverage is measured with Istanbul (`@vitest/coverage-istanbul`). Run:

```bash
npm run test:coverage
```

Configured thresholds (enforced when you run `npm run test:coverage`):

| Type       | Threshold |
| ---------- | --------- |
| Statements | 80%       |
| Lines      | 80%       |
| Branches   | 78%       |
| Functions  | 80%       |

The branch threshold is 78% rather than 80% because error-path branches in fire-and-forget code (alert, webhook, idempotency middleware) are not reachable without live third-party fixtures. All security-critical branches (gateway pipeline phases, HMAC, rate limiting) have dedicated test suites.

Several source files are excluded from coverage measurement by design — primarily gateway pipeline phases, DO source files where the Workers module boundary prevents Istanbul instrumentation, and admin-worker-only files whose tests are not in this repository. See `vitest.config.mts` for the full exclusion list.

**Workspace coverage commands:**

```bash
npm run test:coverage                           # root api worker suite
npm run test:coverage --prefix apps/console     # console SPA (threshold: 55%)
cd sdk/python && pytest --cov                   # Python SDK (threshold: 79%)
```

---

## Mutation Testing

Stryker mutation testing covers two Stryker-eligible security primitives:

- `src/lib/crypto.ts`
- `src/lib/entropy.ts`

These files use the Node.js pool (`vitest.config.node.mts`) because Stryker's vitest runner forces the threads pool, which is incompatible with `@cloudflare/vitest-pool-workers` (which requires the forks pool).

```bash
npm run test:mutation    # local run; generates reports/mutation/index.html
```

Thresholds: high 80%, low 60%, break 50%. Stryker is too slow to run on every change, so run it by hand when you change those two files.

---

## CI

Before each publish, the maintainers' pipeline runs these against this tree, in order: `npm ci`, `npm run setup`, `npm run typecheck`, `npm run lint`, `npm run test:node`, then the local quickstart (`npm run quickstart`, `npm run dev`, `node examples/local-quickstart/demo.mjs`). Run the same commands before you open a pull request.

The full API worker suite (`npm test`) takes about ten minutes. Two tests that post to a Slack webhook need real DNS and fail without network access; treat any other failure as real.

Accessibility (Playwright), secret-scanning, SAST and nightly mutation jobs belong to the maintainers' own pipeline and are not part of this repository.
