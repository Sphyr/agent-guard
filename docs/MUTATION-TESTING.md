# Stryker Mutation-Testing Scope

## Why mutate is limited to 2 files

`stryker.conf.json` mutates only:

- `src/lib/crypto.ts`
- `src/lib/entropy.ts`

Other security primitives (`src/lib/dns.ts`, `src/lib/ip-allowlist.ts`, `src/lib/idempotency.ts`,
and the rest of the Workers-runtime code) are excluded because
[`@cloudflare/vitest-pool-workers`](https://github.com/cloudflare/workers-sdk) — the test
executor for all Workers-runtime security tests — is incompatible with Stryker's dynamic
import instrumentation. Stryker rewrites modules at load-time; the Workers test pool
snapshots a Miniflare isolate that does not honor that rewriting.

The two files listed above run under the standalone Node test pool
(`vitest.config.node.mts`), which IS Stryker-compatible.

## How the Workers-pool surface gets mutation-equivalent assurance

Workers-pool security primitives are mutation-tested via:

- Branch coverage thresholds in `vitest.config.mts` (statements/functions/lines ≥ 80, branches ≥ 78)
- Property-based tests using `fast-check` (embedded in regular `*.test.ts` files, e.g. `tests/lib/entropy.test.ts`, `tests/lib/crypto.test.ts` — no separate `.property.test.ts` files exist)
- The mutation-survivor catalogue is now expressed as direct boundary
  tests in `tests/lib/entropy.test.ts` and similar files

See [`docs/TESTING.md`](./TESTING.md) for the full test strategy, including the
Workers-Pool Gold Standard rationale and mutation-survivor audit decision record.

## Running mutation tests

> **Note:** `@stryker-mutator` packages are not currently in `devDependencies` and
> `npm run test:mutation` will fail after a clean `npm ci`. Install the Stryker
> packages first (`npm i -D @stryker-mutator/core @stryker-mutator/vitest-runner`;
> see `stryker.conf.json`). Local runs are NOT required before a commit.

```bash
npm run test:mutation
```

When the packages are installed, this runs Stryker against the 2 listed files only.
