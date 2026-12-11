// vitest.config.node.mts
// Node.js pool config for tests that cannot run inside the Cloudflare Workers
// Miniflare sandbox AND for Stryker mutation testing (D-05 — plan 92-07).
//
// The `include` array is explicit because Stryker's initial dry-run loads ALL
// discovered test files; auto-discovery would pull in `cloudflare:test`-importing
// files (e.g. tests/lib/dns.test.ts, tests/lib/ip-allowlist.test.ts) which fail
// to resolve under the Node/threads pool. Keep this list scoped to tests that
// (a) need filesystem access OR (b) cover Stryker-eligible src/lib/* primitives.
//
// Usage:
//   npx vitest run --config vitest.config.node.mts tests/<file>.test.ts
//   npx stryker run    (uses this config via stryker.conf.json)
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    pool: 'forks',
    environment: 'node',
    include: [
      // Stryker-eligible tests (D-05 — tests/files clean of cloudflare:test imports)
      'tests/lib/crypto.test.ts',
      'tests/lib/entropy.test.ts',
      // Cross-language SDK parity (no cloudflare:test, plain TS+Web Crypto)
      'tests/sdk/sphyr_hmac_parity.test.ts',
      // AUTH-08 handshake TS↔Python byte-parity gate (no cloudflare:test)
      'tests/sdk/handshake_parity.test.ts',
      // Gateway ERR codes vs the TS and Python SDK error lists (source-text scan, no cloudflare:test)
      'tests/sdk/error_code_parity.test.ts',
      // Filesystem verification tests (the historical consumer of this config)
      'tests/sdk/sphyr_bundle_exports.test.ts',
      // Release trust-artifact generator: writes fixtures with node:fs and imports a script
      // from disk. Under the Workers pool it segfaulted workerd (hidden by the teardown-tolerant
      // wrapper), so its tests never ran. It belongs here.
      'tests/release/generate-trust-artifacts.test.ts',
      // H-07: CLI loopback deprecation — verifies runInit() always routes to device flow
      'tests/cli/loopback.test.mjs',
      // Docs validation — readFileSync on real files; Miniflare virtualises the filesystem
      'tests/sdk/phase-90-docs-validation.test.ts',
      // E2E smoke test — uses wrangler.unstable_dev() subprocess; needs Node.js fetch
      'tests/e2e/smoke.test.ts',
      'tests/lib/ae-sql.test.ts', // moved from src/lib/; no cloudflare:test imports
      // CLI device flow polling — uses Node.js fetch + fake timers
      'tests/cli/device-flow.test.mjs',
      // sphyr init rewrite — pure unit tests covering INIT-01/03 + replaceWithGuardEntry write path
      'tests/cli/init-rewrite.test.mjs',
      // buildServerEntry signature update — sphyr-guard binary + SDK_VERSION pin (covers INIT-02)
      'tests/cli/ide-clients.test.mjs',
      // UAT automation — D-02 flow ordering, circular-wrap exit, fresh-install, README (128-UAT.md)
      'tests/cli/init-flow.test.mjs',
      // README content checks split out of init-flow (internal file names; removed by the public sync)
      'tests/cli/readme-docs.test.mjs',
      // UAT automation — login config write (Test 1) + legacy migration message (Test 3)
      'tests/cli/login.test.mjs',
      // SDK test that cannot migrate: sphyr_utils.test.ts imports packages/cli
      'tests/sdk/sphyr_utils.test.ts',
      // sphyrerror.test.ts and parse-tool-result.test.ts migrated to sdk/ts/tests/ (D-03 dist-dependent set)
      // Architecture fitness-function tests — filesystem scans of src/; Miniflare virtualises the FS
      'tests/architecture/security-invariants.test.ts',
      // Static worker surface-split checks (filesystem reads of src/ files)
      'tests/phase-65-surface-split.test.ts',
      // schema-parity test reads migrations/0031 from disk; Miniflare virtualises the filesystem.
      // REVIEWS Gemini LOW 9 — catches drift between SUBSCRIBABLE_EVENTS const and migration CHECK constraint at CI time.
      'tests/lib/notification-schema.test.ts',
    ],
  },
});
