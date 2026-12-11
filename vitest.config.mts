import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig, type Plugin } from 'vitest/config';

// Suppress sourcemap warnings from @modelcontextprotocol/sdk, which ships .map files
// without the original TypeScript sources. Patched in configResolved (post-config-resolution)
// because the environment-level logger used by loadAndTransform is derived from config.logger
// at resolution time, not from customLogger.
function suppressMcpSourcemapWarnings(): Plugin {
  return {
    name: 'suppress-mcp-sourcemap-warnings',
    configResolved(config) {
      const orig = config.logger.warnOnce.bind(config.logger);
      config.logger.warnOnce = (msg, opts) => {
        if (msg.includes('@modelcontextprotocol/sdk') && msg.includes('missing source files')) return;
        orig(msg, opts);
      };
    },
  };
}

// PIPELINE_LATENCY Analytics Engine dataset is declared in wrangler.api.toml;
// @cloudflare/vitest-pool-workers loads bindings from configPath above.
export default defineConfig({
  plugins: [
    suppressMcpSourcemapWarnings(),
    cloudflareTest({
      wrangler: { configPath: './wrangler.api.toml' },
      miniflare: {
        // Secrets not in wrangler.api.toml [vars] — injected here for tests only.
        bindings: {
          LOG_SALT: 'test-log-salt-32bytes-padded!!!!!',
          // The suite exercises the entropy scan as a gate. The shipped default is
          // monitor mode (unset); tests/mcp/entropy-mode.test.ts covers that path.
          ENTROPY_MODE: 'ENFORCE',
          UNKEY_ROOT_KEY: 'test_unkey_root_key',
          STRIPE_SECRET_KEY: 'sk_test_placeholder',
          STRIPE_WEBHOOK_SECRET: 'whsec_test_placeholder',
          ADMIN_KEY_ID: 'key_test_admin_32bytes_padding!!',
          ALERT_WEBHOOK_URL: 'https://hooks.example.com/test-alerts',
          STRIPE_TOPUP_PRICE_ID: 'price_test_topup_placeholder',
          GITHUB_CLIENT_ID: 'test_github_client_id',
          GITHUB_CLIENT_SECRET: 'test_github_client_secret',
          CONSOLE_URL: 'https://console.sphyr.io',
          CONSOLE_PAGES_URL: 'https://sphyr-console.pages.dev',
          CF_ACCOUNT_ID: 'test-account-id',
          CF_AE_READ_TOKEN: 'test-ae-read-token',
          // test-only Ed25519 keypair for denial-proof signing tests.
          // Hardcoded PKCS8 base64 — generated once via crypto.subtle.generateKey + exportKey('pkcs8').
          // Tests that need a valid signature should generate their own keypair in beforeAll
          // (see tests/lib/denial-signing.test.ts pattern); this binding satisfies validateRequiredConfig
          // and lets the pipeline signing hook execute without throwing on missing secret.
          DENIAL_SIGNING_KEY: 'MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          DENIAL_PUBLIC_KEY_X: 'test-public-key-x-jwk-base64url-placeholder',
          // Outbound request signing (src/lib/http-signature.ts). This is the PUBLISHED
          // Ed25519 test key from RFC 9421 Appendix B.1.4 — public knowledge, never deployed.
          // Using it lets tests pin against the Web Bot Auth draft's known-answer vector.
          AGENT_SIGNING_KEY: 'MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF',
          SIGNATURE_AGENT_URL: 'https://gateway.sphyr.test',
          // H-03: test-only AES-256-GCM key for hmac_secret column encryption.
          // base64("test_hmac_encryption_key_32bytes") — never deployed.
          HMAC_ENCRYPTION_KEY: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=',
          // versioned HMAC keyring bindings for api pool.
          // Plan 02 makes HMAC_KEY_V1 + HMAC_CURRENT_VERSION required in REQUIRED_CONFIG
          // (REVIEWS HIGH #2) — without these bindings, cold-start config validation and
          // buildKeyring(env) tests would fail after Plan 02 lands.
          // keyring lives in Workers secrets; these are obviously-fake test keys.
          // CRITICAL: HMAC_KEY_V1 MUST equal HMAC_ENCRYPTION_KEY so that
          // buildKeyring(env) can decrypt enc:1:... blobs seeded by buildTestKeyring()
          // (which uses TEST_ENC_KEY = HMAC_ENCRYPTION_KEY). The migration shim in
          // buildKeyring() only falls back to HMAC_ENCRYPTION_KEY when HMAC_KEY_V1 is
          // absent — if V1 is present with a different key, decryption fails at all
          // source call sites that now use buildKeyring(env) instead of HMAC_ENCRYPTION_KEY.
          // V1: same as HMAC_ENCRYPTION_KEY ("test_hmac_encryption_key_32bytes")
          // V2: "new_hmac_encryption_key_32bytes!" — for keyring rotation tests
          HMAC_KEY_V1: 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=',
          HMAC_KEY_V2: 'bmV3X2htYWNfZW5jcnlwdGlvbl9rZXlfMzJieXRlcyE=',
          HMAC_CURRENT_VERSION: '1',
          // M-17: wrangler.api.toml sets NODE_ENV = "production" in the default [vars] block.
          // Miniflare inherits this binding, so DO test-only methods would throw without an
          // explicit override. Setting NODE_ENV to '' (empty string) is falsy and does NOT
          // match 'production' or 'staging', so the gate passes in the test environment.
          // The throw-path tests (production/staging) run under separate vitest configs
          // (vitest.do-gating-throw.config.mts / vitest.do-gating-staging.config.mts) that
          // either omit or explicitly override NODE_ENV, so they are unaffected by this binding.
          NODE_ENV: '',
        },
        // inline AdminGuardDO stub. ADMIN_GUARD is NOT declared in
        // wrangler.api.toml (DO ownership split per v0.17.0 — AdminGuardDO lives in
        // admin-worker). Tests for api-worker routes that use checkAdminAuth (checkout,
        // scrub) need the binding to resolve. Inline JS only — Vite transform does not
        // apply to secondary workers (see vitest.admin.config.mts lines 26-32).
        workers: [
          {
            name: 'admin-guard-stub',
            script: `
import { DurableObject } from 'cloudflare:workers';
export class AdminGuardDO extends DurableObject {
  async checkAndIncrement(ipKey, globalKey, maxIp, maxGlobal, ttlSec, request_id) {
    return { blocked: false };
  }
  async resetIp(ipKey) {}
  async _resetForTest() {
    await this.ctx.storage.deleteAll();
  }
}
export default { fetch() { return new Response('admin-guard-stub'); } };
`,
            modules: true,
          },
        ],
        // bind ADMIN_GUARD in the primary worker's env to the stub
        // class above. Required because wrangler.api.toml does NOT declare this binding.
        durableObjects: {
          ADMIN_GUARD: { className: 'AdminGuardDO', scriptName: 'admin-guard-stub' },
        },
      },
    }),
  ],
  test: {
    // workerd cold-start on CI runners can take 10–20s;
    // raise timeouts to avoid false failures on applySchema() in beforeAll.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    // cap parallelism on 2-vCPU GitHub Actions runners to
    // prevent spurious timing failures; dev machines run with full parallelism.
    // Note: the full-suite run emits ~8-9 "Worker exited unexpectedly" unhandled errors
    // after all tests complete. These are a benign WebSocket close race in
    // @cloudflare/vitest-pool-workers' pool teardown — not test failures (verified: the
    // crash persists unchanged after eliminating the SessionGuardDO alarms, and is not
    // fixed by upgrading to pool-workers 0.17.0 / miniflare 4.20260630.0). The miniflare
    // 4.20260623.0 bump turned this from a tolerated warning into a fatal exit 1, so
    // `npm test` / `test:coverage` / `test:admin` run through
    // scripts/vitest-teardown-tolerant.mjs, which overrides the exit code to 0 ONLY when
    // every test passed and no coverage threshold failed (real failures still fail).
    maxWorkers: process.env.CI ? 2 : undefined,
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/.claude/worktrees/**',
      '.worktrees/**',
      'admin-spa/**',
      'apps/console/**',
      'tests/marketing/**',
      // sdk/ts/ has its own vitest config and Node pool — exclude from Workers pool.
      // Run via: cd sdk/ts && npm test
      'sdk/ts/**',
      // card/ runs under node --test with its own runner (npm test --prefix card).
      'card/**',
      // Connection-pinning tests exercise the Node-only undici transport gate (mocks `undici`,
      // asserts a pinned Agent is constructed). Under the Workers pool `navigator.userAgent` is
      // 'Cloudflare-Workers', so the gate correctly disables pinning and the assertions don't apply.
      // Runs under the Node pool via: npx vitest run --config vitest.sdk.config.mts
      'tests/sdk/sphyr_pinning.test.ts',
      // Node-only (node:fs fixtures + on-disk script import); segfaults workerd under this pool.
      // Runs under the Node pool via: npm run test:node
      'tests/release/generate-trust-artifacts.test.ts',
      // Source-text scan of the gateway error codes vs both SDK lists (reads files with node:fs).
      // Runs under the Node pool via: npm run test:node
      'tests/sdk/error_code_parity.test.ts',
      // Benchmark regression gate excluded from default full-suite run.
      // Under full-suite parallel execution (68 files, shared Miniflare process), Miniflare
      // latency spikes produce false failures against the tightened 2ms threshold
      // (post-consolidation phaseHmac/phaseRateLimit p95: 5ms→1ms → threshold 10ms→2ms).
      // Run the gate in isolation: npx vitest run --config vitest.bench.config.mts
      'tests/mcp/pipeline_bench.test.ts',
      // Accuracy scorecard: a measurement, not a gate. Run with: npm run scorecard
      'tests/scorecard/**',
      // admin tests run under vitest.admin.config.mts targeting wrangler.admin.toml
      'tests/lib/ip-allowlist.admin.test.ts',
      'tests/routes/admin-api.test.ts',
      'tests/admin-spa-fallback.test.ts',
      'tests/durable-objects/admin-guard.test.ts',
      'tests/lib/admin.test.ts',
      'tests/lib/admin-auth.test.ts',
      'tests/routes/admin/latency.test.ts',
      'tests/mcp/admin_suite_analytics.test.ts',
      'tests/mcp/admin_suite_keys.test.ts',
      'tests/mcp/admin_suite_ops.test.ts',
      // admin_rekey_hmac tool scaffold — admin pool only
      'tests/mcp/admin_rekey_hmac.test.ts',
      // surface-split: these admin route tests require ADMIN_GUARD DO (admin-worker only)
      'tests/routes/allowlists-api.test.ts',
      'tests/routes/customers-api.test.ts',
      'tests/routes/forensics-api.test.ts',
      'tests/routes/keys.test.ts',
      'tests/routes/overview.test.ts',
      'tests/routes/settings-api.test.ts',
      'tests/routes/threats-api.test.ts',
      // admin-login-path tests src/routes/admin.ts (legacy cookie router) and
      // requires admin-worker bindings (ADMIN_GUARD, session KV routing).
      // Covered by vitest.admin.config.mts — passes there with correct bindings.
      'tests/routes/admin-login-path.test.ts',
      // Node.js static file check — uses fs.readFileSync; @vitest-environment node is overridden by cloudflare pool
      'tests/phase-65-surface-split.test.ts',
      // SDK bundle integrity checks require Node.js fs access to real dist/ files.
      // Cloudflare Workers Miniflare sandbox virtualises the filesystem — readFileSync throws
      // "no such file". Run separately: npx vitest run --config vitest.config.node.mts tests/sdk/sphyr_bundle_exports.test.ts
      'tests/sdk/sphyr_bundle_exports.test.ts',
      // Playwright a11y spec — uses @playwright/test runner, not vitest.
      // Picked up by the *.spec.ts glob but fails because @playwright/test is not
      // available in the Cloudflare Workers pool. Run separately via Playwright.
      'tests/a11y/a11y.spec.ts',
      // Admin Playwright a11y spec — same reason as above.
      'tests/a11y/admin/admin.spec.ts',
      // OAuth E2E Playwright spec — uses @playwright/test runner, not vitest.
      // Requires running dev servers; excluded from vitest pool (same reason as a11y.spec.ts).
      'tests/a11y/oauth-next.spec.ts',
      // Cold-start tests — use per-guard vitest configs with misconfigured bindings.
      // Running under the default api-worker pool (valid ADMIN_KEY_ID) would fail assertions
      // that expect CONFIG_ERROR. Run via: npm run test:cold-start
      'tests/cold-start/entropy-gate.test.ts',
      // M-17: DO test-method gate throw tests — use vitest.do-gating-throw.config.mts or
      // vitest.do-gating-staging.config.mts. These tests require NODE_ENV = "production" or
      // "staging" in the DO env; the main config overrides NODE_ENV = '' to allow beforeEach
      // to call _resetForTest() as a cleanup helper.
      'tests/durable-objects/test-method-gating-throw.test.ts',
      'tests/cold-start/missing-honeytoken.test.ts',
      'tests/cold-start/log-salt-mismatch.test.ts',
      // partial-keyring fail-closed gate — runs under vitest.cold-start-05-hmac-keyring.config.mts
      // (HMAC_CURRENT_VERSION=2 with HMAC_KEY_V2 absent). The default pool has a valid keyring, so the
      // CONFIG_ERROR assertion fails. Run via: npm run test:cold-start
      'tests/cold-start/hmac-keyring-missing.test.ts',
      // SDK integration tests that require marketing-app files to exist.
      // Run separately when apps/marketing/ is present.
      'tests/sdk/phase-76-docs-validation.test.ts',
      'tests/sdk/phase-90-docs-validation.test.ts',
      // These SDK tests cannot migrate to sdk/ts/ (import packages/cli or src/lib —).
      // Run separately via vitest.config.node.mts.
      'tests/sdk/sphyr_utils.test.ts',
      'tests/sdk/sphyr_latency.bench.test.ts',
      'tests/sdk/sphyr_latency.regression.test.ts',
      // proxy.test.ts, sphyrerror.test.ts, parse-tool-result.test.ts migrated to
      // sdk/ts/tests/ (dist-dependent set) — now run via `cd sdk/ts && npm test`.
      // CLI loopback tests use Node.js net.createServer — incompatible with Workers pool.
      // Run separately: npx vitest run --config vitest.config.node.mts tests/cli/loopback.test.mjs
      'tests/cli/loopback.test.mjs',
      // Every tests/cli file is a Node-only test (node:fs, node:os, child processes) and is
      // listed in vitest.config.node.mts. In the Workers pool they crash the worker or cannot
      // read repo files, and the teardown-tolerant wrapper hid that as "unhandled errors".
      'tests/cli/**',
      // E2E smoke test uses wrangler.unstable_dev() subprocess — incompatible with Workers pool.
      // Run separately: npx vitest run --config vitest.config.node.mts tests/e2e/smoke.test.ts
      'tests/e2e/smoke.test.ts',
      // Architecture fitness-function tests use Node.js readdirSync on host paths — Miniflare
      // virtualises the filesystem so host paths are not accessible. Run via the node pool:
      // npx vitest run --config vitest.config.node.mts tests/architecture/security-invariants.test.ts
      'tests/architecture/**',
      // schema-parity test reads migrations/ from host filesystem via readFileSync.
      // Miniflare virtualises the filesystem — readFileSync throws "no such file" in the Workers pool.
      // Run via the node pool: npx vitest run --config vitest.config.node.mts tests/lib/notification-schema.test.ts
      'tests/lib/notification-schema.test.ts',
    ],
    coverage: {
      provider: 'istanbul',
      include: ['src/**/*.ts'],
      exclude: [
        'src/lib/validate-secrets.ts', // dead module — deleted, excluded to block accidental re-creation
        // Admin-worker only — covered by vitest.admin.config.mts, not the api test pool
        'src/admin-entry.ts',
        'src/durable-objects/admin-guard.ts',
        'src/routes/admin-api.ts',
        'src/routes/admin.ts',
        'src/routes/admin/**',
        'src/mcp/tools/admin/**',
        // Dual .ts/.js files: workerd loads the pre-compiled .js so Istanbul never instruments the .ts
        'src/lib/ae-sql.ts',
        'src/lib/server-timing.ts',
        'src/lib/validate-config.ts',
        'src/lib/db/**',
        // Gateway pipeline phases: workerd module boundary prevents Istanbul instrumentation
        'src/mcp/gateway/phases/**',
        'src/mcp/gateway/pipeline.ts',
        'src/mcp/utils/errors.ts',
        'src/mcp/tools/sphyr_net.ts',
        // SessionGuardDO source: DO RPC stub prevents Istanbul from tracing execution
        'src/durable-objects/session-guard.ts',
        // Job files — dual .ts/.js; workerd loads .js so .ts shows 0%
        'src/jobs/**',
        // Admin auth — primarily covered by vitest.admin.config.mts tests
        'src/lib/admin-auth.ts',
        // Other files that are unreachable / dead from the api test pool
        'src/lib/csp.ts',
        'src/mcp/gateway/block.ts',
        'src/mcp/tools/admin_suite.ts',
        'src/routes/legal.ts',
        'src/types.ts',
      ],
      reporter: ['text', 'json', 'html'],
      reportOnFailure: true,
      thresholds: {
        statements: 80,
        lines: 80,
        // Branch threshold ratcheted 75 → 78 in plan 92-09 (Outcome A) after
        // cluster-H uplift (webhook.ts 44.77→91.04, audit_sess.ts
        // 11.11→97.22, idempotency-middleware.ts 0→100 — see plan 92-08 SUMMARY).
        // Measured root-suite branch coverage post-uplift: 81.34% (789/970), comfortably
        // above the new 78% floor. Held below 80 because error-path branches in
        // fire-and-forget code (alert.ts) remain untested without live Stripe/Unkey
        // fixtures; all security-critical branches (sphyr_net pipeline, HMAC, rate-limit)
        // are tested via dedicated test suites.
        branches: 78,
        functions: 80,
      },
    },
  },
});
