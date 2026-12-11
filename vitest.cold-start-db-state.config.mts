// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
// Phase 105 (was Phase 85 / ACOLD-03 + ACOLD-04): merged cold-start config —
// exercises getSystemConfig('honeytoken_domain') with empty D1 (ACOLD-03) AND
// verifySaltIntegrity with stale D1 fingerprint (ACOLD-04). Both scenarios use
// identical ALL-VALID bindings; failures are triggered by per-test D1 row state
// set up in each test file's beforeEach, NOT by binding misconfiguration.
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';
import { SESSION_GUARD_STUB_SCRIPT } from './tests/helpers/session-guard-stub.mjs';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.admin.toml' },
      miniflare: {
        // ALL VALID bindings — no binding overrides. validateAdminConfig and verifySaltIntegrity
        // must pass first (so all bindings valid here). The failure modes for ACOLD-03 and
        // ACOLD-04 are triggered exclusively by D1 row state inside each test's beforeEach.
        bindings: {
          HMAC_SECRET: 'test_hmac_secret_456_padded_xxxxxxxx',
          LOG_SALT: 'test-log-salt-32bytes-padded!!!!',
          UNKEY_ROOT_KEY: 'test_unkey_root_key',
          ADMIN_KEY_ID: 'key_test_admin_32bytes_padding!!',
          ALERT_WEBHOOK_URL: 'https://hooks.example.com/test-alerts',
        },
        // Phase 105: stub extracted to tests/helpers/session-guard-stub.mts.
        // See that file for the SessionGuardDO surface contract.
        workers: [
          {
            name: 'agent-guard-api',
            script: SESSION_GUARD_STUB_SCRIPT,
            modules: true,
          },
        ],
      },
    }),
  ],
  test: {
    include: ['tests/cold-start/missing-honeytoken.test.ts', 'tests/cold-start/log-salt-mismatch.test.ts'],
    exclude: ['**/node_modules/**', '**/dist/**'],
    // Phase 66 TEST-01 (D-08): match the api config — workerd cold-start can exceed
    // the 5_000ms test default and the 10_000ms hook default on cold CI runners.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    // Phase 66 TEST-04 (D-10): cap CI parallelism for stability; dev runs unrestricted.
    // CRITICAL: vitest v4 API — top-level test.maxWorkers, NOT poolOptions.workers.maxWorkers
    // (which was removed in v4 and is silently ignored). See 66-RESEARCH.md Pattern 2.
    maxWorkers: process.env.CI ? 2 : undefined,
  },
});
