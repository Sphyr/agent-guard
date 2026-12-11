// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
// Phase 85 / ACOLD-03: isolated cold-start config — exercises getSystemConfig('honeytoken_domain') with empty D1
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.admin.toml' },
      miniflare: {
        // ACOLD-03: ALL VALID bindings — no binding overrides.
        // The failure is triggered by D1 row state (set up in beforeEach inside the test file),
        // NOT by binding misconfiguration. An empty D1 (no honeytoken_domain row) causes
        // getSystemConfig('honeytoken_domain') to return null → CONFIG_ERROR.
        // validateAdminConfig and verifySaltIntegrity must pass first (so all bindings valid here).
        bindings: {
          HMAC_SECRET:        'test_hmac_secret_456_padded_xxxxxxxx',
          LOG_SALT:           'test-log-salt-32bytes-padded!!!!',
          UNKEY_ROOT_KEY:     'test_unkey_root_key',
          ADMIN_KEY_ID:       'key_test_admin_32bytes_padding!!',
          ALERT_WEBHOOK_URL:  'https://hooks.example.com/test-alerts',
        },
        // OQ-1 Option A (adapted): register the api-worker as a secondary miniflare worker
        // so the SESSION_GUARD cross-worker DO binding (script_name = "agent-guard-api" in
        // wrangler.admin.toml) resolves correctly.
        //
        // scriptPath does NOT work here — workerd receives the .ts file uncompiled and throws
        // "Cannot use import statement outside a module". The vitest-pool-workers Vite transform
        // only applies to the primary worker, not secondary workers[] entries.
        //
        // Instead we provide a minimal inline JavaScript stub that exports SessionGuardDO.
        // The stub implements clearRateLimits() (the only method exercised by admin tests) as a
        // real DurableObject so rl_keys_cleared === 3 assertions pass. See 66-RESEARCH.md OQ-1.
        workers: [
          {
            name: 'agent-guard-api',
            // Inline JS (no TypeScript compile needed). SessionGuardDO stub satisfies the
            // cross-worker DO binding: clearRateLimits() is a real DurableObject method so
            // orchestrateKeyResume() increments rl_keys_cleared for each of the 3 shards.
            script: `
import { DurableObject } from 'cloudflare:workers';
export class SessionGuardDO extends DurableObject {
  async clearRateLimits() {
    const [rps, win] = await Promise.all([
      this.ctx.storage.list({ prefix: 'rps:' }),
      this.ctx.storage.list({ prefix: 'w:' }),
    ]);
    const keys = [...rps.keys(), ...win.keys()];
    if (keys.length > 0) {
      await this.ctx.storage.delete(keys);
    }
  }
}
export default { fetch() { return new Response('agent-guard-api stub'); } };
`,
            modules: true,
          },
        ],
      },
    }),
  ],
  test: {
    include: ['tests/cold-start/missing-honeytoken.test.ts'],
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
    ],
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
