// D-11 (Phase 59): Dedicated benchmark config for the pipeline regression gate.
// Run with: npx vitest run --config vitest.bench.config.mts
// This config runs pipeline_bench.test.ts in isolation (single file, no parallel load)
// to ensure reliable latency measurements against the 2ms gate threshold.
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.api.toml' },
      miniflare: {
        bindings: {
          HMAC_SECRET:            'test_hmac_secret_456_padded_xxxxxxxx',
          LOG_SALT:               'test-log-salt-32bytes-padded!!!!!',
          UNKEY_ROOT_KEY:         'test_unkey_root_key',
          STRIPE_SECRET_KEY:      'sk_test_placeholder',
          STRIPE_WEBHOOK_SECRET:  'whsec_test_placeholder',
          ADMIN_KEY_ID:           'key_test_admin_32bytes_padding!!',
          ALERT_WEBHOOK_URL:      'https://hooks.example.com/test-alerts',
          STRIPE_TOPUP_PRICE_ID:  'price_test_topup_placeholder',
          GITHUB_CLIENT_ID:       'test_github_client_id',
          GITHUB_CLIENT_SECRET:   'test_github_client_secret',
          CONSOLE_URL:            'https://console.sphyr.io',
          CONSOLE_PAGES_URL:      'https://sphyr-console.pages.dev',
        },
      },
    }),
  ],
  test: {
    include: ['tests/mcp/pipeline_bench.test.ts'],
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
    ],
  },
});
