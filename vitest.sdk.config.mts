// vitest.sdk.config.mts
// Dedicated config for SDK benchmark and regression tests.
// These tests run in the Node.js pool (not the Cloudflare Workers pool) because
// they test the JS SDK client from the outside, exercising a running wrangler dev
// instance over HTTP — exactly as a real Node.js consumer would.
// Node.js pool is correct here: SDK tests exercise a running wrangler dev instance over HTTP,
// the same way a real consumer would — no Workers runtime needed in the test process.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/sdk/**/*.test.ts'],
    testTimeout: 120_000,
  },
});
