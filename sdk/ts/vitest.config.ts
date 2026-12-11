// vitest.config.ts — sdk/ts standalone Node pool configuration
//
// Uses pool: 'forks' (not 'threads') to isolate module state between test files.
// instrument.ts mutates globalThis.fetch and axios.defaults.adapter at module scope;
// forks pool gives each test file its own V8 isolate, preventing state bleed.
//
// Usage:
//   cd sdk/ts && npm test                         (run all tests)
//   cd sdk/ts && npm run test:coverage            (run with v8 coverage)
//   cd sdk/ts && npx vitest run tests/<file>.test.ts   (single file)
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    pool: 'forks',
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['*.ts'],
      exclude: [
        '*.config.*', // vitest.config.ts, tsup.config.ts, tsup.config.errors.ts
        '*.d.ts', // index.d.ts — type declarations, no executable code
        'proxy.ts', // requires dist/proxy.cjs, runs process.exit() at module eval
        'guard.ts', // top-level process.exit() at module eval — same reason as proxy.ts
        'index.ts', // barrel re-export — no logic to cover
        'dist',
        'node_modules',
      ],
      reporter: ['text', 'json', 'html'],
      reportOnFailure: true,
      thresholds: {
        statements: 70,
        branches: 70,
        functions: 70,
        lines: 70,
      },
    },
  },
});
