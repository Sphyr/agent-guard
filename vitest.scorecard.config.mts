// Accuracy scorecard config: reuses the default Workers-pool setup (bindings, secrets,
// compatibility flags) and runs only tests/scorecard, which the default suite excludes.
// Run with: npm run scorecard   (results: docs/SCORECARD.md)
import base from './vitest.config.mts';

const test = base.test ?? {};

export default {
  ...base,
  test: {
    ...test,
    include: ['tests/scorecard/**/*.scorecard.test.ts'],
    exclude: ['**/node_modules/**', '**/dist/**'],
    coverage: { enabled: false },
  },
};
