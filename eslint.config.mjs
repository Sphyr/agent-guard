// @ts-check
import tseslint from '@typescript-eslint/eslint-plugin';
import tsParser from '@typescript-eslint/parser';
import prettierConfig from 'eslint-config-prettier';
import jestDom from 'eslint-plugin-jest-dom';
import testingLibrary from 'eslint-plugin-testing-library';

export default [
  {
    ignores: [
      'node_modules/**',
      'dist/**',
      '.wrangler/**',
      'coverage/**',
      // Pre-compiled .js siblings of .ts sources (workerd loads .js; lint the .ts originals instead)
      'src/**/*.js',
    ],
  },
  {
    files: ['src/**/*.ts', 'examples/**/*.ts'],
    languageOptions: {
      parser: tsParser,
      parserOptions: {
        ecmaVersion: 'latest',
        sourceType: 'module',
      },
    },
    plugins: {
      '@typescript-eslint': tseslint,
    },
    rules: {
      ...tseslint.configs.recommended.rules,
      // Prevent future monolith regression — any function exceeding 100 lines
      // triggers a warning so it gets reviewed before merging.
      'max-lines-per-function': ['warn', { max: 100, skipBlankLines: true, skipComments: true }],
      // TypeScript-specific rules
      '@typescript-eslint/no-explicit-any': 'warn',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      // Regression guard: block dynamic-argument throws of built-in Error
      // subclasses because the argument may contain PII at runtime. All
      // server-side throw sites use SphyrError (src/lib/server-error.ts)
      // which carries typed structured context the logger reads via err.code /
      // err.context, never err.message.
      //
      // Selector 1: template-literal interpolation — `throw new Error(`HTTP ${x}`)`.
      // Selector 2: string concatenation — `throw new Error('HTTP ' + x)`.
      // The regex on callee.name covers the built-in Error family (Error,
      // TypeError, RangeError, ReferenceError, SyntaxError, EvalError,
      // URIError).
      //
      // KNOWN GAP: bare-identifier arguments like
      // `throw new Error(someDynamicVariable)` are not caught here — the
      // no-restricted-syntax engine cannot perform data-flow analysis to
      // distinguish a constant from a runtime-derived value. Code review
      // is the remaining defense for that pattern.
      'no-restricted-syntax': [
        'error',
        {
          selector:
            'ThrowStatement > NewExpression[callee.name=/^(Error|TypeError|RangeError|ReferenceError|SyntaxError|EvalError|URIError)$/] > TemplateLiteral',
          message:
            'Do not throw a built-in Error subclass with a template-literal argument — runtime values may contain PII. ' +
            'Use new SphyrError(code, { context }) from src/lib/server-error.ts instead.',
        },
        {
          selector:
            "ThrowStatement > NewExpression[callee.name=/^(Error|TypeError|RangeError|ReferenceError|SyntaxError|EvalError|URIError)$/] > BinaryExpression[operator='+']",
          message:
            'Do not throw a built-in Error subclass with a string-concatenation argument — runtime values may contain PII. ' +
            'Use new SphyrError(code, { context }) from src/lib/server-error.ts instead.',
        },
        {
          selector:
            "CatchClause Property[key.name='message'][value.type='MemberExpression'][value.property.name='message']",
          message:
            'Do not pass .message directly to log fields — raw Error.message may contain PII. ' +
            'Wrap with new SphyrError(code, { context }) and pass as error: sphyrErr.',
        },
        {
          selector: "CatchClause CallExpression[callee.property.name='toString'][callee.object.type='Identifier']",
          message:
            'Do not call .toString() on an error — it expands to err.message which may contain PII. ' +
            'Use new SphyrError(code, { context }) and pass as error: sphyrErr to log.* calls.',
        },
      ],
    },
  },
  // Ban Date.now() in test files to enforce time determinism. Pick the right tool:
  //   • Fixture timestamp (value not under test) → fixtureNowMs()/fixtureNowSec()
  //     from tests/helpers/clock.ts.
  //   • Elapsed-time / constant-time assertion → performance.now() (monotonic, not banned).
  //   • Assertion on a specific instant / time bucket → freezeClock()/FIXED_MS from
  //     tests/helpers/frozen-clock.ts (vi.useFakeTimers() + vi.setSystemTime()).
  // INTENTIONALLY test-scoped only: production code may use Date.now() freely for
  // wall-clock timestamps (cache TTLs, session logging, credit burn rate). Production
  // timing accuracy is a feature; time determinism is a test-quality requirement.
  {
    files: [
      'tests/**/*.test.ts',
      'tests/**/*.test.tsx',
      'apps/console/src/__tests__/**/*.test.ts',
      'apps/console/src/__tests__/**/*.test.tsx',
      'admin-spa/src/__tests__/**/*.test.ts',
      'admin-spa/src/__tests__/**/*.test.tsx',
    ],
    languageOptions: {
      parser: tsParser,
      parserOptions: {
        ecmaVersion: 'latest',
        sourceType: 'module',
      },
    },
    rules: {
      'no-restricted-syntax': [
        'error',
        {
          selector: "CallExpression[callee.object.name='Date'][callee.property.name='now']",
          message:
            'Do not read the real clock in tests. Fixture timestamp → fixtureNowMs()/fixtureNowSec() (tests/helpers/clock.ts); elapsed-time measurement → performance.now(); assertion on a specific instant → freezeClock()/FIXED_MS (tests/helpers/frozen-clock.ts).',
        },
      ],
    },
  },
  // ─── React Testing Library / jest-dom assertion-quality rules ────────────────
  // Enforces the lint-able subset of the "Test Authoring Quality Bar"
  // on the RTL test surface (console + admin-spa). Root tests/ are Workers/Miniflare
  // tests with no React Testing Library, so these rules are scoped away from them.
  // Each rule catches a real false-pass / flake class, NOT a style preference:
  //   • prefer-in-document — `toBeDefined()` on a getBy* query is a no-op matcher
  //     (the query already throws on absence); assert `toBeInTheDocument()` instead.
  //   • await-async-queries / await-async-utils — an un-awaited findBy*/waitFor
  //     resolves AFTER the assertion, so the test can pass before the UI settles.
  //   • no-await-sync-queries — awaiting a synchronous getBy*/queryBy* masks a bug.
  //   • no-wait-for-multiple-assertions — only the last assertion in a waitFor is
  //     retried; earlier ones can flake or silently mask a failure.
  //   • no-debugging-utils — screen.debug()/logRoles() left in committed tests.
  // The broader `jest-dom` flat/recommended and `testing-library` flat/react configs
  // exist if a stricter (more stylistic) bar is wanted later — left off to keep this
  // to high-signal, defect-catching rules only.
  {
    files: [
      'apps/console/src/**/*.test.ts',
      'apps/console/src/**/*.test.tsx',
      'admin-spa/src/**/*.test.ts',
      'admin-spa/src/**/*.test.tsx',
    ],
    languageOptions: {
      parser: tsParser,
      parserOptions: { ecmaVersion: 'latest', sourceType: 'module' },
    },
    plugins: {
      'jest-dom': jestDom,
      'testing-library': testingLibrary,
    },
    rules: {
      'jest-dom/prefer-in-document': 'error',
      'testing-library/await-async-queries': 'error',
      'testing-library/await-async-utils': 'error',
      'testing-library/no-await-sync-queries': 'error',
      'testing-library/no-wait-for-multiple-assertions': 'error',
      'testing-library/no-debugging-utils': 'error',
    },
  },
  // Prettier disables all ESLint formatting rules that could conflict
  prettierConfig,
];
