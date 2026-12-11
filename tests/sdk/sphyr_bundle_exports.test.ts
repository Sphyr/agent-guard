// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * tests/sdk/sphyr_bundle_exports.test.ts
 *
 * Covers retry policy class-based detection at the bundle level
 * and ERR-04 (no duplicate SphyrError class definition in dist/index.cjs).
 *
 * Approach: import path alignment makes both import chains resolve to the same
 * physical dist/errors.js → esbuild inlines once → single class identity within
 * the bundle. Tests verify within-bundle identity only (not cross-module), because
 * CJS bundles with inlined classes and separate CJS modules have different class
 * instances by design (different module scopes).
 *
 * MUST FAIL against the pre-fix bundle (SphyrError2 rename present).
 * MUST PASS after the two-step tsup build + import path alignment in
 * retry-policy.ts and index.ts.
 *
 * Run: npx vitest run --config vitest.config.node.mts tests/sdk/sphyr_bundle_exports.test.ts
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..');
const req = createRequire(import.meta.url);

// Load the CJS bundle once; all tests share the same module instance.
const indexBundle = req(resolve(repoRoot, 'sdk/ts/dist/index.cjs'));

describe('SDK bundle exports — ERR-04 single class identity', () => {
  it('dist/index.cjs contains no SphyrError2 token (no duplicate class rename)', () => {
    const bundleText = readFileSync(resolve(repoRoot, 'sdk/ts/dist/index.cjs'), 'utf8');
    expect(bundleText.includes('SphyrError2')).toBe(false);
  });

  it('dist/client.cjs contains no SphyrError2 token', () => {
    const bundleText = readFileSync(resolve(repoRoot, 'sdk/ts/dist/client.cjs'), 'utf8');
    expect(bundleText.includes('SphyrError2')).toBe(false);
  });
});

describe('SDK bundle exports — ERR-03 retry-policy bundle integration', () => {
  it('makeSphyrError from index.cjs produces instances of SphyrError from index.cjs', () => {
    // Both SphyrError and makeSphyrError come from the same inlined class in index.cjs.
    // Pre-fix: classifyError used SphyrError2 (Copy2) but makeSphyrError used SphyrError
    // (Copy1) — instanceof always returned false. Post-fix: one class → instanceof true.
    const { SphyrError, makeSphyrError } = indexBundle;
    const err = makeSphyrError({
      error: 'rate limited',
      code: 'RATE_LIMITED',
      retryable: false,
      request_id: 'req-1',
      docs_url: '',
    });
    expect(err instanceof SphyrError).toBe(true);
  });

  it('SphyrRateLimitError from index.cjs is instanceof SphyrError from index.cjs', () => {
    const { SphyrError, SphyrRateLimitError } = indexBundle;
    const err = new SphyrRateLimitError('too many requests', {
      code: 'RATE_LIMITED',
      retryable: true,
      requestId: 'r1',
      docsUrl: '',
    });
    expect(err instanceof SphyrError).toBe(true);
    expect(err instanceof SphyrRateLimitError).toBe(true);
  });
});
