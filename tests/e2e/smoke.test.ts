// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Smoke test that boots a
// real Worker subprocess via wrangler.unstable_dev() and asserts /ready
// returns valid JSON. Runs under Node.js forks pool (vitest.config.node.mts),
// NOT the Workers pool, because we need Node.js fetch to hit the subprocess.

import { unstable_dev } from 'wrangler';
import type { Unstable_DevWorker as UnstableDevWorker } from 'wrangler';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

describe('E2E smoke: /ready endpoint', () => {
  let worker: UnstableDevWorker | undefined;
  let startupError: unknown = undefined;

  beforeAll(async () => {
    try {
      worker = await unstable_dev('src/api-entry.ts', {
        config: 'wrangler.api.toml',
        local: true,
        experimental: { disableExperimentalWarning: true },
      });
    } catch (err) {
      // ADMIN_GUARD cross-script binding (wrangler.api.toml:56-58) may fail to
      // resolve in local mode without admin worker running.
      // Pitfall 1: capture the error so the test surfaces a clear diagnostic
      // rather than a generic beforeAll crash that obscures the cause.
      startupError = err;
    }
  }, 60_000); // 60s cold-start budget — Miniflare Workers initialization dominates on CI

  afterAll(async () => {
    // CRITICAL: must call worker.stop() or the test process hangs.
    if (worker) {
      await worker.stop();
    }
  });

  it('starts the worker subprocess without crashing', () => {
    // Surface startup errors (ADMIN_GUARD binding failure, config validation)
    // as a clear test failure rather than a generic "worker is undefined" error.
    if (startupError) {
      throw new Error(`unstable_dev() failed to start worker: ${String(startupError)}`);
    }
    expect(worker).toBeDefined();
  });

  it('returns a valid JSON response for GET /ready (HTTP 200 or 503)', async () => {
    if (!worker) {
      throw new Error('worker did not start - see previous test for diagnostic');
    }

    const resp = await worker.fetch('/ready');

    //  verified at src/api-entry.ts:159-190 + Pitfall 1:
    // - 200 = all bindings ok (D1, KV, Unkey)
    // - 503 = any binding down (Unkey may return non-200 in local mode w/o real key)
    // - 500 = Worker process crashed (NOT acceptable; indicates startup or routing bug)
    // The smoke test goal is "worker starts and routes correctly",
    // not exhaustive behavior testing.
    expect([200, 503]).toContain(resp.status);

    // Body must be valid JSON (not an HTML 500 page or text error)
    const body = (await resp.json()) as Record<string, unknown>;
    expect(body).not.toBeNull();
    expect(typeof body).toBe('object');

    // /ready returns { d1, kv, unkey } per src/api-entry.ts.
    // At least one key must be present — guards against generic error page responses.
    const expectedKeys = ['d1', 'kv', 'unkey'];
    expect(expectedKeys.some((k) => k in body)).toBe(true);
  });
});
