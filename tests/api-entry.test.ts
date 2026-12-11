// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// NOTE: This test exists to satisfy  zero-tolerance coverage — it proves that src/api-entry.ts
// is import-reachable from the api Workers pool and that its public exports are present.
// Full route coverage is provided by tests/routes/*.test.ts.

import { describe, it, expect, beforeAll } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { applySchema } from './helpers/db';
import worker, { SessionGuardDO } from '../src/api-entry';

beforeAll(async () => {
  await applySchema();
});

describe('api-entry worker default export', () => {
  it('exports a fetch handler function', () => {
    expect(typeof worker.fetch).toBe('function');
  });

  it('exports a scheduled handler function', () => {
    expect(typeof worker.scheduled).toBe('function');
  });
});

describe('SessionGuardDO named export', () => {
  it('is exported as a class (constructor function)', () => {
    expect(typeof SessionGuardDO).toBe('function');
  });
});

describe('/health smoke test', () => {
  it('returns 200 with { status: ok } from the Hono app', async () => {
    const ctx = createExecutionContext();
    const response = await worker.fetch(
      new Request('https://x.test/health'),
      env as unknown as Parameters<typeof worker.fetch>[1],
      ctx,
    );
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toEqual({ status: 'ok' });
  });
});

describe('console SPA proxy host restriction [@security]', () => {
  it('does not serve console SPA for arbitrary.workers.dev hosts [@security]', async () => {
    const ctx = createExecutionContext();
    const resp = await worker.fetch(
      new Request('https://attacker-account.workers.dev/', {
        headers: { accept: 'text/html' },
      }),
      env as unknown as Parameters<typeof worker.fetch>[1],
      ctx,
    );
    expect(resp.status).toBe(404);
  });
});
