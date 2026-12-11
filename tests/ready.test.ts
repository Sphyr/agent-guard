// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from './helpers/fetch-mock';
import { applySchema, resetTestState } from './helpers/db';
import app from '../src/api-entry';

// Helper to call GET /ready in the test environment
async function callReady(): Promise<{ status: number; body: Record<string, string> }> {
  const ctx = createExecutionContext();
  const req = new Request('http://localhost/ready');
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  const body = (await res.json()) as Record<string, string>;
  return { status: res.status, body };
}

describe('GET /ready', () => {
  beforeAll(async () => {
    await applySchema();
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterAll(() => {
    fetchMock.deactivate();
  });

  afterEach(async () => {
    fetchMock.assertNoPendingInterceptors();
    await resetTestState();
  });

  // Unkey removed from /ready. Response now has exactly { d1, kv }.
  it('returns 200 with { d1: ok, kv: ok } when all healthy', async () => {
    const { status, body } = await callReady();

    expect(status).toBe(200);
    expect(body).toEqual({ d1: 'ok', kv: 'ok' });
  });

  it('response body has exactly keys d1, kv (no unkey — AUTH-04)', async () => {
    const { body } = await callReady();

    expect(Object.keys(body).sort()).toEqual(['d1', 'kv']);
    expect(['ok', 'down']).toContain(body.d1);
    expect(['ok', 'down']).toContain(body.kv);
    // Confirm unkey key is absent
    expect(body.unkey).toBeUndefined();
  });

  it('returns 503 with d1: down when D1 probe throws', async () => {
    // prepare() must return a statement-like object whose .run() rejects — a synchronous
    // throw from prepare() escapes Promise.allSettled before it can catch it.
    const dbSpy = vi.spyOn(env.DB, 'prepare').mockImplementation(() => ({
      run: () => Promise.reject(new Error('D1_SIMULATED_FAILURE')),
      bind: () => ({ run: () => Promise.reject(new Error('D1_SIMULATED_FAILURE')) }),
      first: () => Promise.reject(new Error('D1_SIMULATED_FAILURE')),
      all: () => Promise.reject(new Error('D1_SIMULATED_FAILURE')),
      raw: () => Promise.reject(new Error('D1_SIMULATED_FAILURE')),
    } as any));

    try {
      const { status, body } = await callReady();
      expect(status).toBe(503);
      expect(body.d1).toBe('down');
      expect(body.kv).toBe('ok');
    } finally {
      dbSpy.mockRestore();
    }
  });

  it('returns 503 with kv: down when KV probe throws', async () => {
    // SESSIONS.get() must return a rejected promise — a synchronous throw escapes
    // Promise.allSettled before it can catch it.
    const originalGet = env.SESSIONS.get.bind(env.SESSIONS);
    const kvSpy = vi.spyOn(env.SESSIONS, 'get').mockImplementation((key: string | string[], options?: any) => {
      if (typeof key === 'string' && key === '__ready__') {
        return Promise.reject(new Error('KV_SIMULATED_FAILURE'));
      }
      if (Array.isArray(key)) {
        return originalGet(key, options) as Promise<any>;
      }
      return originalGet(key, options) as Promise<any>;
    });

    try {
      const { status, body } = await callReady();
      expect(status).toBe(503);
      expect(body.kv).toBe('down');
      expect(body.d1).toBe('ok');
    } finally {
      kvSpy.mockRestore();
    }
  });
});
