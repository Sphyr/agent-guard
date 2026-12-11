// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { Hono } from 'hono';
import type { MiddlewareHandler } from 'hono';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Recreate the requestIdMiddleware logic inline (mirrors src/index.ts — not imported
// because it is not exported; pattern follows tests/lib/security-headers.test.ts).
const requestIdMiddleware: MiddlewareHandler<{ Variables: { request_id: string } }> = async (c, next) => {
  const id = crypto.randomUUID();
  c.set('request_id', id);
  await next();
  c.res.headers.set('X-Request-Id', id);
};

function makeApp() {
  const app = new Hono<{ Variables: { request_id: string } }>();
  app.use('*', requestIdMiddleware);
  app.get('/test', (c) => c.json({ ok: true }));
  app.get('/error', () => {
    throw new Error('boom');
  });
  app.onError((_err, c) => {
    const request_id = c.get('request_id');
    return c.json({ code: 'INTERNAL_ERROR', request_id }, 500);
  });
  return app;
}

describe('requestIdMiddleware', () => {
  it('sets X-Request-Id response header to a valid UUID v4 (48-02-01)', async () => {
    const app = makeApp();
    const res = await app.fetch(new Request('http://localhost/test'));
    const header = res.headers.get('X-Request-Id');
    expect(header).not.toBeNull();
    expect(header).toMatch(UUID_PATTERN);
  });

  it('echoes request_id in error JSON response (48-02-02)', async () => {
    const app = makeApp();
    const res = await app.fetch(new Request('http://localhost/error'));
    expect(res.status).toBe(500);
    const body = await res.json() as { code: string; request_id: string };
    expect(body.request_id).toBeDefined();
    expect(body.request_id).toMatch(UUID_PATTERN);
  });
});
