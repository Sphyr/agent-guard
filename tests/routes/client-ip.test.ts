// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { Hono } from 'hono';
import { getClientIp } from '../../src/lib/client-ip';

function makeApp() {
  const app = new Hono();
  app.get('/ip', (c) => {
    const ip = getClientIp(c);
    return c.json({ ip });
  });
  return app;
}

describe('getClientIp', () => {
  it('returns CF-Connecting-IP when present', async () => {
    const app = makeApp();
    const res = await app.fetch(
      new Request('http://localhost/ip', { headers: { 'CF-Connecting-IP': '1.2.3.4' } }),
    );
    const body = (await res.json()) as { ip: string | null };
    expect(body.ip).toBe('1.2.3.4');
  });

  it('returns null when CF-Connecting-IP is absent', async () => {
    const app = makeApp();
    const res = await app.fetch(new Request('http://localhost/ip'));
    const body = (await res.json()) as { ip: string | null };
    expect(body.ip).toBeNull();
  });

  it('does NOT use X-Forwarded-For (attacker-controlled)', async () => {
    const app = makeApp();
    const res = await app.fetch(
      new Request('http://localhost/ip', { headers: { 'X-Forwarded-For': '9.9.9.9' } }),
    );
    const body = (await res.json()) as { ip: string | null };
    // Should be null, not '9.9.9.9' — X-Forwarded-For is not trusted
    expect(body.ip).toBeNull();
  });
});
