// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { Hono } from 'hono';
import { securityHeadersMiddleware } from '../../src/lib/security-headers';

function makeApp(overrideCSP?: string) {
  const app = new Hono();
  app.use('*', securityHeadersMiddleware);
  app.get('/test', (c) => {
    if (overrideCSP) c.res.headers.set('Content-Security-Policy', overrideCSP);
    return c.json({ ok: true });
  });
  return app;
}

describe('securityHeadersMiddleware', () => {
  it('sets HSTS header unconditionally', async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('Strict-Transport-Security')).toBe(
      'max-age=63072000; includeSubDomains; preload',
    );
  });

  it('sets Permissions-Policy header', async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('Permissions-Policy')).toContain('camera=()');
  });

  it('sets X-Frame-Options: DENY when not already set', async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
  });

  it('sets X-Content-Type-Options: nosniff when not already set', async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });

  it('sets Referrer-Policy: no-referrer when not already set', async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
  });

  it("sets default CSP \"default-src 'none'\" for API routes", async () => {
    const res = await makeApp().fetch(new Request('http://localhost/test'));
    expect(res.headers.get('Content-Security-Policy')).toBe("default-src 'none'");
  });

  it('does not override a CSP already set by route-specific middleware', async () => {
    const adminCsp = "default-src 'self'; script-src 'self'";
    const app = new Hono();
    app.use('*', securityHeadersMiddleware);
    // Simulate route-specific middleware setting CSP before the handler
    app.use('*', async (c, next) => {
      await next();
      c.res.headers.set('Content-Security-Policy', adminCsp);
    });
    app.get('/test', (c) => c.json({ ok: true }));
    const res = await app.fetch(new Request('http://localhost/test'));
    // The route-specific CSP should win because it runs before global post-handler
    expect(res.headers.get('Content-Security-Policy')).toBe(adminCsp);
  });
});
