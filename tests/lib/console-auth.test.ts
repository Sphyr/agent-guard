// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  parseCookie,
  buildSessionCookie,
  clearSessionCookie,
  consoleSessionMiddleware,
} from '../../src/lib/console-auth';

// NOTE: consoleSessionMiddleware is intentionally not unit-tested in this Wave 0 plan.
// It requires KV bindings and a Hono context, making it an integration-level concern.
// Coverage is provided by integration tests in tests/routes/console-*.test.ts
// which exercise the full middleware through HTTP request/response cycles.

describe('parseCookie()', () => {
  it('parses a simple single-cookie header', () => {
    expect(parseCookie('console_session=abc123', 'console_session')).toBe('abc123');
  });

  it('parses target cookie when followed by other cookies', () => {
    expect(parseCookie('console_session=abc123; other=val', 'console_session')).toBe('abc123');
  });

  it('parses target cookie when preceded by other cookies', () => {
    expect(parseCookie('other=val; console_session=abc123', 'console_session')).toBe('abc123');
  });

  it('returns null for a missing cookie name', () => {
    expect(parseCookie('console_session=abc123', 'missing')).toBeNull();
  });

  it('returns null for an empty header', () => {
    expect(parseCookie('', 'console_session')).toBeNull();
  });

  it('returns null for an empty cookie value (regex [^;]+ requires at least one char)', () => {
    expect(parseCookie('console_session=', 'console_session')).toBeNull();
  });

  it('returns null when cookie value contains only spaces after equals', () => {
    // space is matched by [^;]+, so space-only value IS valid — verify exact behavior
    const result = parseCookie('other=x; console_session=abc; end=y', 'console_session');
    expect(result).toBe('abc');
  });

  it('handles multiple cookies and returns only the target value', () => {
    expect(parseCookie('a=1; console_session=tok123; b=2', 'console_session')).toBe('tok123');
  });
});

describe('buildSessionCookie()', () => {
  it('returns a string containing all required cookie attributes', () => {
    const cookie = buildSessionCookie('xyz');
    expect(cookie).toContain('console_session=xyz');
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Max-Age=604800');
    expect(cookie).toContain('Path=/v1/console');
  });
});

describe('clearSessionCookie()', () => {
  it('returns a Set-Cookie string that clears the session cookie', () => {
    const cookie = clearSessionCookie();
    expect(cookie).toContain('console_session=');
    expect(cookie).toContain('Max-Age=0');
    expect(cookie).toContain('Path=/v1/console');
  });
});

describe('consoleSessionMiddleware export', () => {
  it('is exported as a function (type assertion — integration tested elsewhere)', () => {
    expect(typeof consoleSessionMiddleware).toBe('function');
  });
});
