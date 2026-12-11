// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  DEGRADED_WHITELIST,
  HOP_BY_HOP_HEADERS,
  DANGEROUS_PROXY_HEADERS,
  SSRF_HOSTNAME_RE,
} from '../../../src/mcp/gateway/constants';

describe('DEGRADED_WHITELIST', () => {
  it('contains exactly the expected AI provider domains', () => {
    expect(DEGRADED_WHITELIST.has('api.openai.com')).toBe(true);
    expect(DEGRADED_WHITELIST.has('api.anthropic.com')).toBe(true);
    expect(DEGRADED_WHITELIST.size).toBe(2);
  });

  it('does not contain arbitrary domains', () => {
    expect(DEGRADED_WHITELIST.has('evil.example.com')).toBe(false);
    expect(DEGRADED_WHITELIST.has('api.example.com')).toBe(false);
  });
});

describe('HOP_BY_HOP_HEADERS', () => {
  it('contains all required RFC 2616 hop-by-hop headers', () => {
    expect(HOP_BY_HOP_HEADERS.has('connection')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('keep-alive')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('proxy-authenticate')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('proxy-authorization')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('te')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('trailer')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('transfer-encoding')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('upgrade')).toBe(true);
    expect(HOP_BY_HOP_HEADERS.has('host')).toBe(true);
  });

  it('has exactly 9 entries and all are lowercase', () => {
    expect(HOP_BY_HOP_HEADERS.size).toBe(9);
    for (const h of HOP_BY_HOP_HEADERS) {
      expect(h).toBe(h.toLowerCase());
    }
  });
});

describe('DANGEROUS_PROXY_HEADERS', () => {
  it('contains method-override headers', () => {
    expect(DANGEROUS_PROXY_HEADERS.has('x-http-method-override')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-http-method')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-method-override')).toBe(true);
  });

  it('contains X-Forwarded-* family headers', () => {
    expect(DANGEROUS_PROXY_HEADERS.has('x-forwarded-for')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-forwarded-host')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-forwarded-port')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-forwarded-proto')).toBe(true);
  });

  it('contains standardized IP-assertion headers', () => {
    expect(DANGEROUS_PROXY_HEADERS.has('forwarded')).toBe(true); // RFC 7239
    expect(DANGEROUS_PROXY_HEADERS.has('x-real-ip')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('true-client-ip')).toBe(true);
  });

  it('contains URL override headers', () => {
    expect(DANGEROUS_PROXY_HEADERS.has('x-original-url')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-rewrite-url')).toBe(true);
    expect(DANGEROUS_PROXY_HEADERS.has('x-override-url')).toBe(true);
  });

  it('has all entries lowercase', () => {
    for (const h of DANGEROUS_PROXY_HEADERS) {
      expect(h).toBe(h.toLowerCase());
    }
  });
});

describe('SSRF_HOSTNAME_RE', () => {
  const prohibited = [
    'localhost',
    '127.0.0.1',
    '10.0.0.1',
    '169.254.169.254',
    '192.168.1.1',
    '172.16.0.1',
    '::1',
    '[::1]',
    'fc00::1',
    'fe80::1',
    '100.64.0.1',
    'fd00::1',
  ];

  const safe = ['example.com', '8.8.8.8', '1.1.1.1'];

  it('is an array of RegExp', () => {
    expect(Array.isArray(SSRF_HOSTNAME_RE)).toBe(true);
    for (const re of SSRF_HOSTNAME_RE) {
      expect(re).toBeInstanceOf(RegExp);
    }
  });

  it.each(prohibited)('blocks prohibited hostname: %s', (hostname) => {
    const matched = SSRF_HOSTNAME_RE.some((re) => re.test(hostname));
    expect(matched).toBe(true);
  });

  it.each(safe)('allows safe hostname: %s', (hostname) => {
    const matched = SSRF_HOSTNAME_RE.some((re) => re.test(hostname));
    expect(matched).toBe(false);
  });
});
