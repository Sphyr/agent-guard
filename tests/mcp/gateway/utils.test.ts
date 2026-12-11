// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { buildPinnedUrl } from '../../../src/mcp/gateway/utils';

describe('buildPinnedUrl()', () => {
  it('replaces hostname with resolved IPv4 address and preserves path and query', () => {
    const url = 'https://example.com/path?q=1';
    const urlObj = new URL(url);
    const result = buildPinnedUrl(url, urlObj, '93.184.216.34');
    const parsed = new URL(result);
    expect(parsed.hostname).toBe('93.184.216.34');
    expect(parsed.pathname).toBe('/path');
    expect(parsed.search).toBe('?q=1');
  });

  it('wraps IPv6 address in brackets per RFC 2732', () => {
    const url = 'https://example.com/foo';
    const urlObj = new URL(url);
    const result = buildPinnedUrl(url, urlObj, '2001:db8::1');
    // New URL parses [2001:db8::1] and stores hostname as the bare address
    expect(result).toContain('[2001:db8::1]');
  });

  it('preserves port from original URL', () => {
    const url = 'https://example.com:8443/foo';
    const urlObj = new URL(url);
    const result = buildPinnedUrl(url, urlObj, '1.2.3.4');
    const parsed = new URL(result);
    expect(parsed.port).toBe('8443');
  });

  it('preserves path and query string together', () => {
    const url = 'https://example.com/foo?bar=baz';
    const urlObj = new URL(url);
    const result = buildPinnedUrl(url, urlObj, '10.20.30.40');
    expect(result).toContain('/foo?bar=baz');
  });
});
