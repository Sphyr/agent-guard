// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-audit-log.test.ts
//
// Unit tests for guard-audit-log.ts — TOOL-06 audit POST helpers.
// Tests import the module directly with no guard.ts import, no binary spawn,
// no MCP transport startup — resolving the REVIEWS.md HIGH finding.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { logCallToSphyr, logResultToSphyr } from '../guard-audit-log.js';

// Test F — logCallToSphyr POSTs to the audit endpoint
describe('logCallToSphyr — POSTs to the audit endpoint', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 404 })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('calls fetch exactly once with the audit log URL and POST method', async () => {
    await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    const mockFetch = vi.mocked(globalThis.fetch as ReturnType<typeof vi.fn>);
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('api.sphyr.io/v1/tool-log');
    expect(init.method).toBe('POST');
  });
});

// Test G — logCallToSphyr absorbs non-200 silently
describe('logCallToSphyr — absorbs non-200 silently', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('server error', { status: 500 })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('returns undefined without throwing on a 500 response', async () => {
    const result = await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    expect(result).toBeUndefined();
  });
});

// Test H — logCallToSphyr absorbs fetch errors silently
describe('logCallToSphyr — absorbs fetch errors silently', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('network down')));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('returns undefined without throwing on a network error', async () => {
    const result = await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    expect(result).toBeUndefined();
  });
});

// Test I — logResultToSphyr distinct event marker and field name
describe('logResultToSphyr — distinct event marker and field name', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 200 })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends event=result with result_hash field and no args_hash field', async () => {
    await logResultToSphyr('test_tool', 'res-hash-xyz', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    const mockFetch = vi.mocked(globalThis.fetch as ReturnType<typeof vi.fn>);
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const parsed = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(parsed['event']).toBe('result');
    expect(parsed['result_hash']).toBe('res-hash-xyz');
    expect(parsed['args_hash']).toBeUndefined();
  });
});

// Test J — logCallToSphyr POST body schema
describe('logCallToSphyr — POST body schema', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 200 })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends all required fields in the POST body', async () => {
    await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'session-token-123', nonce: 'nonce-abc' }, 'test-secret');
    const mockFetch = vi.mocked(globalThis.fetch as ReturnType<typeof vi.fn>);
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const parsed = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(parsed['event']).toBe('call');
    expect(parsed['tool_name']).toBe('test_tool');
    expect(parsed['args_hash']).toBe('aaa');
    expect(parsed['server_name']).toBe('test-srv');
    expect(typeof parsed['ts']).toBe('number');
    expect(typeof parsed['trace_id']).toBe('string');
    // sig should be a 64-char hex string (HMAC-SHA-256 output)
    expect(typeof parsed['sig']).toBe('string');
    expect((parsed['sig'] as string)).toHaveLength(64);
    expect((parsed['sig'] as string)).toMatch(/^[0-9a-f]{64}$/);
    expect(parsed['sess_token']).toBe('session-token-123');
    expect(parsed['sess_nonce']).toBe('nonce-abc');
  });
});

// REVIEW.md C-1 (2026-06-09) — one-time stderr warning on non-2xx audit responses.
// fetch resolves on HTTP error statuses, so without this check a missing/broken
// ingest endpoint is undetectable by operators.
describe('audit POST failure visibility — one-time stderr warning on non-2xx', () => {
  beforeEach(async () => {
    const { _resetAuditFailureWarningForTest } = await import('../guard-audit-log.js');
    _resetAuditFailureWarningForTest();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 404 })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('writes a WARNING with the HTTP status to stderr on the first non-2xx response', async () => {
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    expect(stderrSpy).toHaveBeenCalledTimes(1);
    const msg = String(stderrSpy.mock.calls[0]![0]);
    expect(msg).toContain('WARNING');
    expect(msg).toContain('404');
    expect(msg).toContain('NOT being recorded');
  });

  it('warns only once across repeated failures (no stderr spam)', async () => {
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    await logResultToSphyr('test_tool', 'bbb', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    await logCallToSphyr('test_tool', 'ccc', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    expect(stderrSpy).toHaveBeenCalledTimes(1);
  });

  it('does not warn on a 2xx response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    await logCallToSphyr('test_tool', 'aaa', 'test-srv', { token: 'tok', nonce: 'nce' }, 'test-secret');
    expect(stderrSpy).not.toHaveBeenCalled();
  });
});
