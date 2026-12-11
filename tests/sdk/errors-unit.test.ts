// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * tests/sdk/errors-unit.test.ts
 *
 * **Pure unit tests for makeErr() and RETRYABLE_CODES.**
 *
 * Covers error class edge cases.
 * No Workers runtime, no Miniflare — these are plain TypeScript functions.
 *
 * Tests verify:
 * - makeErr() output contains retryable, request_id, docs_url (67-01-01)
 * - RETRYABLE_CODES Set covers all 6 expected codes (67-01-02)
 * - docs_url is auto-derived as https://sphyr.io/docs/errors/${code} (67-01-03)
 */

import { describe, it, expect } from 'vitest';
import { makeErr, RETRYABLE_CODES, ERR } from '../../src/mcp/utils/errors';

describe('makeErr() envelope fields (67-01-01)', () => {
  it('emits retryable: true for a retryable code', () => {
    const result = makeErr(ERR.RATE_LIMITED, 'rate limited');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.retryable).toBe(true);
  });

  it('emits retryable: false for a non-retryable code', () => {
    const result = makeErr(ERR.SESS_INVALID, 'invalid session');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.retryable).toBe(false);
  });

  it('emits request_id as empty string when not provided', () => {
    const result = makeErr(ERR.SESS_INVALID, 'invalid session');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.request_id).toBe('');
  });

  it('emits request_id from options when provided', () => {
    const result = makeErr(ERR.SESS_INVALID, 'invalid session', { request_id: 'abc-123' });
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.request_id).toBe('abc-123');
  });

  it('always emits docs_url field', () => {
    const result = makeErr(ERR.FETCH_ERROR, 'network error');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(typeof body.docs_url).toBe('string');
    expect((body.docs_url as string).length).toBeGreaterThan(0);
  });

  it('includes all three required fields in every envelope', () => {
    const result = makeErr(ERR.AUTH_FAILED, 'auth failed');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect('retryable' in body).toBe(true);
    expect('request_id' in body).toBe(true);
    expect('docs_url' in body).toBe(true);
  });
});

describe('RETRYABLE_CODES Set covers all 7 expected codes (67-01-02)', () => {
  const expectedRetryable = [
    ERR.RATE_LIMITED,
    ERR.DB_OVERLOAD,
    ERR.FETCH_ERROR,
    ERR.SESSION_CREATE_FAILED,
    ERR.FAIL_SAFE_EXHAUSTED,
    ERR.GLOBAL_PAUSE,
    'UPSTREAM_ERROR', // added in ed0a92e: upstream failures (Unkey/Stripe) are retryable
  ] as const;

  it('RETRYABLE_CODES contains exactly 7 codes', () => {
    expect(RETRYABLE_CODES.size).toBe(7);
  });

  for (const code of expectedRetryable) {
    it(`RETRYABLE_CODES includes ${code}`, () => {
      expect(RETRYABLE_CODES.has(code)).toBe(true);
    });
  }

  it('KEY_PAUSED is NOT in RETRYABLE_CODES (non-retryable security suspension)', () => {
    expect(RETRYABLE_CODES.has(ERR.KEY_PAUSED)).toBe(false);
  });

  it('HONEYTOKEN is NOT in RETRYABLE_CODES', () => {
    expect(RETRYABLE_CODES.has(ERR.HONEYTOKEN)).toBe(false);
  });
});

describe('docs_url auto-derived from error code (67-01-03)', () => {
  it('derives docs_url as https://sphyr.io/docs/errors/<code> for FETCH_ERROR', () => {
    const result = makeErr(ERR.FETCH_ERROR, 'network error');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.docs_url).toBe('https://sphyr.io/docs/errors/FETCH_ERROR');
  });

  it('derives docs_url for SESS_INVALID', () => {
    const result = makeErr(ERR.SESS_INVALID, 'session invalid');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.docs_url).toBe('https://sphyr.io/docs/errors/SESS_INVALID');
  });

  it('derives docs_url for RATE_LIMITED', () => {
    const result = makeErr(ERR.RATE_LIMITED, 'rate limited');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.docs_url).toBe('https://sphyr.io/docs/errors/RATE_LIMITED');
  });

  it('docs_url matches the template https://sphyr.io/docs/errors/${code} exactly', () => {
    const code = ERR.KEY_PAUSED;
    const result = makeErr(code, 'key paused');
    const body = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    expect(body.docs_url).toBe(`https://sphyr.io/docs/errors/${code}`);
  });
});
