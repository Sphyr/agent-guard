// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { errorResponse } from '../../src/lib/errors';

describe('errorResponse envelope', () => {
  it('returns 5-field envelope with retryable=false, empty request_id, and docs_url for non-retryable code', () => {
    const result = errorResponse('INVALID_INPUT', 'user_id is required');
    expect(result).toEqual({
      code: 'INVALID_INPUT',
      message: 'user_id is required',
      retryable: false,
      request_id: '',
      docs_url: 'https://sphyr.io/docs/errors/INVALID_INPUT',
    });
  });

  it('sets retryable=true for RATE_LIMITED (RETRYABLE_CODES single source of truth)', () => {
    const result = errorResponse('RATE_LIMITED', 'Too many requests');
    expect(result.retryable).toBe(true);
  });

  it('sets retryable=true for DB_OVERLOAD (second retryable code, confirms imported set)', () => {
    const result = errorResponse('DB_OVERLOAD', 'Database busy');
    expect(result.retryable).toBe(true);
  });

  it('threads optional request_id through to the response when provided', () => {
    const result = errorResponse('NOT_FOUND', 'Resource not found', 'req_abc123');
    expect(result.request_id).toBe('req_abc123');
  });

  it('exposes exactly five keys', () => {
    const result = errorResponse('SOME_CODE', '');
    expect(Object.keys(result).sort()).toEqual(['code', 'docs_url', 'message', 'request_id', 'retryable']);
  });

  it('interpolates the code into docs_url for any code value', () => {
    const result = errorResponse('UNKNOWN_THING', 'x');
    expect(result.docs_url).toBe('https://sphyr.io/docs/errors/UNKNOWN_THING');
  });

  it('preserves the message string verbatim', () => {
    const msg = 'Too many failed attempts. Try again in 15 minutes.';
    expect(errorResponse('RATE_LIMITED', msg).message).toBe(msg);
  });
});
