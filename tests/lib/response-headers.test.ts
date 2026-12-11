// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  HDR_CREDITS_REMAINING,
  HDR_QUOTA_REMAINING,
  HDR_REQUEST_ID,
  HDR_REQUEST_ID_UPPER,
} from '../../src/lib/response-headers';

describe('response header name constants', () => {
  it('HDR_CREDITS_REMAINING is the canonical header name', () => {
    expect(HDR_CREDITS_REMAINING).toBe('X-Credits-Remaining');
  });

  it('HDR_QUOTA_REMAINING is the canonical header name', () => {
    expect(HDR_QUOTA_REMAINING).toBe('X-Quota-Remaining');
  });

  it('HDR_REQUEST_ID uses mixed-case "d" (pre-existing backward-compat casing)', () => {
    expect(HDR_REQUEST_ID).toBe('X-Request-Id');
  });

  it('HDR_REQUEST_ID_UPPER uses uppercase "D" (canonical casing)', () => {
    expect(HDR_REQUEST_ID_UPPER).toBe('X-Request-ID');
  });

  it('HDR_REQUEST_ID and HDR_REQUEST_ID_UPPER are intentionally distinct (dual-casing)', () => {
    expect(HDR_REQUEST_ID).not.toBe(HDR_REQUEST_ID_UPPER);
  });

  it('HDR_REQUEST_ID and HDR_REQUEST_ID_UPPER refer to the same logical header (case-insensitive)', () => {
    expect(HDR_REQUEST_ID.toLowerCase()).toBe(HDR_REQUEST_ID_UPPER.toLowerCase());
  });
});
