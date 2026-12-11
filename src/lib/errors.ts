// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { RETRYABLE_CODES } from '../mcp/utils/errors';

/**
 * Canonical HTTP error envelope for all non-MCP routes.
 *
 * Returns five fields agents need to reason about errors:
 *   - code:       stable machine-readable error code
 *   - message:    human-readable summary (no stack traces, no internal state)
 *   - retryable:  derived from RETRYABLE_CODES (single source of truth in mcp/utils/errors.ts)
 *   - request_id: per-request identifier (caller passes c.get('request_id')); '' when unavailable
 *   - docs_url:   deterministic remediation link: https://sphyr.io/docs/errors/{code}
 *
 * The optional `request_id` parameter keeps every existing 2-argument caller valid;
 * callers that have a request id should pass it for agent traceability.
 *
 * Usage:
 *   return c.json(errorResponse('INVALID_INPUT', 'user_id is required'), 400);
 *   return c.json(errorResponse('RATE_LIMITED', 'try later', c.get('request_id')), 429);
 */
export function errorResponse(
  code: string,
  message: string,
  request_id?: string,
): { code: string; message: string; retryable: boolean; request_id: string; docs_url: string } {
  return {
    code,
    message,
    retryable: RETRYABLE_CODES.has(code),
    request_id: request_id ?? '',
    docs_url: `https://sphyr.io/docs/errors/${code}`,
  };
}
