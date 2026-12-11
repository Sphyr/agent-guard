// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// Admin worker returns HTTP 500 CONFIG_ERROR when ADMIN_KEY_ID is shorter than 32 bytes.
// Triggered by adminKeyEntropyMiddleware (src/admin-entry.ts lines 213-223) on any /admin/* request.
// The vitest.cold-start-01-entropy.config.mts overrides ADMIN_KEY_ID to 'short' (5 bytes).
// CF-Connecting-IP: 127.0.0.1 is required to pass adminIpAllowlistMiddleware (which runs first).

import { describe, it, expect } from 'vitest';
import { SELF } from 'cloudflare:test';

const COLD_START_HEADERS = { 'CF-Connecting-IP': '127.0.0.1' };

describe('ADMIN_KEY_ID entropy gate fails for short keys [@security]', () => {
  it('returns HTTP 500 CONFIG_ERROR when ADMIN_KEY_ID is < 32 bytes', async () => {
    // Hit any /admin/* path — adminKeyEntropyMiddleware fires before route handlers.
    const res = await SELF.fetch('http://localhost/admin/mcp', {
      method: 'POST',
      headers: { ...COLD_START_HEADERS, 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'tools/list', id: 1 }),
    });
    expect(res.status).toBe(500);
    const body = await res.json() as { code: string; message: string };
    expect(body.code).toBe('CONFIG_ERROR');
  });
});
