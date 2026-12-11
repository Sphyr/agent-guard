// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// Admin worker returns HTTP 500 CONFIG_ERROR when honeytoken_domain is missing from D1.
// Triggered by getSystemConfig('honeytoken_domain') returning null inside runColdStartChecks
// (src/admin-entry.ts lines 172-178) which fires on /admin/mcp.
//
// Guard sequence (must all be set up correctly for the cold-start check to fire):
//   1. adminIpAllowlistMiddleware passes (CF-Connecting-IP: 127.0.0.1)
//   2. adminKeyEntropyMiddleware passes (valid 32-byte ADMIN_KEY_ID per Plan 01)
//   3. validateAdminConfig passes (valid UNKEY_ROOT_KEY per Plan 01)
//   4. verifySaltIntegrity passes (no fingerprint row → "first deployment" path → seeds row → returns)
//   5. getSystemConfig('honeytoken_domain') returns null → CONFIG_ERROR fires HERE
//
// applySchema is called in beforeEach so that each test gets a fresh empty D1.
// Using per-test setup (not a shared once-per-file hook) prevents row state leaking.

import { describe, it, expect, beforeEach } from 'vitest';
import { SELF } from 'cloudflare:test';
import { applySchema } from '../helpers/db';

const COLD_START_HEADERS = { 'CF-Connecting-IP': '127.0.0.1' };

beforeEach(async () => {
  await applySchema();
  // DO NOT seed honeytoken_domain — its absence is the trigger.
});

describe('missing honeytoken_domain D1 row fails cold-start [@security]', () => {
  it('returns HTTP 500 CONFIG_ERROR when honeytoken_domain is absent from system_config', async () => {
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
