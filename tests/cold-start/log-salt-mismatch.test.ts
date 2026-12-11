// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// Admin worker returns HTTP 500 CONFIG_ERROR when LOG_SALT integrity check fails
// (stored fingerprint mismatches sha256 of current LOG_SALT binding).
// Triggered by verifySaltIntegrity (src/lib/db/config.ts) inside runColdStartChecks
// (src/admin-entry.ts lines 162-170) which fires on /admin/mcp.
//
// Setup: seed system_config row key='salt_fingerprint' value='stale-fingerprint-value'.
// verifySaltIntegrity computes sha256(LOG_SALT + SALT_CHECK_DOMAIN) — which will NOT equal
// 'stale-fingerprint-value' — and throws → cfgErr → 500 CONFIG_ERROR.

import { describe, it, expect, beforeEach } from 'vitest';
import { SELF } from 'cloudflare:test';
import { applySchema, seedConfig } from '../helpers/db';

const COLD_START_HEADERS = { 'CF-Connecting-IP': '127.0.0.1' };

beforeEach(async () => {
  await applySchema();
  // Seed a fingerprint that intentionally does NOT match sha256(LOG_SALT + ...).
  await seedConfig('salt_fingerprint', 'stale-fingerprint-value');
});

describe('stale salt_fingerprint fails LOG_SALT integrity check', () => {
  it('returns HTTP 500 CONFIG_ERROR when stored fingerprint does not match current LOG_SALT', async () => {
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
