// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// Admin worker returns HTTP 500 CONFIG_ERROR when a partial keyring is detected at startup.
// Triggered by validateAdminConfig (src/lib/validate-config.ts) via runColdStartChecks
// (src/admin-entry.ts) on any /admin/* request.
//
// Scenario (vitest.cold-start-05-hmac-keyring.config.mts):
//   HMAC_CURRENT_VERSION = '2' (operator declared version 2 active)
//   HMAC_KEY_V1          = present (valid 44-byte base64 key)
//   HMAC_KEY_V2          = ABSENT  ← partial keyring: V2 is current but key is missing
//
// The partial-keyring hardening loop in validateAdminConfig detects HMAC_KEY_V2 missing
// while HMAC_CURRENT_VERSION=2 and fails-closed with CONFIG_ERROR (T-143-20 mitigation).
// This prevents the admin cron from starting and silently failing to decrypt webhook
// secrets encrypted with V2 (Pitfall 1 — admin worker decrypts webhooks in cron jobs).
//
// CF-Connecting-IP: 127.0.0.1 is required to pass adminIpAllowlistMiddleware (runs first).

import { describe, it, expect } from 'vitest';
import { SELF } from 'cloudflare:test';

const COLD_START_HEADERS = { 'CF-Connecting-IP': '127.0.0.1' };

describe('HMAC keyring partial-keyring cold-start gate fails closed [@security]', () => {
  it('returns HTTP 500 CONFIG_ERROR when HMAC_KEY_V2 is absent while HMAC_CURRENT_VERSION=2', async () => {
    // Hit any /admin/* path — runColdStartChecks fires validateAdminConfig before route handlers.
    // The partial-keyring loop detects HMAC_KEY_V2 absent → returns CONFIG_ERROR.
    const res = await SELF.fetch('http://localhost/admin/mcp', {
      method: 'POST',
      headers: { ...COLD_START_HEADERS, 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'tools/list', id: 1 }),
    });
    expect(res.status).toBe(500);
    const body = (await res.json()) as { code: string; message: string };
    expect(body.code).toBe('CONFIG_ERROR');
  });
});
