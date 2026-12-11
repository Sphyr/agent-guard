// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── dest_path per-segment email/IP masking ──────────────────────────────
// Verifies that the log write path masks email- and IP-shaped path segments
// before storing dest_path, and that UUID segments are preserved (exemption).
//
// Dedicated file — do NOT merge into tests/mcp/sphyr_net.test.ts which Plan 01
// edits in the same wave.

import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { fetchMock } from '../../../helpers/fetch-mock';
import { createToolExtractor } from '../../../helpers/mcp';
import { registerSphyrNetTool } from '../../../../src/mcp/tools/sphyr_net';
import {
  applySchema,
  cleanData,
  seedUser,
  seedKey,
  seedConsoleKeyWithHmac,
} from '../../../helpers/db';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_IP,
  TEST_NONCE,
  TEST_AGENT_ID,
  seedSession,
  clearKvForKey,
} from '../../../helpers/fixtures';
import { buildSig } from '../../../helpers/hmac';
import { _resetHmacSecretCacheForTesting } from '../../../../src/lib/crypto';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);

// ─── Handler extraction ───────────────────────────────────────────────────────

type GuardNetArgs = {
  url: string;
  mthd: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
  cat: string;
  sig: string;
  ts: number;
  sess_token: string;
  body?: string;
  headers?: Record<string, string>;
  trace_id?: string;
};

type GuardNetResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

function extractHandler(ip = TEST_IP): (args: GuardNetArgs) => Promise<GuardNetResult> {
  const ctx = createExecutionContext();
  return createToolExtractor<GuardNetArgs, GuardNetResult>(
    registerSphyrNetTool,
    env as unknown as Parameters<typeof registerSphyrNetTool>[1],
    ip,
    ctx,
  );
}

// ─── DoH + upstream mocks ─────────────────────────────────────────────────────

const CF_DOH = 'https://cloudflare-dns.com';
const DOH_RESPONSE = JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] });
const DOH_AAAA_EMPTY = JSON.stringify({ Status: 0, Answer: [] });

function mockDoh(hostname = 'external.example.com'): void {
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_RESPONSE);
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(hostname)}`) })
    .reply(200, DOH_AAAA_EMPTY);
}

function mockUpstream(status = 200, body = '{"ok":true}'): void {
  fetchMock
    .get('https://external.example.com')
    .intercept({ path: /.*/ })
    .reply(status, body);
}

// ─── Suite setup ─────────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  _resetHmacSecretCacheForTesting();
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await seedKey();
  await clearKvForKey();
  if (env.SESSION_GUARD) {
    await env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(`gn_ip:${TEST_IP}`))._resetForTest();
    await env.SESSION_GUARD.get(
      env.SESSION_GUARD.idFromName(`gn_agent:${TEST_AGENT_ID}`),
    )._resetForTest();
  }
  await seedSession();
});

afterEach(async () => {
  vi.useRealTimers();
  fetchMock.assertNoPendingInterceptors();
});

// ─── callGuardNet helper ──────────────────────────────────────────────────────

async function callGuardNet(
  overrides: Partial<GuardNetArgs> & { _ip?: string } = {},
): Promise<GuardNetResult> {
  const url = overrides.url ?? 'https://external.example.com/api/test';
  const mthd = overrides.mthd ?? 'GET';
  const body = overrides.body;
  const headers = overrides.headers;
  const ip = overrides._ip ?? TEST_IP;
  const ts = overrides.ts ?? FIXED_SEC;
  const cat = overrides.cat ?? 'test-call';
  const trace_id = overrides.trace_id ?? '';

  const sig =
    overrides.sig ??
    (await buildSig(url, mthd, body, headers, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, trace_id));

  const ctx = createExecutionContext();
  const handler = extractHandler(ip);
  const result = await handler({
    url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: TEST_SESS_TOKEN,
    body,
    headers,
    trace_id,
    ...overrides,
    _ip: undefined as unknown as string,
  } as GuardNetArgs);

  await waitOnExecutionContext(ctx);
  return result;
}

// ─── path-segment PII masking tests ─────────────────────────────────────

describe('dest_path per-segment PII masking', () => {
  it('masks an email path segment to [EMAIL] while preserving surrounding segments [@security]', async () => {
    const url = 'https://external.example.com/users/john.smith@example.com/orders';
    mockDoh();
    mockUpstream();
    await callGuardNet({ url });

    const row = await env.DB.prepare(
      "SELECT dest_path FROM request_logs ORDER BY created_at DESC LIMIT 1",
    ).first<{ dest_path: string | null }>();

    expect(row).not.toBeNull();
    // Email segment replaced with [EMAIL]
    expect(row!.dest_path).toContain('[EMAIL]');
    // Original email must not survive
    expect(row!.dest_path).not.toContain('john.smith@example.com');
    // Surrounding segments preserved
    expect(row!.dest_path).toContain('users');
    expect(row!.dest_path).toContain('orders');
    // Structure intact
    expect(row!.dest_path).toMatch(/^\/users\/\[EMAIL\]\/orders$/);
  });

  it('masks an IPv4 path segment to [IPv4] while preserving surrounding segments [@security]', async () => {
    const url = 'https://external.example.com/hosts/192.168.1.1/status';
    mockDoh();
    mockUpstream();
    await callGuardNet({ url });

    const row = await env.DB.prepare(
      "SELECT dest_path FROM request_logs ORDER BY created_at DESC LIMIT 1",
    ).first<{ dest_path: string | null }>();

    expect(row).not.toBeNull();
    // IPv4 segment replaced with [IPv4]
    expect(row!.dest_path).toContain('[IPv4]');
    // Original IP must not survive
    expect(row!.dest_path).not.toContain('192.168.1.1');
    // Surrounding segments preserved
    expect(row!.dest_path).toContain('hosts');
    expect(row!.dest_path).toContain('status');
    expect(row!.dest_path).toMatch(/^\/hosts\/\[IPv4\]\/status$/);
  });

  it('preserves a UUID path segment unchanged (UUID exemption) [@security]', async () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const url = `https://external.example.com/users/${uuid}/orders`;
    mockDoh();
    mockUpstream();
    await callGuardNet({ url });

    const row = await env.DB.prepare(
      "SELECT dest_path FROM request_logs ORDER BY created_at DESC LIMIT 1",
    ).first<{ dest_path: string | null }>();

    expect(row).not.toBeNull();
    // UUID must remain intact
    expect(row!.dest_path).toContain(uuid);
    // No masking tokens in path
    expect(row!.dest_path).not.toContain('[EMAIL]');
    expect(row!.dest_path).not.toContain('[IPv4]');
    expect(row!.dest_path).not.toContain('[IPv6]');
    expect(row!.dest_path).toMatch(new RegExp(`^/users/${uuid}/orders$`));
  });

  it('leaves a plain path segment unchanged', async () => {
    const url = 'https://external.example.com/repos/acme/deploy';
    mockDoh();
    mockUpstream();
    await callGuardNet({ url });

    const row = await env.DB.prepare(
      "SELECT dest_path FROM request_logs ORDER BY created_at DESC LIMIT 1",
    ).first<{ dest_path: string | null }>();

    expect(row).not.toBeNull();
    expect(row!.dest_path).toBe('/repos/acme/deploy');
    // No masking tokens
    expect(row!.dest_path).not.toContain('[EMAIL]');
    expect(row!.dest_path).not.toContain('[IPv4]');
    expect(row!.dest_path).not.toContain('[IPv6]');
  });

  it('masks two consecutive email-path requests independently — guards /g regex lastIndex statefulness [@security]', async () => {
    // Fire two email-path requests back-to-back and verify both store [EMAIL].
    // This test guards against /g regex lastIndex statefulness: if .replace were
    // replaced with a stateful .test/.exec call, the second request might pass
    // through unmasked because lastIndex would be non-zero from the first call.

    // First request — alice
    // DoH is called on first request; result is cached in KV for subsequent requests
    // to the same hostname. Only the first request needs DoH mocks.
    const url1 = 'https://external.example.com/users/alice@example.com/profile';
    mockDoh();
    mockUpstream();
    await callGuardNet({ url: url1 });

    // Second request — bob
    // DNS is cached from the first call; only the upstream mock is needed here.
    const url2 = 'https://external.example.com/accounts/bob@example.com/settings';
    mockUpstream();
    await callGuardNet({ url: url2 });

    // Both rows must exist with emails masked
    const rows = await env.DB.prepare(
      "SELECT dest_path FROM request_logs WHERE dest_path IS NOT NULL ORDER BY created_at ASC",
    ).all<{ dest_path: string | null }>();

    expect(rows.results).toHaveLength(2);

    const paths = rows.results.map((r) => r.dest_path);

    // Both paths must contain [EMAIL] — not the original addresses
    for (const p of paths) {
      expect(p).toContain('[EMAIL]');
      expect(p).not.toContain('@example.com');
    }

    // Verify each specific path shape is present
    expect(paths).toContain('/users/[EMAIL]/profile');
    expect(paths).toContain('/accounts/[EMAIL]/settings');
  });
});
