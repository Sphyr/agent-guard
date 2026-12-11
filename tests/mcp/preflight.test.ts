// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Preflight mode end-to-end tests.
 *
 * Guard: all outbound fetch is disabled. Any HTTP call inside a preflight request
 * causes the mock to throw — guaranteeing zero upstream traffic during preflight.
 *
 * The preflight early-exit fires at Phase 10 (credits), AFTER signature, HMAC,
 * session, and policy gates have passed. Tests here own the full pipeline except
 * proxy + credit deduction.
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { createToolExtractor } from '../helpers/mcp';
import { registerSphyrNetTool } from '../../src/mcp/tools/sphyr_net';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { fixtureNowSec } from '../helpers/clock';
import { fetchMock } from '../helpers/fetch-mock';
import {
  TEST_USER_ID,
  TEST_KEY_ID,
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_IP,
  TEST_NONCE,
  seedSession,
  clearKvForKey,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';
import { CREDIT_SCALE } from '../../src/lib/constants';

// ─── Handler extraction (same pattern as sphyr_net.test.ts) ──────────────────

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
  preflight?: boolean;
};

type GuardNetResult = {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
};

function extractHandler(ip = TEST_IP): (args: GuardNetArgs) => Promise<GuardNetResult> {
  return createToolExtractor<GuardNetArgs, GuardNetResult>(
    registerSphyrNetTool,
    env as unknown as Parameters<typeof registerSphyrNetTool>[1],
    ip,
    createExecutionContext(),
  );
}

function parseResult(result: GuardNetResult): Record<string, unknown> {
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

// ─── DoH mock helpers ─────────────────────────────────────────────────────────
//
// Preflight exits at Phase 10 (credits), but the pipeline still runs Phase 08
// (DNS check) which resolves the target hostname via DoH before Phase 10 is
// reached. We must register DoH interceptors to avoid DNS_FAILED errors.
// We deliberately do NOT register any upstream proxy interceptors — the proxy
// phase (11) is never reached because the preflight early-exit fires at phase 10.

const CF_DOH = 'https://cloudflare-dns.com';
const HOSTNAME = 'external.example.com';

function mockDohForPreflight(): void {
  // A record
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(HOSTNAME)}`) })
    .reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
  // AAAA record (empty — no IPv6)
  fetchMock
    .get(CF_DOH)
    .intercept({ path: new RegExp(`dns-query.*name=${encodeURIComponent(HOSTNAME)}`) })
    .reply(200, JSON.stringify({ Status: 0, Answer: [] }));
}

// ─── Suite lifecycle ──────────────────────────────────────────────────────────

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  // per-key HMAC secret is stored in D1 console_keys.hmac_secret.
  // phaseHmac reads it via SELECT; without this row it falls back to the sentinel
  // '0'.repeat(64) and every HMAC check fails (HMAC_INVALID / SIG_INVALID).
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();
});

afterEach(() => {
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function callPreflight(overrides: Partial<GuardNetArgs> = {}): Promise<GuardNetResult> {
  const url = overrides.url ?? `https://${HOSTNAME}/api/test`;
  const mthd = overrides.mthd ?? 'GET';
  const cat = overrides.cat ?? 'test-call';
  const ts = overrides.ts ?? fixtureNowSec();
  const trace_id = overrides.trace_id ?? '';

  const sig =
    overrides.sig ??
    (await buildSig(url, mthd, overrides.body, overrides.headers, TEST_HMAC_SECRET, TEST_NONCE, ts, cat, trace_id));

  const handler = extractHandler();
  const ctx = createExecutionContext();
  const result = await handler({
    url,
    mthd,
    cat,
    sig,
    ts,
    sess_token: TEST_SESS_TOKEN,
    preflight: true,
    ...overrides,
  } as GuardNetArgs);
  await waitOnExecutionContext(ctx);
  return result;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('Preflight mode', () => {
  it('happy path: returns simulated_cost, makes no outbound fetch, does not deduct credits', async () => {
    // Record balance before the call.
    const balanceBefore = await env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
      .bind(TEST_USER_ID)
      .first<{ balance: number }>();
    // D1.first() returns row | null; row must be defined to read.balance.
    expect(balanceBefore).toBeDefined();
    expect(balanceBefore).not.toBeNull();

    // Register only DoH interceptors (DNS check runs at phase 08, before preflight
    // exit at phase 10). No upstream proxy interceptors are registered — if the
    // pipeline incorrectly reaches the proxy phase (11), any fetch will throw.
    mockDohForPreflight();

    const result = await callPreflight();

    // Assert the result is not an error.
    expect(result.isError).toBeFalsy();

    // Assert the response body has the expected shape.
    const body = parseResult(result);
    expect(body.status).toBe('PREFLIGHT_OK');
    expect(typeof body.simulated_cost).toBe('number');
    expect((body.simulated_cost as number) > 0).toBe(true);

    // Assert no credits were deducted.
    const balanceAfter = await env.DB.prepare('SELECT balance FROM credit_balances WHERE user_id = ?')
      .bind(TEST_USER_ID)
      .first<{ balance: number }>();
    // D1.first() returns row | null; row must be defined to read.balance.
    expect(balanceAfter).toBeDefined();
    expect(balanceAfter).not.toBeNull();
    expect(balanceAfter!.balance).toBe(balanceBefore!.balance);

    // afterEach assertNoPendingInterceptors verifies no leftover mocks.
    // Reaching this line without a throw confirms no outbound fetch was made.
  });

  it('rejects missing url with isError: true', async () => {
    // Pass an invalid (empty string) URL — Zod schema requires z.string().url().
    // The handler will return an error since schema validation fails.
    const ts = fixtureNowSec();
    // Build sig for empty URL — pipeline will reject at schema validation anyway.
    const sig = await buildSig('', 'GET', undefined, undefined, TEST_HMAC_SECRET, TEST_NONCE, ts, 'test-call', '');
    const handler = extractHandler();
    const ctx = createExecutionContext();
    const result = await handler({
      url: '' as unknown as string, // intentionally invalid
      mthd: 'GET',
      cat: 'test-call',
      sig,
      ts,
      sess_token: TEST_SESS_TOKEN,
      preflight: true,
    } as GuardNetArgs);
    await waitOnExecutionContext(ctx);
    expect(result.isError).toBe(true);
  });
});
