// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { fetchMock } from '../helpers/fetch-mock';
import { applySchema, cleanData, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_HMAC_SECRET,
  TEST_IP,
  TEST_KEY_ID,
  TEST_NONCE,
  TEST_SESS_TOKEN,
  TEST_USER_ID,
  clearKvForKey,
  seedSession,
} from '../helpers/fixtures';
import { buildSig } from '../helpers/hmac';

const FIXED_EPOCH = new Date('2026-01-01T00:00:00Z');
const FIXED_SEC = Math.floor(FIXED_EPOCH.getTime() / 1000);
const ACCEPT_HEADER = 'application/json, text/event-stream';

const PHASE_KEYS = [
  'phaseTimestamp',
  'phaseHmac',
  'phaseSessionChecks',
  'phaseRateLimit',
  'phasePauseChecks',
  'phaseUrlSafety',
  'phaseEntropy',
  'phaseHoneytoken',
  'phaseDnsPinning',
  'phaseCredits',
  'phaseProxy',
  'phaseResponse',
];

function parseDurValues(serverTiming: string): Array<{ metric: string; value: string }> {
  const matches = [...serverTiming.matchAll(/([a-zA-Z0-9]+);dur=([^,]+)/g)];
  return matches.map((match) => ({ metric: match[1]!, value: match[2]!.trim() }));
}

async function fetchMcp(body: string): Promise<Response> {
  const req = new Request('http://localhost/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: ACCEPT_HEADER,
      'CF-Connecting-IP': TEST_IP,
    },
    body,
  });
  const ctx = createExecutionContext();
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

async function buildGuardNetPayload(sig: string, ts = FIXED_SEC): Promise<string> {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: 'st-1',
    method: 'tools/call',
    params: {
      name: 'sphyr_net',
      arguments: {
        url: 'https://external.example.com/api/test',
        mthd: 'GET',
        cat: 'test-call',
        ts,
        sig,
        sess_token: TEST_SESS_TOKEN,
      },
    },
  });
}

beforeAll(async () => {
  await applySchema();
  fetchMock.activate();
  fetchMock.disableNetConnect();
});

beforeEach(async () => {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_EPOCH);
  fetchMock.deactivate();
  fetchMock.activate();
  fetchMock.disableNetConnect();
  await cleanData();
  await seedUser(TEST_USER_ID, 10.0);
  // Per-key HMAC secret is stored in D1 console_keys.hmac_secret.
  // phaseHmac reads it via SELECT; without this row it falls back to the sentinel
  // '0'.repeat(64) and every HMAC check fails (HMAC_INVALID / SIG_INVALID).
  await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
  await clearKvForKey();
  await seedSession();
});

afterEach(() => {
  vi.useRealTimers();
  fetchMock.assertNoPendingInterceptors();
});

afterAll(() => {
  fetchMock.deactivate();
});

describe('Server-Timing header injection', () => {
  it('block path (HMAC_INVALID) returns integer-ms dur values', async () => {
    const res = await fetchMcp(await buildGuardNetPayload('deadbeef'));
    expect(res.status).toBe(200);
    const st = res.headers.get('Server-Timing');
    // F-048: header.get returns string | null — assert presence explicitly.
    expect(st).not.toBeNull();
    expect(st).toContain('phaseTimestamp;dur=');
    expect(st).toContain('phaseHmac;dur=');
    expect(st).toContain('total;dur=');
    expect(st).not.toContain('phaseCredits;dur=');

    const durValues = parseDurValues(st!);
    for (const entry of durValues) {
      expect(entry.value).toMatch(/^\d+$/);
    }
  });

  it('allow path keeps sub-ms precision and includes 12 phases + total', async () => {
    // Keep fake system time (for HMAC/session validity) but force deterministic
    // fractional durations by mocking performance.now().
    let perfTick = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => {
      perfTick += 0.37;
      return perfTick;
    });
    fetchMock
      .get('https://cloudflare-dns.com')
      .intercept({ path: /dns-query.*external\.example\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
    fetchMock
      .get('https://cloudflare-dns.com')
      .intercept({ path: /dns-query.*external\.example\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [] }));
    fetchMock.get('https://external.example.com').intercept({ path: /.*/ }).reply(200, '{"ok":true}');

    const validSig = await buildSig(
      'https://external.example.com/api/test',
      'GET',
      undefined,
      undefined,
      TEST_HMAC_SECRET,
      TEST_NONCE,
      FIXED_SEC,
      'test-call',
      '',
    );
    const res = await fetchMcp(await buildGuardNetPayload(validSig));
    expect(res.status).toBe(200);

    const st = res.headers.get('Server-Timing');
    // F-048: header.get returns string | null — assert presence explicitly.
    expect(st).not.toBeNull();
    for (const key of PHASE_KEYS) expect(st).toContain(`${key};dur=`);
    expect(st).toContain('total;dur=');
    const durValues = parseDurValues(st!);
    expect(durValues.length).toBe(PHASE_KEYS.length + 1);
    expect(durValues.some((entry) => entry.value.includes('.'))).toBe(true);
    for (const entry of durValues) {
      expect(Number.isFinite(Number(entry.value))).toBe(true);
    }
  });

  it('preserves body, status, and X-Request-Id through response clone', async () => {
    const res = await fetchMcp(await buildGuardNetPayload('deadbeef'));
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Request-Id')).toMatch(/^[0-9a-f-]{36}$/);
    // F-048: header.get returns string | null — assert presence explicitly.
    expect(res.headers.get('Server-Timing')).not.toBeNull();

    const payload = (await res.json()) as { jsonrpc: string; id: string; result?: unknown };
    expect(payload.jsonrpc).toBe('2.0');
    expect(payload.id).toBe('st-1');
    expect(payload.result).toBeDefined();
  });

  it('empty sink does not set Server-Timing header', async () => {
    const res = await fetchMcp('not-valid-json');
    expect(res.status).toBe(400);
    expect(res.headers.get('Server-Timing')).toBeNull();
  });

  it('@security public /mcp tool list excludes admin_* tools', async () => {
    const res = await fetchMcp(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 'st-tools',
        method: 'tools/list',
        params: {},
      }),
    );
    expect(res.status).toBe(200);
    const payload = (await res.json()) as {
      result?: { tools?: Array<{ name?: string }> };
    };
    const toolNames = (payload.result?.tools ?? []).map((tool) => tool.name ?? '');

    expect(toolNames).toContain('sphyr_net');
    expect(toolNames).toContain('audit_sess');
    expect(toolNames).toContain('usage_summary');
    expect(toolNames.some((name) => name.startsWith('admin_'))).toBe(false);
  });

  it('preflight allow path (PREFLIGHT_OK) returns dedicated integration timing shape', async () => {
    let perfTick = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => {
      perfTick += 0.37;
      return perfTick;
    });
    fetchMock
      .get('https://cloudflare-dns.com')
      .intercept({ path: /dns-query.*external\.example\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
    fetchMock
      .get('https://cloudflare-dns.com')
      .intercept({ path: /dns-query.*external\.example\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [] }));
    const ts = FIXED_SEC;
    const validSig = await buildSig(
      'https://external.example.com/api/test',
      'GET',
      undefined,
      undefined,
      TEST_HMAC_SECRET,
      TEST_NONCE,
      ts,
      'test-call',
      '',
    );

    const preflightPayload = JSON.stringify({
      jsonrpc: '2.0',
      id: 'st-preflight',
      method: 'tools/call',
      params: {
        name: 'sphyr_net',
        arguments: {
          url: 'https://external.example.com/api/test',
          mthd: 'GET',
          cat: 'test-call',
          ts,
          sig: validSig,
          sess_token: TEST_SESS_TOKEN,
          preflight: true,
        },
      },
    });

    const res = await fetchMcp(preflightPayload);
    expect(res.status).toBe(200);
    const st = res.headers.get('Server-Timing');
    // F-048: header.get returns string | null — assert presence explicitly.
    expect(st).not.toBeNull();
    const durValues = parseDurValues(st!);
    expect(durValues.length).toBeGreaterThanOrEqual(2);
    expect(st).toContain('phaseCredits;dur=');
    expect(st).not.toContain('phaseProxy;dur=');
    for (const entry of durValues) {
      expect(Number.isFinite(Number(entry.value))).toBe(true);
    }

    const payload = (await res.json()) as {
      result?: { content?: Array<{ text?: string }> };
    };
    const text = payload.result?.content?.[0]?.text;
    // F-048: optional-chain may yield undefined — assert defined and non-empty.
    expect(text).toBeDefined();
    expect(text).not.toBe('');
    const parsed = JSON.parse(text ?? '{}') as { status?: string };
    expect(parsed.status).toBe('PREFLIGHT_OK');
  });
});
