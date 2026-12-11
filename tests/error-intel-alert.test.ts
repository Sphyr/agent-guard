// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import type { Context } from 'hono';
import { applySchema, resetTestState } from './helpers/db';
import { fixtureNowMs } from './helpers/clock';
import { captureIssue } from '../src/lib/error-intel';
import { upsertErrorIssue } from '../src/lib/db/error-intel';
import { SphyrError } from '../src/lib/server-error';
import { ERR } from '../src/mcp/utils/errors';
import type { Env } from '../src/types';
import type { OpsAlertEvent } from '../src/lib/alert';

// Type-pinned event names. If OpsAlertEvent's string literals are renamed, these
// fail to COMPILE rather than silently never matching the webhook body assertions.
const NEW_ISSUE: OpsAlertEvent = 'NEW_ERROR_ISSUE';
const THRESHOLD: OpsAlertEvent = 'ERROR_THRESHOLD';

beforeAll(applySchema);

// cloudflare:test exposes Cloudflare.Env; captureIssue expects src/types Env.
const baseEnv = env as unknown as Env;

// A fake ops webhook URL injected into the test env. The real wrangler secret is a
// deploy-time concern — here a fake URL + mocked fetch exercises the dispatch path.
const FAKE_OPS_WEBHOOK = 'https://hooks.example.test/ops/T000/B000/XXXX';

/** Env with OPS_WEBHOOK_URL set so the alert path is exercised. */
function envWithOps(overrides: Partial<Env> = {}): Env {
  return { ...baseEnv, OPS_WEBHOOK_URL: FAKE_OPS_WEBHOOK, ...overrides } as Env;
}

/**
 * Minimal mock Hono Context. routePath(c) throws here (no match result), so
 * normalizeRoute falls back to 'unknown' — fine for these alert tests which key on
 * the error_code, not the route.
 */
function mockContext(opts: { requestId?: string | null } = {}): Context {
  const store = new Map<string, unknown>();
  if (opts.requestId !== undefined) store.set('request_id', opts.requestId);
  return {
    req: {} as Context['req'],
    get: (k: string) => store.get(k),
  } as unknown as Context;
}

/** A fetch mock that always returns 200 OK and records the JSON bodies POSTed. */
function okFetchMock() {
  const calls: Array<{ url: string; body: unknown }> = [];
  const fn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url: String(url), body });
    return new Response('ok', { status: 200 });
  });
  return { fn, calls };
}

describe('Wave 3 ALERT — dispatchOpsAlert dedup + threshold + fail-open', () => {
  beforeEach(resetTestState);
  afterEach(() => vi.restoreAllMocks());

  it('Test 1: a new fingerprint dispatches exactly one NEW_ERROR_ISSUE ops alert', async () => {
    const { fn, calls } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    await captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api');

    expect(fn).toHaveBeenCalledTimes(1);
    expect(calls[0]?.url).toBe(FAKE_OPS_WEBHOOK);
    // Slack body is { text: "...NEW_ERROR_ISSUE..." }.
    expect(JSON.stringify(calls[0]?.body)).toContain(NEW_ISSUE);
  });

  it('Test 2: 100 identical captures dispatch exactly one first-sighting alert (no per-error storm)', async () => {
    const { fn, calls } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    for (let i = 0; i < 100; i++) {
      await captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api');
    }

    // Exactly one NEW_ERROR_ISSUE; the threshold crossings (10/100) add their own
    // alerts but the first-sighting alert itself fires exactly once.
    const firstSightingAlerts = calls.filter((c) => JSON.stringify(c.body).includes(NEW_ISSUE));
    expect(firstSightingAlerts).toHaveLength(1);

    const row = await env.DB.prepare('SELECT count FROM error_issues').first<{ count: number }>();
    expect(row?.count).toBe(100);
  });

  it('Test 3: crossing 10, 100, 1000 dispatches exactly one ERROR_THRESHOLD alert per threshold', async () => {
    const { fn, calls } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    for (let i = 0; i < 1000; i++) {
      await captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api');
    }

    const thresholdAlerts = calls.filter((c) => JSON.stringify(c.body).includes(THRESHOLD));
    // Exactly three threshold alerts: one each at 10, 100, 1000.
    expect(thresholdAlerts).toHaveLength(3);

    // Watermark landed on the highest crossed threshold.
    const row = await env.DB.prepare('SELECT last_alerted_count FROM error_issues').first<{
      last_alerted_count: number;
    }>();
    expect(row?.last_alerted_count).toBe(1000);
  });

  it('Test 3b: once a threshold is alerted, later sightings do not re-report it (guarded CAS at-most-once)', async () => {
    const fp = { hash: 'f'.repeat(64), code: ERR.RATE_LIMITED, route: 'unknown', worker: 'api' as const };
    const now = fixtureNowMs();
    // Drive count to 9 (no threshold crossed yet).
    for (let i = 0; i < 9; i++) await upsertErrorIssue(env.DB, fp, now);

    // The 10th sighting crosses the 10-threshold and wins the guarded CAS.
    const winner = await upsertErrorIssue(env.DB, fp, now);
    expect(winner.count).toBe(10);
    expect(winner.thresholdCrossed).toBe(10);

    // The 11th sighting is past the watermark — the PRODUCTION upsert reports no new
    // threshold. This exercises the real guarded CAS inside upsertErrorIssue rather
    // than a hand-copied UPDATE, so a regression in that SQL would be caught here.
    const next = await upsertErrorIssue(env.DB, fp, now);
    expect(next.count).toBe(11);
    expect(next.thresholdCrossed).toBeNull();

    // The watermark stayed at the first claimer's value (10), proving at-most-once.
    const row = await env.DB.prepare('SELECT last_alerted_count FROM error_issues WHERE fingerprint = ?')
      .bind(fp.hash)
      .first<{ last_alerted_count: number }>();
    expect(row?.last_alerted_count).toBe(10);
  });

  it('Test 4: a webhook returning 500 does not throw out of captureIssue', async () => {
    const fn = vi.fn(async () => new Response('boom', { status: 500 }));
    vi.stubGlobal('fetch', fn);

    await expect(
      captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api'),
    ).resolves.toBeUndefined();
    expect(fn).toHaveBeenCalledTimes(1);

    // The row was still written despite the webhook failure.
    const row = await env.DB.prepare('SELECT count FROM error_issues').first<{ count: number }>();
    expect(row?.count).toBe(1);
  });

  it('Test 4b: a webhook that aborts/rejects does not throw out of captureIssue', async () => {
    const fn = vi.fn(async () => {
      throw new DOMException('aborted', 'AbortError');
    });
    vi.stubGlobal('fetch', fn);

    await expect(
      captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api'),
    ).resolves.toBeUndefined();
  });

  it('Test 5: when OPS_WEBHOOK_URL is undefined, no fetch is attempted and capture still succeeds', async () => {
    const { fn } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    // baseEnv has no OPS_WEBHOOK_URL.
    const noOps = { ...baseEnv, OPS_WEBHOOK_URL: undefined } as Env;
    await expect(captureIssue(noOps, new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api')).resolves.toBeUndefined();

    expect(fn).not.toHaveBeenCalled();
    const row = await env.DB.prepare('SELECT count FROM error_issues').first<{ count: number }>();
    expect(row?.count).toBe(1);
  });

  it('Test 6: the dispatched payload first_seen equals the upsert row first_seen (not Date.now())', async () => {
    const { fn, calls } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    await captureIssue(envWithOps(), new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api');

    const row = await env.DB.prepare('SELECT first_seen FROM error_issues').first<{ first_seen: number }>();
    const rowFirstSeenIso = new Date(row?.first_seen ?? 0).toISOString();

    // The Slack body wraps the structured fields as text; assert it carries the
    // row's first_seen ISO string, sourced from the upsert RETURNING row.
    const bodyText = JSON.stringify(calls[0]?.body);
    expect(bodyText).toContain(rowFirstSeenIso);
  });

  it('Ops alerts go to OPS_WEBHOOK_URL, never the security ALERT_WEBHOOK_URL', async () => {
    const { fn, calls } = okFetchMock();
    vi.stubGlobal('fetch', fn);

    const opsAndSecurity = {
      ...baseEnv,
      OPS_WEBHOOK_URL: FAKE_OPS_WEBHOOK,
      ALERT_WEBHOOK_URL: 'https://hooks.example.test/SECURITY/should-never-be-hit',
    } as Env;

    await captureIssue(opsAndSecurity, new SphyrError(ERR.RATE_LIMITED), mockContext(), 'api');

    expect(fn).toHaveBeenCalledTimes(1);
    expect(calls[0]?.url).toBe(FAKE_OPS_WEBHOOK);
    expect(calls.every((c) => !c.url.includes('SECURITY'))).toBe(true);
  });
});
