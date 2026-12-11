// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { applySchema, resetTestState } from '../helpers/db';
import app from '../../src/api-entry';
import { fixtureNowSec } from '../helpers/clock';

const CACHE_KEY = 'status:public:v1';
const originalSessions = {
  get: env.SESSIONS.get.bind(env.SESSIONS),
  put: env.SESSIONS.put.bind(env.SESSIONS),
  delete: env.SESSIONS.delete.bind(env.SESSIONS),
};
const sessionStore = new Map<string, string>();

interface StatusHistoryPoint {
  timestamp: string;
  p95_ms: number;
}

interface StatusPayload {
  schema_version: '1.0';
  status: 'operational' | 'degraded' | 'outage';
  source: 'live' | 'cache' | 'degraded-fallback' | 'not-configured';
  data_as_of: string;
  stale_as_of: string | null;
  latency_p95_ms: number;
  uptime_24h_ratio: number;
  sample_count_24h: number;
  history: StatusHistoryPoint[];
}

const liveQueryResult = {
  data: [
    {
      p95_ms: 123.4,
      uptime_24h_ratio: 0.998,
      // Analytics Engine wire format: DateTime without a zone marker, UInt64 as a string.
      data_as_of: '2026-04-23 14:00:00',
      samples: '1200',
    },
  ],
  rows: 1,
  meta: [],
};

// Separate fixture for the history query (PUBLIC_STATUS_HISTORY_QUERY).
// The status route calls queryAESQL twice via Promise.all — once for the
// summary (returning p95_ms/uptime/data_as_of) and once for the history
// (returning [{timestamp, p95_ms}]). Using a single mock for both calls
// gave the wrong shape to normalizeHistory, producing 1 item instead of 2.
const historyQueryResult = {
  data: [
    { timestamp: '2026-04-23 13:55:00', p95_ms: 121.1 },
    { timestamp: '2026-04-23 14:00:00', p95_ms: 123.4 },
  ],
  rows: 2,
  meta: [],
};
const historyAsIso = [
  { timestamp: '2026-04-23T13:55:00.000Z', p95_ms: 121.1 },
  { timestamp: '2026-04-23T14:00:00.000Z', p95_ms: 123.4 },
];

// What Analytics Engine returns for the summary aggregate when the 24-hour
// window holds no rows (captured from production on 2026-12-09).
const emptyWindowQueryResult = {
  data: [{ p95_ms: null, uptime_24h_ratio: null, data_as_of: '1970-01-01 00:00:00', samples: '0' }],
  rows: 1,
  meta: [],
};

async function callStatus(): Promise<Response> {
  const req = new Request('http://localhost/v1/status');
  const ctx = createExecutionContext();
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  sessionStore.clear();
  env.SESSIONS.get = (async (key: string) => sessionStore.get(key) ?? null) as typeof env.SESSIONS.get;
  env.SESSIONS.put = (async (key: string, value: string) => {
    sessionStore.set(key, value);
  }) as typeof env.SESSIONS.put;
  env.SESSIONS.delete = (async (key: string) => {
    sessionStore.delete(key);
  }) as typeof env.SESSIONS.delete;
});

afterEach(() => {
  env.SESSIONS.get = originalSessions.get;
  env.SESSIONS.put = originalSessions.put;
  env.SESSIONS.delete = originalSessions.delete;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('GET /v1/status', () => {
  it('reports operational and not-configured, without querying, when analytics settings are absent', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(liveQueryResult), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const settings = env as unknown as Record<'CF_ACCOUNT_ID' | 'CF_AE_READ_TOKEN', string | undefined>;
    const saved = { id: settings.CF_ACCOUNT_ID, token: settings.CF_AE_READ_TOKEN };
    settings.CF_ACCOUNT_ID = undefined;
    settings.CF_AE_READ_TOKEN = undefined;
    try {
      const res = await callStatus();
      const body = (await res.json()) as StatusPayload;

      expect(res.status).toBe(200);
      expect(body.status).toBe('operational');
      expect(body.source).toBe('not-configured');
      expect(body.sample_count_24h).toBe(0);
      expect(body.history).toEqual([]);
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      settings.CF_ACCOUNT_ID = saved.id;
      settings.CF_AE_READ_TOKEN = saved.token;
    }
  });

  it('returns telemetry readiness contract when analytics data is unavailable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ data: [] }), { status: 200 })),
    );

    const res = await callStatus();
    const body = (await res.json()) as StatusPayload;

    expect(res.status).toBe(200);
    expect(body.status).toBe('degraded');
    expect(body.source).toBe('degraded-fallback');
    expect(body.history).toEqual([]);
    expect(body.stale_as_of).toBeNull();
  });

  it('returns fresh live telemetry with contract fields and history', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(new Response(JSON.stringify(liveQueryResult), { status: 200 }))
        .mockResolvedValueOnce(new Response(JSON.stringify(historyQueryResult), { status: 200 })),
    );

    const res = await callStatus();
    const body = (await res.json()) as StatusPayload;
    const cacheControl = res.headers.get('Cache-Control') ?? '';

    expect(res.status).toBe(200);
    expect(body.schema_version).toBe('1.0');
    expect(body.status).toBe('operational');
    expect(body.source).toBe('live');
    expect(body.latency_p95_ms).toBe(123.4);
    expect(body.uptime_24h_ratio).toBe(0.998);
    expect(body.sample_count_24h).toBe(1200);
    expect(body.data_as_of).toBe('2026-04-23T14:00:00.000Z');
    expect(body.history).toEqual(historyAsIso);
    expect(cacheControl).toContain('max-age=');
    expect(cacheControl).toContain('stale-while-revalidate=');
  });

  // Regression: no traffic used to publish "degraded", 0.00% uptime and a 1970 timestamp.
  it('reports operational with zero samples when the window holds no traffic', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(new Response(JSON.stringify(emptyWindowQueryResult), { status: 200 }))
        .mockResolvedValueOnce(new Response(JSON.stringify({ data: [], rows: 0, meta: [] }), { status: 200 })),
    );

    const res = await callStatus();
    const body = (await res.json()) as StatusPayload;

    expect(res.status).toBe(200);
    expect(body.status).toBe('operational');
    expect(body.source).toBe('live');
    expect(body.sample_count_24h).toBe(0);
    expect(body.stale_as_of).toBeNull();
    expect(body.history).toEqual([]);
    // Stamped with the time of the check, never the epoch the empty aggregate returns.
    expect(Date.parse(body.data_as_of)).toBeGreaterThan(Date.parse('2026-01-01T00:00:00Z'));
  });

  // Regression: the queries used CASE WHEN, NULLIF and toString, which Analytics
  // Engine rejects with HTTP 422, so the endpoint never served live data. The
  // mocked fetch cannot validate SQL, so pin the constructs that are known bad.
  it('sends Analytics Engine only SQL constructs it accepts', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(liveQueryResult), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(historyQueryResult), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    await callStatus();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const queries = fetchMock.mock.calls.map((call) => String((call[1] as RequestInit).body));
    expect(queries).toHaveLength(2);
    for (const sql of queries) {
      expect(sql).toContain('FROM pipeline_latency');
      expect(sql).not.toMatch(/CASE\s+WHEN|NULLIF\s*\(|toString\s*\(/i);
    }
    // Uptime counts only gateway faults against the service, not policy blocks.
    expect(queries[0]).toContain("IF(blob1 IN ('ERR_BLOCK', 'UNKNOWN'), 0, _sample_interval)");
    expect(queries[0]).not.toContain("'ALLOWED'");
  });

  it('returns cached response with source marker on second request', async () => {
    // First request makes 2 fetch calls (summary + history via Promise.all).
    // Second request hits the SESSIONS KV cache — 0 additional fetch calls.
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(liveQueryResult), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(historyQueryResult), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    const first = await callStatus();
    const firstBody = (await first.json()) as StatusPayload;
    const second = await callStatus();
    const secondBody = (await second.json()) as StatusPayload;

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(firstBody.source).toBe('live');
    expect(secondBody.source).toBe('cache');
    expect(secondBody.data_as_of).toBe(firstBody.data_as_of);
  });

  it('returns degraded stale payload when telemetry query fails and cache exists', async () => {
    sessionStore.set(
      CACHE_KEY,
      JSON.stringify({
        payload: {
          schema_version: '1.0',
          status: 'operational',
          source: 'live',
          data_as_of: '2026-04-23T13:50:00.000Z',
          stale_as_of: null,
          latency_p95_ms: 111,
          uptime_24h_ratio: 0.999,
          sample_count_24h: 900,
          history: [{ timestamp: '2026-04-23T13:50:00.000Z', p95_ms: 111 }],
        },
        cached_at_seconds: fixtureNowSec() - 90,
      }),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('AE unavailable', { status: 503 })),
    );

    const res = await callStatus();
    const body = (await res.json()) as StatusPayload;

    expect(res.status).toBe(200);
    expect(body.status).toBe('degraded');
    expect(body.source).toBe('degraded-fallback');
    expect(body.stale_as_of).toBe('2026-04-23T13:50:00.000Z');
    expect(body.history).toEqual([{ timestamp: '2026-04-23T13:50:00.000Z', p95_ms: 111 }]);
  });

  it('is publicly accessible without credentials', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify(liveQueryResult), { status: 200 })),
    );

    const res = await callStatus();

    expect(res.status).toBe(200);
    expect(res.headers.get('WWW-Authenticate')).toBeNull();
  });

  it('allows cross-origin reads from the status page origin', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify(liveQueryResult), { status: 200 })),
    );

    const req = new Request('http://localhost/v1/status', {
      headers: { Origin: 'https://status.sphyr.io' },
    });
    const ctx = createExecutionContext();
    const res = await app.fetch(req, env, ctx);
    await waitOnExecutionContext(ctx);

    // Without this header the browser blocks the response and the status
    // page renders "Status data unavailable" despite a 200 from the API.
    expect(res.headers.get('Access-Control-Allow-Origin')).toBe('https://status.sphyr.io');
  });
});
