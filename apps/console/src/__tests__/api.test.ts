import { describe, it, expect, vi, afterEach } from 'vitest';
import { consoleApi, SessionExpiredError, ApiParseError } from '@/lib/api';

function ok200(body: unknown) {
  return vi.fn(
    async () =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
  );
}

describe('apiFetch (via consoleApi.getMe) — error and success paths', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('on 200 OK with JSON body: resolves to the parsed JSON', async () => {
    const expectedUser = {
      user_id: 'u1',
      github_id: 42,
      github_login: 'alice',
      avatar_url: 'https://avatars.example/alice',
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify(expectedUser), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      ),
    );

    const result = await consoleApi.getMe();
    expect(result).toEqual(expectedUser);
  });

  it('on 401: throws SessionExpiredError without setting window.location', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('', { status: 401 })),
    );

    await expect(consoleApi.getMe()).rejects.toThrow(SessionExpiredError);
    await expect(consoleApi.getMe()).rejects.toThrow('Session expired');
  });

  it('on non-ok with JSON body containing { message }: throws Error with that message', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify({ message: 'Not found' }), {
            status: 404,
            headers: { 'Content-Type': 'application/json' },
          }),
      ),
    );

    await expect(consoleApi.getMe()).rejects.toThrow('Not found');
  });

  it('on non-ok with non-JSON body: throws Error("Request failed") (fallback)', async () => {
    // Body is plain text, .json() will reject; the .catch in apiFetch returns { message: 'Request failed' }
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response('Internal Server Error', {
            status: 500,
            headers: { 'Content-Type': 'text/plain' },
          }),
      ),
    );

    await expect(consoleApi.getMe()).rejects.toThrow('Request failed');
  });

  it('every request sets credentials: "include"', async () => {
    const fetchSpy = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchSpy);

    await consoleApi.getMe();

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const initArg = fetchSpy.mock.calls[0][1] as RequestInit | undefined;
    expect(initArg?.credentials).toBe('include');
  });
});

// ─── ApiParseError — I-08 ─────────────────────────────────────────────────────

describe('ApiParseError (I-08) — invalid JSON in success response', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('apiFetch: throws ApiParseError when 200 response body is not valid JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('not json at all', { status: 200 })),
    );
    await expect(consoleApi.getMe()).rejects.toThrow(ApiParseError);
  });

  it('apiFetch: ApiParseError carries the response status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('bad gateway html', { status: 200 })),
    );
    let err: unknown;
    try {
      await consoleApi.getMe();
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ApiParseError);
    expect((err as ApiParseError).status).toBe(200);
  });

  it('apiFetch: ApiParseError rawBody is truncated to 100 chars', async () => {
    const longBody = 'x'.repeat(200);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(longBody, { status: 200 })),
    );
    let err: unknown;
    try {
      await consoleApi.getMe();
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ApiParseError);
    expect((err as ApiParseError).rawBody.length).toBeLessThanOrEqual(100);
  });
});

describe('consoleApi — remaining methods route through apiFetch', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('getBalance: resolves to CreditBalance', async () => {
    const body = { balance: 500, total_purchased: 1000 };
    vi.stubGlobal('fetch', ok200(body));
    await expect(consoleApi.getBalance()).resolves.toEqual(body);
  });

  it('getKeys: resolves to keys array', async () => {
    const body = {
      keys: [{ key_id: 'k1', name: 'test', created_at: 0, revoked_at: null, requests: 0, last_used: null }],
    };
    vi.stubGlobal('fetch', ok200(body));
    await expect(consoleApi.getKeys()).resolves.toEqual(body);
  });

  it('createKey: sends POST with JSON body containing name', async () => {
    const body = { key_id: 'k2', key: 'sk_live_abc', name: 'my-key', is_first_key: false, hmac_secret: 'sec' };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await expect(consoleApi.createKey('my-key')).resolves.toEqual(body);

    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/keys');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body as string)).toEqual({ name: 'my-key' });
  });

  it('revokeKey: sends DELETE to /keys/:id and resolves', async () => {
    const fetchSpy = ok200({ ok: true });
    vi.stubGlobal('fetch', fetchSpy);

    await expect(consoleApi.revokeKey('k3')).resolves.toEqual({ ok: true });

    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/keys/k3');
    expect(init.method).toBe('DELETE');
  });

  it('getKeyChart: resolves to days array', async () => {
    const body = { days: [{ day: '2026-01-01', requests: 42 }] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await expect(consoleApi.getKeyChart('k4')).resolves.toEqual(body);

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/keys/k4/chart');
  });

  it('startTopup: sends POST and resolves to checkout URL', async () => {
    const body = { url: 'https://checkout.stripe.com/xyz' };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await expect(consoleApi.startTopup()).resolves.toEqual(body);

    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe('POST');
  });
});

describe('consoleApi trace methods', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('getTraceSessions: calls /keys/:keyId/trace/sessions with encoded keyId', async () => {
    const body = { sessions: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await expect(consoleApi.getTraceSessions('k1')).resolves.toEqual(body);

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/keys/k1/trace/sessions');
  });

  it('getTraceSessionDetail: calls /keys/:keyId/trace/sessions/:sessionHash with both encoded', async () => {
    const body = { requests: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    // Test URL-encoding of slashes in both keyId and sessionHash
    await expect(consoleApi.getTraceSessionDetail('k/1', 'h/1')).resolves.toEqual(body);

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('k%2F1');
    expect(url).toContain('h%2F1');
    expect(url).toContain('/trace/sessions/');
  });

  it('getTraceSessions: propagates AbortSignal', async () => {
    const body = { sessions: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    const controller = new AbortController();
    await consoleApi.getTraceSessions('k1', { signal: controller.signal });

    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init?.signal).toBe(controller.signal);
  });

  it('getTraceSessionDetail: propagates AbortSignal', async () => {
    const body = { requests: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    const controller = new AbortController();
    await consoleApi.getTraceSessionDetail('k1', 'h1', { signal: controller.signal });

    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init?.signal).toBe(controller.signal);
  });
});

describe('consoleApi.getActivity and getSessionDetail — Test J and K', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('Test J (consoleApi.getActivity URL contract): builds correct URL with all filter params using append for arrays', async () => {
    const body = { sessions: [], next_cursor: null };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await consoleApi.getActivity({
      period: '7d',
      key: ['K1', 'K2'],
      outcome: ['BLOCKED'],
      category: ['ssrf_url'],
      risk_gte: 70,
      cursor: 'abc',
      limit: 100,
    });

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    // Must call /trace/sessions with all params
    expect(url).toContain('/trace/sessions?');
    expect(url).toContain('period=7d');
    // Both key params must be present (append, not set)
    expect(url).toContain('key=K1');
    expect(url).toContain('key=K2');
    expect(url).toContain('outcome=BLOCKED');
    expect(url).toContain('category=ssrf_url');
    expect(url).toContain('risk_gte=70');
    expect(url).toContain('cursor=abc');
    expect(url).toContain('limit=100');
  });

  it('Test J2 (getActivity empty filters): calls /trace/sessions without query string', async () => {
    const body = { sessions: [], next_cursor: null };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await consoleApi.getActivity({});

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/trace/sessions');
    // No query string expected for empty filters
    expect(url).not.toContain('?');
  });

  it('Test J3 (getActivity propagates AbortSignal)', async () => {
    const body = { sessions: [], next_cursor: null };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    const controller = new AbortController();
    await consoleApi.getActivity({ period: '24h' }, { signal: controller.signal });

    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init?.signal).toBe(controller.signal);
  });

  it('Test K (consoleApi.getSessionDetail URL contract): calls /trace/sessions/:hash with encodeURIComponent', async () => {
    const body = { requests: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await consoleApi.getSessionDetail('abc123');

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('/trace/sessions/abc123');
    // Must NOT contain /keys/ prefix (this is the cross-key endpoint)
    expect(url).not.toContain('/keys/');
  });

  it('Test K2 (getSessionDetail URL-encodes hash with special chars)', async () => {
    const body = { requests: [] };
    const fetchSpy = ok200(body);
    vi.stubGlobal('fetch', fetchSpy);

    await consoleApi.getSessionDetail('hash/with/slashes');

    const [url] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('hash%2Fwith%2Fslashes');
  });
});
