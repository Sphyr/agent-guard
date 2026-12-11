/**
 * Minimal fetchMock shim for @cloudflare/vitest-pool-workers v0.13.3.
 *
 * The `cloudflare:test` module in this version does not export `fetchMock`.
 * This shim replicates the undici MockAgent API used in tests by intercepting
 * the global `fetch` inside the Miniflare Workers isolate.
 *
 * Usage mirrors undici MockAgent:
 *   fetchMock.activate();
 *   fetchMock.disableNetConnect();
 *   fetchMock.get('https://example.com').intercept({ path: '/api', method: 'POST' }).reply(200, '{"ok":true}');
 *   fetchMock.assertNoPendingInterceptors();
 *   fetchMock.deactivate();
 */

interface Pending {
  origin: string;
  path: string | RegExp | ((path: string) => boolean);
  method: string | null;
  replyStatus: number;
  replyBody: string;
  replyHeaders?: Record<string, string>;
  replyError?: string;
}

const pending: Pending[] = [];
let disableNet = false;
let savedFetch: typeof globalThis.fetch | null = null;
let lastReceivedInit: RequestInit | undefined = undefined;

function originOf(url: string): string {
  try { return new URL(url).origin; } catch { return url; }
}

function pathOf(url: string): string {
  try { const u = new URL(url); return u.pathname + u.search; } catch { return url; }
}

function matchPath(rule: Pending['path'], path: string): boolean {
  if (typeof rule === 'function') return rule(path);
  if (rule instanceof RegExp) return rule.test(path);
  return path === rule;
}

const mockFetch: typeof globalThis.fetch = async function (
  input: RequestInfo | URL,
  init?: RequestInit,
): Promise<Response> {
  // Capture from init if provided; fall back to cloning init-like fields from a Request object.
  if (init !== undefined) {
    lastReceivedInit = init;
  } else if (input instanceof Request) {
    lastReceivedInit = {
      method: input.method,
      headers: Object.fromEntries(input.headers.entries()),
      // body cannot be extracted without consuming the stream; omit here
    };
  } else {
    lastReceivedInit = undefined;
  }
  const url = input instanceof Request ? input.url : String(input);
  const method = (
    init?.method ?? (input instanceof Request ? input.method : 'GET')
  ).toUpperCase();

  const origin = originOf(url);
  const path = pathOf(url);

  const idx = pending.findIndex(
    (p) =>
      p.origin === origin &&
      (p.method === null || p.method.toUpperCase() === method) &&
      matchPath(p.path, path),
  );

  if (idx >= 0) {
    const interceptor = pending.splice(idx, 1)[0]!;
    if (interceptor.replyError) {
      throw new Error(interceptor.replyError);
    }
    return new Response(interceptor.replyBody, {
      status: interceptor.replyStatus,
      headers: interceptor.replyHeaders,
    });
  }

  if (disableNet) {
    throw new Error(`fetchMock: no interceptor for ${method} ${url}`);
  }

  return savedFetch!(input, init);
};

export const fetchMock = {
  activate(): void {
    if (savedFetch !== null) return; // already active — no-op to prevent double-wrap
    savedFetch = globalThis.fetch;
    (globalThis as Record<string, unknown>)['fetch'] = mockFetch;
  },

  deactivate(): void {
    if (savedFetch) {
      (globalThis as Record<string, unknown>)['fetch'] = savedFetch;
      savedFetch = null;
    }
    disableNet = false;
    pending.length = 0;
    lastReceivedInit = undefined;
  },

  /** Returns the RequestInit from the most recent fetch call intercepted by this mock. */
  getLastReceivedInit(): RequestInit | undefined {
    return lastReceivedInit;
  },

  disableNetConnect(): void {
    disableNet = true;
  },

  enableNetConnect(): void {
    disableNet = false;
  },

  /**
   * Asserts that all registered interceptors were consumed by fetch calls.
   *
   * @security Always drains the pending queue BEFORE throwing to prevent
   * cascade failures — a single leaked mock in test N must not cause
   * false failures in tests N+1…N+K. This matches the nock cleanAll() +
   * isDone() pattern and undici MockAgent's post-assert cleanup behaviour.
   *
   * Call this in afterEach() to enforce strict mock accounting per test.
   */
  assertNoPendingInterceptors(): void {
    // Drain first — even if we are about to throw, the next test must
    // start with a clean slate.
    const remaining = pending.splice(0);
    if (remaining.length > 0) {
      const list = remaining
        .map((p) => `  ${p.method ?? '*'} ${p.origin}${p.path instanceof RegExp ? p.path : p.path}`)
        .join('\n');
      throw new Error(`fetchMock: ${remaining.length} unconsumed interceptor(s):\n${list}`);
    }
  },

  /** Returns an Interceptable scoped to `origin`. */
  get(origin: string) {
    return {
      intercept(options: { path: string | RegExp | ((p: string) => boolean); method?: string }) {
        const interceptor: Pending = {
          origin,
          path: options.path,
          method: options.method != null ? options.method.toUpperCase() : null,
          replyStatus: 200,
          replyBody: '',
        };
        return {
          reply(status: number, body: string, options?: { headers?: Record<string, string> }): void {
            interceptor.replyStatus = status;
            interceptor.replyBody = body;
            if (options?.headers) interceptor.replyHeaders = options.headers;
            pending.push(interceptor);
          },
          replyWithError(message: string): void {
            interceptor.replyError = message;
            pending.push(interceptor);
          },
        };
      },
    };
  },
};
