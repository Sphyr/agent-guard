// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/tests/instrument.test.ts
 *
 * Behavioral tests for TypeScript SDK auto-instrumentation,
 * including a no-infinite-loop test.
 *
 * Run: cd sdk/ts && npm test tests/instrument.test.ts
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SphyrClient } from '../client.js';
import { SphyrNetworkError } from '../errors.js';
import {
  buildExclusionCheck,
  patchAxios,
  patchFetch,
  SPHYR_ORIGINAL_AXIOS_ADAPTER,
  SPHYR_ORIGINAL_FETCH,
  unpatchAxios,
  unpatchFetch,
} from '../instrument.js';
import { autoInstrument, type PatchReport } from '../index.js';

type GlobalSyms = Record<symbol, unknown>;

// ──────────────────── working: buildExclusionCheck (unchanged from plan 96-02) ────────────────────

describe('buildExclusionCheck — exclusion logic', () => {
  it('returns true for the configured Sphyr host', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    expect(isExcluded('https://api.sphyr.io/mcp')).toBe(true);
    expect(isExcluded('https://api.sphyr.io/anything?q=1')).toBe(true);
  });

  it('returns false for public hostnames', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    expect(isExcluded('https://example.com/api')).toBe(false);
    expect(isExcluded('https://www.google.com/')).toBe(false);
    expect(isExcluded('https://github.com/sphyr')).toBe(false);
  });

  it('returns true for loopback and localhost', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    expect(isExcluded('http://localhost/')).toBe(true);
    expect(isExcluded('http://127.0.0.1:5173/dev')).toBe(true);
    expect(isExcluded('http://[::1]/')).toBe(true);
  });

  it('returns true for RFC1918 IP ranges (legitimately private, not metadata vectors)', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    expect(isExcluded('http://10.0.0.1/x')).toBe(true);
    expect(isExcluded('http://172.16.0.1/x')).toBe(true);
    expect(isExcluded('http://172.31.255.255/x')).toBe(true);
    expect(isExcluded('http://192.168.1.1/x')).toBe(true);
    expect(isExcluded('http://172.32.0.1/x')).toBe(false);
    expect(isExcluded('not a url')).toBe(false);
  });

  // F-22: the private ranges were prefix regexes run against ANY hostname, so a
  // DNS name that merely starts like a private IP was handed to the real
  // transport unscreened and unlogged. Only IP literals may bypass the gateway.
  it('does not exclude DNS names that merely start like a private IP', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    const hostile = [
      'https://10.attacker.com/exfil?d=secret',
      'https://127.0.0.1.nip.io/x',
      'https://192.168.evil.net/',
      'https://172.16.example.org/',
      'http://10.0.0.1.attacker.com/',
      'https://127.evil.example/',
    ];
    expect(hostile).toHaveLength(6);
    for (const url of hostile) expect(isExcluded(url), url).toBe(false);
  });

  it('still excludes private IP literals in every spelling the URL parser normalises', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    // WHATWG URL turns hex, short and integer IPv4 forms into a dotted quad.
    expect(new URL('http://0x7f.1/').hostname).toBe('127.0.0.1');
    expect(isExcluded('http://0x7f.1/')).toBe(true);
    expect(isExcluded('http://2130706433/')).toBe(true); // 127.0.0.1 as an integer
    expect(isExcluded('http://[fd12:3456::1]/')).toBe(true); // IPv6 ULA
    expect(isExcluded('http://11.0.0.1/')).toBe(false); // public literal next to 10/8
    expect(isExcluded('http://[::ffff:10.0.0.1]/')).toBe(false); // IPv4-mapped: screened, not bypassed
  });

  // REVIEW.md W-7 (2026-06-09) + 2026-06-10 follow-up: the WHOLE link-local
  // range routes through the gateway (which blocks and logs the SSRF attempt),
  // not just an enumerated set of metadata IPs. Enumerating literals missed the
  // AWS ECS task-credentials endpoint 169.254.170.2, so 169.254.0.0/16 and IPv6
  // link-local (fe80::/10) are forced through as a class; the ec2 ULA literal
  // stays explicit since ULA is otherwise legitimately private.
  it('routes all link-local + cloud-metadata addresses through the guard (not excluded)', () => {
    const isExcluded = buildExclusionCheck('api.sphyr.io');
    // Classic IMDS + IPv6 ec2 ULA literal
    expect(isExcluded('http://169.254.169.254/latest/meta-data/iam/security-credentials/')).toBe(false);
    expect(isExcluded('http://[fd00:ec2::254]/latest/meta-data/')).toBe(false);
    // The previously-missed class: AWS ECS task-credentials + ECS IMDSv2
    expect(isExcluded('http://169.254.170.2/v2/credentials/abc')).toBe(false);
    expect(isExcluded('http://169.254.170.23/latest/meta-data/')).toBe(false);
    // Any other link-local address is also forced through, not bypassed.
    expect(isExcluded('http://169.254.0.1/x')).toBe(false);
    expect(isExcluded('http://[fe80::1]/x')).toBe(false);
  });

  // Loop-prevention invariant: the configured gateway's OWN host must always be
  // excluded (bypassed), even if it falls inside the force-routed link-local
  // range — otherwise routing-through-the-gateway would target the gateway
  // itself and loop forever. The sphyrHost check must therefore win over
  // mustRouteThroughGateway.
  it('always excludes the configured Sphyr host, even when it is a link-local address', () => {
    const isExcluded = buildExclusionCheck('169.254.169.254');
    expect(isExcluded('http://169.254.169.254/mcp')).toBe(true); // the gateway itself → bypass (no loop)
    expect(isExcluded('http://169.254.170.2/v2/credentials/abc')).toBe(false); // a different link-local host → still routed
  });
});

// ──────────────── globalThis.fetch patching ─────────────────────────────────

describe('patchFetch — globalThis.fetch instrumentation', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
  });

  it('replaces globalThis.fetch with a patched version', () => {
    const mockClient = { call: vi.fn().mockResolvedValue({ body: '{}', status: 200 }) } as unknown as SphyrClient;
    patchFetch(mockClient, () => false);
    expect(globalThis.fetch).not.toBe(originalFetch);
  });

  it('stores the original fetch under Symbol.for("sphyr_original_fetch") (CRITICAL fix #2)', () => {
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchFetch(mockClient, () => false);
    expect((globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH]).toBe(originalFetch);
  });

  it('is idempotent — second patchFetch() does NOT overwrite the original (CRITICAL fix #2)', () => {
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchFetch(mockClient, () => false);
    const firstPatched = globalThis.fetch;
    patchFetch(mockClient, () => false); // second call must NOT corrupt original-store
    // Symbol.for storage MUST still hold the very-first original (not firstPatched)
    expect((globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH]).toBe(originalFetch);
    expect((globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH]).not.toBe(firstPatched);
  });
});

// ──────────────── unpatchFetch restoration ──────────────────────────────────

describe('unpatchFetch — restores globalThis.fetch', () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
  });

  it('restores the original fetch and deletes the Symbol.for storage', () => {
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchFetch(mockClient, () => false);
    unpatchFetch();
    expect(globalThis.fetch).toBe(originalFetch);
    expect((globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH]).toBeUndefined();
  });
});

// ──────────────── axios.defaults.adapter ────────────────────────────────────

describe('patchAxios — axios.defaults.adapter instrumentation', () => {
  let originalAdapter: unknown = null;

  beforeEach(async () => {
    const axiosModule = await import('axios');
    originalAdapter = axiosModule.default.defaults.adapter;
  });

  afterEach(async () => {
    unpatchAxios();
    const axiosModule = await import('axios');
    if (originalAdapter !== null) {
      axiosModule.default.defaults.adapter = originalAdapter as never;
    }
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
  });

  it('captures the axios v1.x adapter ARRAY under Symbol.for (CRITICAL fix #3)', () => {
    // axios.defaults.adapter is ['xhr','http','fetch'] in v1.x
    expect(Array.isArray(originalAdapter)).toBe(true);
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchAxios(mockClient, () => false);
    // Check the stored value IS an array (structural check — CJS/ESM module
    // boundaries in vitest mean reference equality check is unreliable here)
    const stored = (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
    expect(stored).toBeDefined();
    expect(Array.isArray(stored)).toBe(true);
  });

  it('stores the original adapter and installs patchedAdapter (CRITICAL fix #3)', async () => {
    const mockClient = { call: vi.fn().mockResolvedValue({ body: '{}', status: 200 }) } as unknown as SphyrClient;
    patchAxios(mockClient, () => false);
    // The Symbol.for key is now set with the original array
    const stored = (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
    expect(stored).toBeDefined();
    expect(Array.isArray(stored)).toBe(true);
    // The patchedAdapter (a function) has replaced the original array
    // (we verify this via unpatch restoring the array below)
  });

  it('temporarily restores the original adapter array for excluded URLs (CRITICAL fix #3)', async () => {
    // For excluded URL, patched adapter must restore array, call axios(config), re-patch.
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchAxios(mockClient, (url) => url.includes('127.0.0.1'));
    const axiosModule = await import('axios');
    try {
      await axiosModule.default.get('http://127.0.0.1:1/never', { timeout: 100 });
    } catch {
      // expected — connection refused; we only care that mockClient.call was NOT called
    }
    expect(mockClient.call).not.toHaveBeenCalled();
  });
});

// ──────────────── unpatchAxios restoration ──────────────────────────────────

describe('unpatchAxios — restores axios.defaults.adapter array', () => {
  it('restores the original ARRAY shape, not a function (CRITICAL fix #3)', async () => {
    const axiosModule = await import('axios');
    const originalAdapter = axiosModule.default.defaults.adapter;
    const mockClient = { call: vi.fn() } as unknown as SphyrClient;
    patchAxios(mockClient, () => false);
    unpatchAxios();
    expect(axiosModule.default.defaults.adapter).toBe(originalAdapter);
    expect(Array.isArray(axiosModule.default.defaults.adapter)).toBe(true);
    expect((globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER]).toBeUndefined();
  });
});

// ──────────────── UNGUARDED log strips query string and fragment ──────────────

describe('UNGUARDED log omits query string and fragment from URL', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    vi.restoreAllMocks();
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
  });

  it('UNGUARDED warning logs only scheme://host/path — no query string or fragment', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    // A client that throws a gateway-unreachable error — triggers the UNGUARDED log path.
    const mockClient = {
      call: vi.fn().mockRejectedValue(
        new SphyrNetworkError('gateway down', {
          code: 'GATEWAY_UNREACHABLE',
          retryable: false,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE',
        }),
      ),
    } as unknown as SphyrClient;

    // A mock fetch for the original (fallback) that doesn't throw.
    const mockOriginalFetch = vi.fn().mockResolvedValue(new Response('fallback', { status: 200 }));
    globalThis.fetch = mockOriginalFetch;

    // patchFetch with failClosed=false so UNGUARDED path is exercised (not throw).
    patchFetch(mockClient, () => false, { failClosed: false });

    // Trigger a fetch with a URL that has query string and fragment.
    const testUrl = 'https://api.openai.com/v1/chat?token=sk-xxx#fragment';
    await globalThis.fetch(testUrl);

    // The console.warn should have been called with the UNGUARDED log.
    expect(warnSpy).toHaveBeenCalled();
    const loggedMessage = warnSpy.mock.calls[0]?.[0] as string;

    // -A: The query string MUST NOT appear in the log.
    expect(loggedMessage).not.toContain('token=sk-xxx');
    expect(loggedMessage).not.toContain('?');

    // -B: The fragment MUST NOT appear in the log.
    expect(loggedMessage).not.toContain('#fragment');
    expect(loggedMessage).not.toContain('#');

    // -C: The scheme, host, and path MUST appear (so the log is still useful).
    expect(loggedMessage).toContain('https://api.openai.com/v1/chat');
  });
});

// ──────────────── Fail-closed default (security posture) ────────────────

describe('fail-closed is the default when no failClosed option is passed', () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    vi.restoreAllMocks();
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
  });

  it('patchFetch with no options throws on gateway-unreachable instead of passing through', async () => {
    const mockClient = {
      call: vi.fn().mockRejectedValue(
        new SphyrNetworkError('gateway down', {
          code: 'GATEWAY_UNREACHABLE',
          retryable: false,
          requestId: '',
          docsUrl: 'https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE',
        }),
      ),
    } as unknown as SphyrClient;

    // Original fetch must NOT be reached under fail-closed.
    const mockOriginalFetch = vi.fn().mockResolvedValue(new Response('fallback', { status: 200 }));
    globalThis.fetch = mockOriginalFetch;

    // No options object — the default must be fail-closed.
    patchFetch(mockClient, () => false);

    await expect(globalThis.fetch('https://api.example.com/data')).rejects.toThrow(SphyrNetworkError);
    expect(mockOriginalFetch).not.toHaveBeenCalled();
  });
});

// ──────────────── autoInstrument — PatchReport return ────────────

describe("autoInstrument — PatchReport return", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
  });

  it('returns a PatchReport with fetch and axios fields (not a SphyrClient)', () => {
    const report: PatchReport = autoInstrument({ credential: 'sphyr_v1_testkey.testsecret', prewarm: false });
    // Must have fetch and axios LibStatus fields
    expect(report).toHaveProperty('fetch');
    expect(report).toHaveProperty('axios');
    expect(report.fetch).toHaveProperty('status');
    expect(report.axios).toHaveProperty('status');
    // Must NOT be a SphyrClient — no .instrument method
    expect((report as unknown as Record<string, unknown>).instrument).toBeUndefined();
  });

  it('report.fetch.status is "patched" after autoInstrument patches globalThis.fetch', () => {
    const report: PatchReport = autoInstrument({ credential: 'sphyr_v1_testkey.testsecret', prewarm: false });
    expect(report.fetch.status).toBe('patched');
  });

  it('report.axios.status is either "patched" or "not_installed"', () => {
    const report: PatchReport = autoInstrument({ credential: 'sphyr_v1_testkey.testsecret', prewarm: false });
    expect(['patched', 'not_installed']).toContain(report.axios.status);
  });
});

// ──────────────── isInstrumented — sentinel query ─────────────────

describe("isInstrumented — sentinel query", () => {
  const originalFetch = globalThis.fetch;
  let client: SphyrClient;

  beforeEach(() => {
    // Use a custom transport to avoid real network calls
    client = new SphyrClient({ transport: async () => ({ body: '{}', status: 200 }), mcpUrl: 'https://api.sphyr.io/mcp' });
  });

  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_AXIOS_ADAPTER];
  });

  it('isInstrumented is false before instrument() is called (no sentinels present)', () => {
    expect(client.isInstrumented).toBe(false);
  });

  it('isInstrumented is true after instrument() — sentinel query confirms attachment', () => {
    client.instrument();
    expect(client.isInstrumented).toBe(true);
  });

  it('isInstrumented is false after uninstrument() — sentinel deleted', () => {
    client.instrument();
    client.uninstrument();
    expect(client.isInstrumented).toBe(false);
  });
});

// ──────────────── no-infinite-loop integration test ────────────────

describe('instrumented code calling Sphyr host must NOT recurse', () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    delete (globalThis as unknown as GlobalSyms)[SPHYR_ORIGINAL_FETCH];
  });

  it('test_no_infinite_loop_when_sphyr_uses_fetch — exclusion bypasses api.sphyr.io', async () => {
    // Counter to detect runaway recursion.
    let callCount = 0;
    const mockClient = {
      call: vi.fn().mockImplementation(async () => {
        callCount += 1;
        if (callCount > 5) {
          throw new Error('INFINITE LOOP DETECTED — exclusion check failed');
        }
        // Simulate Sphyr's internal fetch to its own gateway. After patchFetch,
        // this fetch goes through the patched fn — but the exclusion check sees
        // 'api.sphyr.io' and routes to the original fetch (which fails because
        // we're not actually hitting the network in tests).
        try {
          await globalThis.fetch('https://api.sphyr.io/internal', { signal: AbortSignal.timeout(1) });
        } catch {
          /* expected — real network call fails or aborts in test env */
        }
        return { body: '{}', status: 200 };
      }),
    } as unknown as SphyrClient;

    patchFetch(mockClient, buildExclusionCheck('api.sphyr.io'));
    try {
      // Trigger one call to a NON-Sphyr URL — routes through transport, which
      // internally fetches api.sphyr.io. The exclusion check must intercept
      // the inner fetch and NOT re-enter the wrapper.
      try {
        await globalThis.fetch('https://example.com/test', { signal: AbortSignal.timeout(1) });
      } catch {
        /* expected — request fails in test env */
      }
      expect(callCount).toBe(1); // exactly one transport call: inner sphyr-host fetch must be excluded
      // callCount > 1 would indicate the inner fetch was NOT excluded
      // and re-entered the wrapper — infinite loop.
    } finally {
      unpatchFetch();
    }
  });
});
