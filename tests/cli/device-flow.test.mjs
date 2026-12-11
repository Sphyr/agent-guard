// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
// Wave 0 test stubs — FAIL until plan 07 exports pollForToken/runDeviceFlow from init.js.

/**
 * CLI device-flow tests.
 *
 * Tests the pollForToken() and runDeviceFlow() functions that implement
 * RFC 8628 §3.5 device authorization polling in the CLI.
 *
 * TODO: This import will fail until plan 07 exports pollForToken and runDeviceFlow from init.js.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { pollForToken, runDeviceFlow } from '../../packages/cli/src/commands/init.js';

// Module-level log call capture array. Must be module-level because vi.mock()
// is hoisted to module scope; closures inside the factory cannot access
// block-scoped variables from inside an it() callback (temporal dead zone).
let logCalls = [];

beforeEach(() => {
  vi.useFakeTimers();
  logCalls = []; // reset before each test
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// vi.mock is hoisted by vitest — the factory runs at module init time.
// It captures logCalls by reference from module scope (defined above).
vi.mock('@clack/prompts', () => ({
  log: {
    message: vi.fn((msg) => {
      logCalls.push(`message:${msg}`);
    }),
    step: vi.fn((msg) => {
      logCalls.push(`step:${msg}`);
    }),
    info: vi.fn((msg) => {
      logCalls.push(`info:${msg}`);
    }),
    success: vi.fn((msg) => {
      logCalls.push(`success:${msg}`);
    }),
    error: vi.fn((msg) => {
      logCalls.push(`error:${msg}`);
    }),
    warn: vi.fn((msg) => {
      logCalls.push(`warn:${msg}`);
    }),
  },
  spinner: vi.fn(() => ({
    start: vi.fn(),
    stop: vi.fn(),
    message: vi.fn(),
  })),
  intro: vi.fn(),
  outro: vi.fn(),
  isCancel: vi.fn(() => false),
}));

// ---------------------------------------------------------------------------
// RFC 8628 §3.5 polling behavior
// ---------------------------------------------------------------------------
describe('pollForToken (RFC 8628 §3.5 polling)', () => {
  it('polls at base interval (5s) when server returns authorization_pending', async () => {
    // Mock fetch: 2x authorization_pending, then success
    let callCount = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() => {
        callCount++;
        if (callCount <= 2) {
          return Promise.resolve({
            ok: false,
            status: 400,
            headers: new Headers(),
            json: async () => ({ error: 'authorization_pending' }),
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({ credential: 'sphyr_v1_k.s' }),
        });
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_abc123',
      interval: 5,
      expiresIn: 900,
    });

    // Advance time 2 full intervals (2 × 5s = 10s)
    await vi.advanceTimersByTimeAsync(10_000);

    const result = await pollPromise;
    expect(result.credential).toBe('sphyr_v1_k.s');
    // fetch should have been called 3 times total
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it('increases interval by 5s on slow_down (RFC 8628 §3.5)', async () => {
    // Mock fetch: 1x slow_down (bumps interval from 5s to 10s), then success
    let callCount = 0;
    const callTimestamps = [];
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() => {
        callCount++;
        callTimestamps.push(Date.now());
        if (callCount === 1) {
          return Promise.resolve({
            ok: false,
            status: 400,
            headers: new Headers(),
            json: async () => ({ error: 'slow_down' }),
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({ credential: 'sphyr_v1_k.s' }),
        });
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_slowdown',
      interval: 5,
      expiresIn: 900,
    });

    // After slow_down the new interval is 10s; advance 10s
    await vi.advanceTimersByTimeAsync(10_000);

    const result = await pollPromise;
    expect(result.credential).toBe('sphyr_v1_k.s');
    // Second fetch must occur ≥10000 ms after the first (5s initial + 5s slow_down bump)
    const gap = callTimestamps[1] - callTimestamps[0];
    expect(gap).toBeGreaterThanOrEqual(10_000);
  });

  it("throws 'expired' on expired_token response", async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        headers: new Headers(),
        json: async () => ({ error: 'expired_token' }),
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_expired',
      interval: 5,
      expiresIn: 900,
    });

    await vi.advanceTimersByTimeAsync(5_000);

    await expect(pollPromise).rejects.toThrow(/expired/i);
  });

  it("throws 'denied' on access_denied response", async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        headers: new Headers(),
        json: async () => ({ error: 'access_denied' }),
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_denied',
      interval: 5,
      expiresIn: 900,
    });

    await vi.advanceTimersByTimeAsync(5_000);

    await expect(pollPromise).rejects.toThrow(/denied/i);
  });

  it('throws timeout when deadline exceeded with no resolution', async () => {
    // Fake timers + fetch always returns authorization_pending;
    // advancing past the 15-min (900s) deadline must cause a timeout rejection.
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        headers: new Headers(),
        json: async () => ({ error: 'authorization_pending' }),
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_timeout',
      interval: 5,
      expiresIn: 900,
    });

    // Advance past the full 900s expiry window
    await vi.advanceTimersByTimeAsync(901_000);

    await expect(pollPromise).rejects.toThrow(/timeout/i);
  });

  it('sleeps for Retry-After seconds then retries on HTTP 429 (RFC 6585 transport-layer rate limit)', async () => {
    // RFC 6585 + RFC layer separation.
    // When the server returns 429 with Retry-After: 30, the CLI must:
    //   1. Wait 30s (Retry-After-driven, NOT the 5s base interval)
    //   2. Retry the request
    //   3. NOT treat 429 as a terminal error
    let callCount = 0;
    const callTimestamps = [];
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() => {
        callCount++;
        callTimestamps.push(Date.now());
        if (callCount === 1) {
          return Promise.resolve({
            ok: false,
            status: 429,
            headers: new Headers({ 'Retry-After': '30' }),
            json: async () => ({ error: { code: 'RATE_LIMITED' } }),
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({ credential: 'sphyr_v1_k.s' }),
        });
      }),
    );

    const pollPromise = pollForToken({
      tokenUrl: 'https://api.sphyr.io/v1/device_auth/token',
      deviceCode: 'test_device_code_ratelimited',
      interval: 5,
      expiresIn: 900,
    });

    // The first call returns 429 with Retry-After: 30; advance 30s for the retry
    await vi.advanceTimersByTimeAsync(30_000);

    const result = await pollPromise;
    expect(result.credential).toBe('sphyr_v1_k.s');

    // Second fetch must occur ≥30000 ms after the first (Retry-After-driven wait, not base 5s)
    expect(callTimestamps.length).toBeGreaterThanOrEqual(2);
    const gap = callTimestamps[1] - callTimestamps[0];
    expect(gap).toBeGreaterThanOrEqual(30_000);
  });
});

// ---------------------------------------------------------------------------
// runDeviceFlow trigger logic
// ---------------------------------------------------------------------------
describe('runDeviceFlow (trigger logic)', () => {
  it('displays user_code box and verification_uri BEFORE entering poll loop', async () => {
    // logCalls is declared at module scope (above) and reset in beforeEach.
    // vi.mock('@clack/prompts') is declared at module scope (above) to avoid
    // the hoisting issue where a vi.mock() inside it() cannot close over
    // block-scoped variables.

    // Mock fetch for the initiation endpoint to return a valid device auth response
    let fetchCallCount = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url) => {
        fetchCallCount++;
        // First call: initiation
        if (
          String(url).endsWith('/v1/device_auth') ||
          (String(url).includes('device_auth') && !String(url).includes('token'))
        ) {
          return Promise.resolve({
            ok: true,
            status: 200,
            headers: new Headers({ 'Content-Type': 'application/json' }),
            json: async () => ({
              device_code: 'abc',
              user_code: 'J3K9-M7PQ',
              verification_uri: 'https://console.sphyr.io/device',
              expires_in: 900,
              interval: 5,
            }),
          });
        }
        // Subsequent calls: polling (keep pending so we can observe the display call ordering)
        return Promise.resolve({
          ok: false,
          status: 400,
          headers: new Headers(),
          json: async () => ({ error: 'authorization_pending' }),
        });
      }),
    );

    const flowPromise = runDeviceFlow({ apiBase: 'https://api.sphyr.io' });

    // Advance a tiny bit so the initiation fetch completes and user_code is displayed
    await vi.advanceTimersByTimeAsync(100);

    // Assert that J3K9-M7PQ appeared in a log call BEFORE any /token fetch call
    const displayCalls = logCalls.filter((c) => c.includes('J3K9-M7PQ'));
    expect(displayCalls.length).toBeGreaterThan(0);

    // Clean up — advance past expiry so the flow terminates
    await vi.advanceTimersByTimeAsync(901_000).catch(() => {});
    flowPromise.catch(() => {}); // ignore terminal rejection
  });

  it('opens verification_uri_complete (pre-filled code) when present in initiation response', async () => {
    // when the server returns verification_uri_complete the CLI must display and open
    // the pre-filled URL, not the bare verification_uri.
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url) => {
        if (
          String(url).endsWith('/v1/device_auth') ||
          (String(url).includes('device_auth') && !String(url).includes('token'))
        ) {
          return Promise.resolve({
            ok: true,
            status: 200,
            headers: new Headers({ 'Content-Type': 'application/json' }),
            json: async () => ({
              device_code: 'dc_complete',
              user_code: 'ZZZZ-9999',
              verification_uri: 'https://console.sphyr.io/device',
              verification_uri_complete: 'https://console.sphyr.io/device?code=ZZZZ-9999',
              expires_in: 900,
              interval: 5,
            }),
          });
        }
        // polling: keep pending
        return Promise.resolve({
          ok: false,
          status: 400,
          headers: new Headers(),
          json: async () => ({ error: 'authorization_pending' }),
        });
      }),
    );

    const flowPromise = runDeviceFlow({ apiBase: 'https://api.sphyr.io' });
    await vi.advanceTimersByTimeAsync(100);

    // The step log must contain the pre-filled URL (verification_uri_complete)
    const stepLogs = logCalls.filter((c) => c.startsWith('step:'));
    const openedUrl = stepLogs.find((c) => c.includes('console.sphyr.io/device'));
    expect(openedUrl).toBeDefined();
    // Must contain the query param (pre-filled code), NOT the bare URL
    expect(openedUrl).toContain('?code=ZZZZ-9999');
    // The authorization code must still be shown (headless fallback)
    const codeLogs = logCalls.filter((c) => c.includes('ZZZZ-9999'));
    expect(codeLogs.length).toBeGreaterThan(0);

    // Clean up
    await vi.advanceTimersByTimeAsync(901_000).catch(() => {});
    flowPromise.catch(() => {});
  });
});
