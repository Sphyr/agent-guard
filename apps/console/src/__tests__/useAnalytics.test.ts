import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import { SessionExpiredError } from '@/lib/api';
import type { AnalyticsResponse } from '@/lib/api';

// vi.hoisted ensures mock refs are available before vi.mock factories run.
const { mockGetAnalytics } = vi.hoisted(() => ({
  mockGetAnalytics: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      getAnalytics: mockGetAnalytics,
    },
  };
});

// Fixture matching AnalyticsResponse shape
const ANALYTICS_FIXTURE: AnalyticsResponse = {
  period: '24h',
  requests: {
    by_day: [{ date: '2025-01-15', passed: 100, blocked: 5 }],
    total_passed: 100,
    total_blocked: 5,
    block_rate: 0.047,
  },
  latency: { p50: 45, p95: 120, p99: 200 },
  blocks_by_category: {
    rate_budget: 2,
    auth_session: 1,
    ssrf_url: 0,
    exfiltration: 1,
    inbound_safety: 1,
  },
  error_code_trend: [],
  credit_velocity: {
    by_day: [{ date: '2025-01-15', credits_used: 500 }],
    avg_per_day: 500,
    projected_depletion: null,
  },
  recent_events: [],
};

// Capture window.location.href assignments.
let locationHref = '';
beforeEach(() => {
  locationHref = '';
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: {
      ...window.location,
      get href() {
        return locationHref;
      },
      set href(val: string) {
        locationHref = val;
      },
    },
  });
  mockGetAnalytics.mockReset();
});

describe('useAnalytics', () => {
  it('initial render returns isLoading=true, data=null, error=null', async () => {
    // Never resolves during initial render check
    mockGetAnalytics.mockReturnValue(new Promise(() => {}));

    const { useAnalytics } = await import('@/hooks/useAnalytics');
    const { result } = renderHook(() => useAnalytics('24h'));

    // Immediately after mount — before the promise resolves — we're in loading state
    expect(result.current.isLoading).toBe(true);
    expect(result.current.data).toBeNull();
    expect(result.current.error).toBeNull();
  });

  it('resolves: sets data, clears isLoading and error', async () => {
    mockGetAnalytics.mockResolvedValue(ANALYTICS_FIXTURE);

    const { useAnalytics } = await import('@/hooks/useAnalytics');
    const { result } = renderHook(() => useAnalytics('24h'));

    await waitFor(() => expect(result.current.isLoading).toBe(false));

    expect(result.current.data).toEqual(ANALYTICS_FIXTURE);
    expect(result.current.error).toBeNull();
    expect(result.current.isLoading).toBe(false);
  });

  it('SessionExpiredError sets window.location.href to /login and does not crash', async () => {
    mockGetAnalytics.mockRejectedValue(new SessionExpiredError());

    const { useAnalytics } = await import('@/hooks/useAnalytics');
    const { result } = renderHook(() => useAnalytics('24h'));

    await waitFor(() => expect(locationHref).toBe('/login'));

    // Hook should not set error state on session expiry
    expect(result.current.error).toBeNull();
  });

  it('period change triggers refetch: getAnalytics is called with the new period', async () => {
    mockGetAnalytics.mockResolvedValue(ANALYTICS_FIXTURE);

    const { useAnalytics } = await import('@/hooks/useAnalytics');
    const { result, rerender } = renderHook(({ period }: { period: string }) => useAnalytics(period), {
      initialProps: { period: '24h' },
    });

    await waitFor(() => expect(result.current.isLoading).toBe(false));

    expect(mockGetAnalytics).toHaveBeenCalledWith('24h', expect.objectContaining({ signal: expect.any(AbortSignal) }));
    const callCount1 = mockGetAnalytics.mock.calls.length;

    // Change period
    rerender({ period: '7d' });

    await waitFor(() => {
      expect(mockGetAnalytics.mock.calls.length).toBeGreaterThan(callCount1);
    });

    expect(mockGetAnalytics).toHaveBeenCalledWith('7d', expect.objectContaining({ signal: expect.any(AbortSignal) }));
  });
});
