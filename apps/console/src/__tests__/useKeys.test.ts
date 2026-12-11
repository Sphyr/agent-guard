import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import { SessionExpiredError } from '@/lib/api';

// vi.hoisted ensures mock refs are available before vi.mock factories run.
const { mockGetKeys } = vi.hoisted(() => ({
  mockGetKeys: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    consoleApi: {
      ...actual.consoleApi,
      getKeys: mockGetKeys,
    },
  };
});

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
  mockGetKeys.mockReset();
});

describe('useKeys', () => {
  it('happy path: resolves with keys array → sets keys, error stays null, isLoading becomes false', async () => {
    const fakeKeys = [{ key_id: 'k1', name: 'Test Key', prefix: 'sk-', created_at: '2024-01-01', last_used_at: null }];
    mockGetKeys.mockResolvedValue({ keys: fakeKeys });

    // Dynamically import AFTER mocks are set up.
    const { useKeys } = await import('@/hooks/useKeys');
    const { result } = renderHook(() => useKeys());

    await waitFor(() => expect(result.current.isLoading).toBe(false));

    expect(result.current.keys).toEqual(fakeKeys);
    expect(result.current.error).toBeNull();
    expect(result.current.isLoading).toBe(false);
  });

  it('SessionExpiredError → redirects to /login, no error state set', async () => {
    mockGetKeys.mockRejectedValue(new SessionExpiredError());

    const { useKeys } = await import('@/hooks/useKeys');
    const { result } = renderHook(() => useKeys());

    await waitFor(() => expect(locationHref).toBe('/login'));

    expect(result.current.error).toBeNull();
  });

  it('non-Error throw (string) → error is stringified, isLoading becomes false', async () => {
    mockGetKeys.mockRejectedValue('network failure');

    const { useKeys } = await import('@/hooks/useKeys');
    const { result } = renderHook(() => useKeys());

    await waitFor(() => expect(result.current.isLoading).toBe(false));

    expect(result.current.error).toBe('network failure');
    expect(result.current.isLoading).toBe(false);
  });
});
