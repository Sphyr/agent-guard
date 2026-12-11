import { useState, useEffect, useCallback } from 'react';
import { consoleApi, SessionExpiredError, type AnalyticsResponse } from '@/lib/api';

export function useAnalytics(period: string) {
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Increment to trigger a manual reload without changing period
  const [fetchKey, setFetchKey] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setData(null);   // clear stale data before refetch
    setError(null);
    consoleApi
      .getAnalytics(period, { signal: controller.signal })
      .then(setData)
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => controller.abort();
  // eslint-disable-next-line react-hooks/exhaustive-deps -- fetchKey is intentionally included so reload() triggers a new fetch
  }, [period, fetchKey]);

  const reload = useCallback(() => {
    setFetchKey((k) => k + 1);
  }, []);

  return { data, error, reload, isLoading: data === null && !error };
}
