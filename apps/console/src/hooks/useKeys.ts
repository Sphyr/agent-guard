import { useState, useEffect, useCallback } from 'react';
import { consoleApi, SessionExpiredError, type ConsoleKey } from '@/lib/api';

export function useKeys() {
  const [keys, setKeys] = useState<ConsoleKey[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const res = await consoleApi.getKeys();
      setKeys(res.keys);
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        window.location.href = '/login';
        return;
      }
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return { keys, error, reload: load, isLoading: keys === null && !error };
}
