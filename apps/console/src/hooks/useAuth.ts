import { useState, useEffect, useCallback } from 'react';
import { consoleApi, SessionExpiredError, type ConsoleUser } from '@/lib/api';

export function useAuth() {
  const [user, setUser] = useState<ConsoleUser | null | undefined>(undefined); // undefined = loading
  const [networkError, setNetworkError] = useState<string | null>(null);

  const checkAuth = useCallback(async () => {
    try {
      const data = await consoleApi.getMe();
      setUser(data);
      setNetworkError(null);
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        // 401 — session is gone, clear user and let AppShell redirect to /login
        setUser(null);
        setNetworkError(null);
      } else {
        // Transient network/server error — don't clear an already-loaded user.
        // On initial load (user === undefined), fall back to null so the loading
        // spinner doesn't spin forever; show the error via networkError.
        setUser((prev) => (prev === undefined ? null : prev));
        setNetworkError('Network error. Check your connection.');
      }
    }
  }, []);

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  return {
    user,
    isLoading: user === undefined,
    isAuthenticated: user !== null && user !== undefined,
    networkError,
  };
}
