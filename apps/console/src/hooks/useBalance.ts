import { useState, useEffect, useCallback } from 'react';
import { consoleApi, type CreditBalance, SessionExpiredError } from '@/lib/api';

export function useBalance() {
  const [balance, setBalance] = useState<CreditBalance | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await consoleApi.getBalance();
      setBalance(data);
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        window.location.href = '/login';
        return;
      }
      // Silently fail — header shows '—' fallback
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return { balance, reload: load };
}
