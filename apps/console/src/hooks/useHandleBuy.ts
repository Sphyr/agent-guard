import { toast } from 'sonner';
import { consoleApi } from '@/lib/api';

export function useHandleBuy() {
  return async () => {
    try {
      const { url } = await consoleApi.startTopup();
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch {
        toast.error('Invalid checkout URL. Please try again.');
        return;
      }
      if (parsed.hostname !== 'checkout.stripe.com' || parsed.protocol !== 'https:') {
        toast.error('Invalid checkout URL. Please try again.');
        return;
      }
      window.location.href = url;
    } catch {
      toast.error('Could not start checkout. Please try again.');
    }
  };
}
