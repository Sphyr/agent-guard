import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { type CreditBalance } from '@/lib/api';
import type { AnalyticsResponse } from '@/lib/api';
import { useHandleBuy } from '@/hooks/useHandleBuy';

interface CreditsPanelProps {
  balance: CreditBalance | null;
  velocity?: AnalyticsResponse['credit_velocity'];
}

export function CreditsPanel({ balance, velocity }: Readonly<CreditsPanelProps>) {
  const pct = balance && balance.total_purchased > 0
    ? balance.balance / balance.total_purchased
    : 1;

  const expiryDays = balance?.nearest_expiry_at != null
    ? Math.ceil((balance.nearest_expiry_at - Date.now()) / (1000 * 60 * 60 * 24))
    : null;

  const handleBuy = useHandleBuy();

  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <h2 className="text-sm font-semibold mb-3">Credits</h2>

      {/* Balance line */}
      <div className="flex items-baseline gap-1.5 mb-2">
        <span className="text-2xl font-semibold tabular-nums">
          {balance ? balance.balance.toLocaleString() : '—'}
        </span>
        <span className="text-sm text-muted-foreground">
          / {balance ? balance.total_purchased.toLocaleString() : '—'}
        </span>
      </div>

      {/* Progress bar */}
      <div className="h-2 rounded-full bg-muted overflow-hidden mb-2">
        <div
          className={cn('h-full rounded-full transition-all', pct < 0.2 ? 'bg-amber-500' : 'bg-primary')}
          style={{ width: `${Math.min(pct * 100, 100)}%` }}
        />
      </div>

      {/* Expiry */}
      {expiryDays != null && (
        <div className="text-xs text-muted-foreground mb-1">
          Expires in {expiryDays}d
        </div>
      )}

      {/* Per-request cost */}
      <div className="text-xs text-muted-foreground mb-1">$0.0002 per request</div>

      {/* Projected depletion */}
      {velocity?.projected_depletion != null && (
        <div className="text-xs text-muted-foreground mb-1">
          Projected depletion: {velocity.projected_depletion}
        </div>
      )}

      {/* Buy button */}
      <Button
        variant="ghost"
        size="sm"
        className="w-full mt-2"
        onClick={() => void handleBuy()}
      >
        Buy more credits
      </Button>
    </div>
  );
}
