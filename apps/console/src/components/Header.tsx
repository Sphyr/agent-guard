import { NavLink, useNavigate } from 'react-router';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { consoleApi, type ConsoleUser, type CreditBalance } from '@/lib/api';
import { useHandleBuy } from '@/hooks/useHandleBuy';

interface HeaderProps {
  user: ConsoleUser;
  balance: CreditBalance | null;
}

/** Credits expiry threshold in days: badge turns red at or below this value, amber above. */
const CREDITS_EXPIRY_URGENT_DAYS = 7;

// Nav active-state treatment: border-b-2 border-primary (Stripe-adjacent underline indicator)
// Inactive: text-muted-foreground with hover:text-foreground transition
const navLinkClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    'text-sm px-1 py-1 transition-colors',
    isActive ? 'text-foreground font-medium border-b-2 border-primary' : 'text-muted-foreground hover:text-foreground',
  );

export default function Header({ user, balance }: Readonly<HeaderProps>) {
  const handleBuy = useHandleBuy();
  const navigate = useNavigate();

  // REVIEW.md W-11: sessions were previously unterminable from the UI (OWASP
  // ASVS V3.3.1). The server clears the httpOnly cookie (Max-Age=0) and deletes
  // the KV session; navigate cleanly even if the call fails (admin-spa precedent
  // — the cookie TTLs out server-side and /login re-prompts).
  async function handleSignOut() {
    try {
      await consoleApi.logout();
    } catch {
      /* deliberate — see comment above */
    }
    void navigate('/login');
  }

  //: amber <20%, red <10%
  const pct = balance && balance.total_purchased > 0 ? balance.balance / balance.total_purchased : 1;

  const expiryDays =
    balance?.nearest_expiry_at != null
      ? Math.ceil((balance.nearest_expiry_at - Date.now()) / (1000 * 60 * 60 * 24))
      : null;

  return (
    <header className="h-[52px] sticky top-0 z-10 border-b border-border bg-background flex items-center justify-between px-6">
      <div className="flex items-center gap-6">
        <a
          href="https://sphyr.io"
          target="_blank"
          rel="noopener noreferrer"
          title="Back to sphyr.io"
          className="flex items-center"
        >
          <img src="/logo-light.svg" alt="Sphyr" className="h-6 w-6 block dark:hidden" />
          <img src="/logo-dark.svg" alt="" className="h-6 w-6 hidden dark:block" />
        </a>
        <nav className="flex items-center gap-5">
          <NavLink to="/overview" className={navLinkClass}>
            Overview
          </NavLink>
          <NavLink to="/keys" className={navLinkClass}>
            Keys
          </NavLink>
          <NavLink to="/trace" className={navLinkClass}>
            Trace
          </NavLink>
          {user.is_operator && (
            <NavLink to="/issues" className={navLinkClass}>
              Issues
            </NavLink>
          )}
          <NavLink to="/settings" className={navLinkClass}>
            Settings
          </NavLink>
        </nav>
      </div>
      <div className="flex items-center gap-2">
        {expiryDays != null && (
          <span
            className={cn(
              'text-xs font-medium px-2 py-1 rounded-full',
              expiryDays <= CREDITS_EXPIRY_URGENT_DAYS ? 'bg-red-100 text-red-800' : 'bg-amber-100 text-amber-800',
            )}
          >
            {expiryDays <= 0 ? 'Credits expiring today' : `Credits expire in ${expiryDays}d`}
          </span>
        )}
        <span
          data-testid="credit-balance"
          className={cn(
            'inline-flex items-center gap-1.5 text-xs font-semibold px-2 py-1 rounded-full',
            pct < 0.1
              ? 'bg-red-100 text-red-800'
              : pct < 0.2
                ? 'bg-amber-100 text-amber-800'
                : 'bg-muted text-muted-foreground',
          )}
        >
          Credits: {balance ? Math.round(balance.balance).toLocaleString() : '—'} /{' '}
          {balance ? Math.round(balance.total_purchased).toLocaleString() : '—'}
        </span>
        <Button
          size="sm"
          variant="outline"
          title="Credits are non-refundable and expire 12 months from purchase. See sphyr.io/legal/terms §5."
          data-testid="topup-button"
          onClick={() => void handleBuy()}
        >
          Buy credits
        </Button>
        <img
          src={user.avatar_url.startsWith('https://') ? user.avatar_url : ''}
          alt={user.github_login}
          className="size-7 rounded-full"
          onError={(e) => {
            (e.target as HTMLImageElement).style.display = 'none';
          }}
        />
        <Button size="sm" variant="ghost" data-testid="sign-out-button" onClick={() => void handleSignOut()}>
          Sign out
        </Button>
      </div>
    </header>
  );
}
