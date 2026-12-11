import { useState, useEffect, useMemo } from 'react';
import { useSearchParams, useLocation, useNavigate, NavLink } from 'react-router';
import { toast } from 'sonner';
import { cn, timeAgo } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { useAuth } from '@/hooks/useAuth';
import { useAnalytics } from '@/hooks/useAnalytics';
import { useKeys } from '@/hooks/useKeys';
import { useBalance } from '@/hooks/useBalance';
import { MetricStrip } from '@/components/MetricStrip';
import { BlocksByCategoryPanel } from '@/components/BlocksByCategoryPanel';
import { RecentBlocksPanel } from '@/components/RecentBlocksPanel';
import { OverviewKeysTable } from '@/components/OverviewKeysTable';
import { CreditsPanel } from '@/components/CreditsPanel';
import { consoleApi, type AuditEvent, type AnalyticsResponse } from '@/lib/api';
import { humanizeAction } from '@/lib/audit-labels';

// ─── PeriodToggle (inline — no reuse elsewhere) ───────────────────────────────

type Period = '24h' | '7d' | '30d';
const PERIODS: Period[] = ['24h', '7d', '30d'];

interface PeriodToggleProps {
  value: Period;
  onChange: (p: Period) => void;
}

function PeriodToggle({ value, onChange }: Readonly<PeriodToggleProps>) {
  return (
    <div className="inline-flex rounded-lg border border-border overflow-hidden">
      {PERIODS.map((p) => (
        <button
          key={p}
          type="button"
          className={cn(
            'px-3 py-1.5 text-xs font-medium transition-colors',
            p === value
              ? 'bg-primary text-primary-foreground'
              : 'bg-background text-muted-foreground hover:text-foreground hover:bg-muted',
          )}
          onClick={() => onChange(p)}
          aria-pressed={p === value}
        >
          {p}
        </button>
      ))}
    </div>
  );
}

// ─── GatewayLatencyPanel (inline — only shown on Overview, no reuse) ──────────

interface GatewayLatencyPanelProps {
  latency: NonNullable<AnalyticsResponse['latency']>;
}

function GatewayLatencyPanel({ latency }: Readonly<GatewayLatencyPanelProps>) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <h2 className="text-sm font-semibold mb-3">Gateway latency</h2>
      <div className="space-y-2">
        {[
          { label: 'p50', value: latency.p50 },
          { label: 'p95', value: latency.p95 },
          { label: 'p99', value: latency.p99 },
        ].map(({ label, value }) => (
          <div key={label} className="flex items-center justify-between text-[13px]">
            <span className="text-[10px] uppercase tracking-[0.07em] text-muted-foreground font-medium">
              {label}
            </span>
            <span className="tabular-nums font-medium">{value}ms</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── OverviewPage ─────────────────────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- header + fallback chain + loading skeleton + health-line conditional with 4 top_signal branches + metric strip + recent blocks share period/balance/analytics/user closures; splitting fragments state propagation
export default function OverviewPage() {
  const [period, setPeriod] = useState<Period>('24h');

  const { user } = useAuth();
  const { data: analytics, error: analyticsError, isLoading: analyticsLoading } = useAnalytics(period);
  const { keys, error: keysError, isLoading: keysLoading } = useKeys();
  const { balance } = useBalance();

  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const routerLocation = useLocation();

  // Topup toast: moved here from the legacy dashboard page during redesign
  useEffect(() => {
    const topup = searchParams.get('topup');
    if (topup === 'success') {
      toast.success('Credits added', {
        description: 'Your balance has been updated.',
        duration: 5000,
      });
    }
    // Strip topup param regardless of value (success or cancel)
    if (topup !== null) {
      window.history.replaceState({}, '', routerLocation.pathname);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps -- intentionally runs only on mount; searchParams at mount time is all we need
  }, []);

  // Derived: active keys (not revoked)
  const activeKeys = useMemo(
    () => (keys ?? []).filter((k) => k.revoked_at === null),
    [keys],
  );
  const activeKeyCount = activeKeys.length;

  //  Fallback chain: github_login → email → 'Your' (renders 'Your console')
  const displayName = user?.github_login ?? user?.github_email ?? 'Your';

  // ── Recent activity panel state (Cloudflare account home pattern; fail-silent) ──
  const [recentEvents, setRecentEvents] = useState<AuditEvent[] | null>(null);
  const [eventsError, setEventsError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    consoleApi
      .listActivity({ period: '7d', limit: 5 }, { signal: controller.signal })
      .then((res) => setRecentEvents(res.events))
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setEventsError(true); // fail-silent: panel omits itself on error
      });
    return () => controller.abort();
  }, []);

  return (
    <div>
      {/* Page header — Cloudflare eyebrow + personalized h1 with fallback chain (Req 7) */}
      <div className="flex items-center justify-between mb-7">
        <div>
          <p className="text-[11px] uppercase tracking-[0.07em] text-muted-foreground font-medium">
            Overview
          </p>
          <h1 className="text-xl font-bold tracking-tight">
            {displayName === 'Your' ? 'Your console' : `${displayName}'s console`}
          </h1>
        </div>
        <div className="flex items-center gap-3">
          <PeriodToggle value={period} onChange={setPeriod} />
          <Button onClick={() => void navigate('/keys?create=true')}>+ New key</Button>
        </div>
      </div>

      {/* Loading state */}
      {(analyticsLoading || keysLoading) && (
        <div aria-busy="true" className="space-y-4">
          <Skeleton className="h-[76px] w-full rounded-xl" />
          <div className="grid grid-cols-[1fr_280px] gap-5">
            <div className="space-y-4">
              <Skeleton className="h-40 w-full rounded-xl" />
              <Skeleton className="h-48 w-full rounded-xl" />
              <Skeleton className="h-48 w-full rounded-xl" />
            </div>
            <div className="space-y-4">
              <Skeleton className="h-48 w-full rounded-xl" />
            </div>
          </div>
        </div>
      )}

      {/* Error state */}
      {!analyticsLoading && !keysLoading && (analyticsError ?? keysError) && (
        <div className="text-destructive text-sm">
          Failed to load overview — try refreshing.
        </div>
      )}

      {/* Health line + MetricStrip */}
      {/* — skeleton for health line while balance is fetching */}
      {balance === null && (
        <div
          className="h-5 w-72 bg-muted animate-pulse rounded-md mb-4"
          data-testid="health-line-skeleton"
        />
      )}

      {/* Health line: green ✓ (all_clear) or amber ⚠ (alarming) — rendered once balance loads */}
      {/* balance?.health?.all_clear — optional chain guards for backward compat (no health field) */}
      {balance !== null && balance?.health?.all_clear === true && (
        <div className="flex items-center gap-2 mb-4 text-sm text-green-700">
          <span aria-hidden="true">✓</span>
          <span>
            All clear. No blocks in the last 24h.
            {balance.health.near_cap_keys === 0 && balance.health.silent_keys === 0
              ? ` ${activeKeyCount} active keys. ${balance.health.balance_pct}% credits remaining.`
              : ''}
          </span>
        </div>
      )}

      {balance !== null && balance.health && !balance.health.all_clear && (() => {
        // Determine signal text and investigate href from top_signal
        let signalText = '';
        let investigateHref: string | null = null;

        switch (balance.health.top_signal) {
          case 'blocks':
            signalText = `${balance.health.block_count} blocks in the last 24h`;
            // outcome=BLOCKED is a synonym accepted by /trace/sessions backend MEDIUM 2
            investigateHref = '/trace?period=24h&outcome=BLOCKED';
            break;
          case 'near_cap':
            signalText = `${balance.health.near_cap_keys} key${balance.health.near_cap_keys === 1 ? '' : 's'} near spend cap`;
            // health object doesn't carry specific key_id; extending it is a follow-up
            investigateHref = '/trace?period=24h';
            break;
          case 'low_credits':
            signalText = `Only ${balance.health.balance_pct}% credits remaining`;
            investigateHref = '/keys';
            break;
          case 'silent_key':
            signalText = `${balance.health.silent_keys} active key${balance.health.silent_keys === 1 ? '' : 's'} with no recent traffic`;
            investigateHref = null; // no link for silent_key
            break;
          default:
            signalText = 'Account requires attention';
            investigateHref = null;
        }

        return (
          <div className="flex items-center gap-2 mb-4 text-sm text-amber-700">
            <span aria-hidden="true">⚠</span>
            <span>{signalText}</span>
            {investigateHref && (
              <NavLink
                to={investigateHref}
                className="text-primary hover:underline ml-1"
              >
                Investigate →
              </NavLink>
            )}
          </div>
        );
      })()}

      {/* MetricStrip: always renders with isLoading prop (skeleton) */}
      {/* When analyticsLoading is true, MetricStrip shows skeleton cells instead of data */}
      <MetricStrip
        analytics={analytics}
        priorRequests={analytics?.prior_requests}
        isLoading={analyticsLoading || analytics === null}
        activeKeyCount={activeKeyCount}
        activeKeys={activeKeys}
      />

      {/* Content — rendered once both analytics and keys are available */}
      {analytics && keys && (
        <div className="grid grid-cols-[1fr_280px] gap-5 mt-5 items-start">
          <OverviewKeysTable keys={activeKeys} />
          <CreditsPanel balance={balance} velocity={analytics.credit_velocity} />
          {/* RecentBlocksPanel receives currentPeriod for filter-aware deep links */}
          <RecentBlocksPanel events={analytics.recent_events} currentPeriod={period} />
          <div className="space-y-5">
            {analytics.latency !== null && (
              <GatewayLatencyPanel latency={analytics.latency} />
            )}
            <BlocksByCategoryPanel categories={analytics.blocks_by_category} />
            {/* Recent activity panel — Cloudflare account home glance pattern; fail-silent on error */}
            {!eventsError && (
              <div className="rounded-xl border border-border bg-card p-4">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-sm font-semibold">Recent activity</h2>
                  <NavLink
                    to="/settings/activity"
                    className="text-xs text-primary hover:underline"
                  >
                    View all →
                  </NavLink>
                </div>
                {recentEvents === null ? (
                  <>
                    <Skeleton className="h-4 w-full rounded mb-2" />
                    <Skeleton className="h-4 w-full rounded mb-2" />
                    <Skeleton className="h-4 w-full rounded mb-2" />
                  </>
                ) : recentEvents.length === 0 ? (
                  <p className="text-sm text-muted-foreground text-center py-4">No recent activity</p>
                ) : (
                  <ul className="space-y-2">
                    {recentEvents.map((e) => (
                      <li key={e.id} className="text-sm flex items-center justify-between gap-2">
                        <span>{e.actor.github_login} {humanizeAction(e)}</span>
                        <span className="text-xs text-muted-foreground whitespace-nowrap">{timeAgo(e.created_at)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
