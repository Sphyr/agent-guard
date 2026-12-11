import React from 'react';
import { cn } from '@/lib/utils';
import { Skeleton } from '@/components/ui/skeleton';
import type { AnalyticsResponse, ConsoleKey } from '@/lib/api';

interface MetricStripProps {
  analytics: AnalyticsResponse | null;
  activeKeyCount: number;
  activeKeys: ConsoleKey[];
  priorRequests?: { total_passed: number; total_blocked: number };
  isLoading?: boolean; // REVIEWS LOW 9 — show skeleton cells while data is fetching
}

interface MetricCellProps {
  label: string;
  value: string;
  subtitle?: React.ReactNode | undefined;
  valueClassName?: string;
}

function MetricCell({ label, value, subtitle, valueClassName }: Readonly<MetricCellProps>) {
  return (
    <div data-testid="metric-cell" className="flex-1 px-4 py-3 flex flex-col gap-0.5">
      <span className="text-[10px] uppercase tracking-[0.07em] text-muted-foreground font-medium">
        {label}
      </span>
      <span className={cn('text-[19px] font-semibold tabular-nums leading-tight', valueClassName)}>
        {value}
      </span>
      <span className="text-[11px] text-muted-foreground leading-tight min-h-[1em]">
        {subtitle ?? ' '}
      </span>
    </div>
  );
}

// REVIEWS LOW 9 — skeleton cell rendered in place of each MetricCell while data is loading;
// labels are shown as static text so the layout is stable; value + subtitle areas become skeletons
function MetricCellSkeleton({ label }: Readonly<{ label: string }>) {
  return (
    <div
      data-testid="metric-cell-skeleton"
      className="flex-1 px-4 py-3 flex flex-col gap-0.5"
    >
      <span className="text-[10px] uppercase tracking-[0.07em] text-muted-foreground font-medium">
        {label}
      </span>
      <Skeleton className="h-[28px] w-16 mt-0.5" />
      <Skeleton className="h-[14px] w-12 mt-0.5" />
    </div>
  );
}

// eslint-disable-next-line max-lines-per-function -- loading skeleton branch + five conditional cells with latency-omission logic + delta computations for requests and blocked; ordering invariant between cells defines the layout contract
export function MetricStrip({
  analytics,
  activeKeyCount,
  activeKeys,
  priorRequests,
  isLoading = false,
}: Readonly<MetricStripProps>) {
  // REVIEWS LOW 9 — skeleton variant: render placeholder cells while data is fetching
  if (isLoading || analytics === null) {
    return (
      <div className="rounded-xl border border-border bg-card overflow-hidden flex divide-x divide-border">
        <MetricCellSkeleton label="REQUESTS" />
        <MetricCellSkeleton label="BLOCKED" />
        <MetricCellSkeleton label="CREDITS" />
        <MetricCellSkeleton label="GATEWAY P50" />
        <MetricCellSkeleton label="ACTIVE KEYS" />
      </div>
    );
  }

  const totalRequests = analytics.requests.total_passed + analytics.requests.total_blocked;
  const totalBlocked = analytics.requests.total_blocked;
  const creditsUsed = analytics.credit_velocity.by_day.reduce(
    (sum, d) => sum + d.credits_used,
    0,
  );
  const avgPerDay = analytics.credit_velocity.avg_per_day;

  const keysWithBlocks = activeKeys.filter((k) => k.blocked_24h > 0).length;

  // Trend deltas — only computed when priorRequests is provided
  const reqDelta = priorRequests
    ? totalRequests - (priorRequests.total_passed + priorRequests.total_blocked)
    : null;
  const blockDelta = priorRequests ? totalBlocked - priorRequests.total_blocked : null;

  // Requests subtitle: neutral muted text (no semantic color trend delta table)
  const reqSubtitle =
    reqDelta === null || reqDelta === 0
      ? undefined
      : reqDelta > 0
        ? `↗ +${reqDelta.toLocaleString()}`
        : `↘ ${Math.abs(reqDelta).toLocaleString()}`;

  // Blocked subtitle: semantic-color span — red when more blocks (worse), green when fewer (better)
  const blockedSubtitle: React.ReactNode | undefined =
    blockDelta === null || blockDelta === 0
      ? undefined
      : blockDelta > 0
        ? (
            <span className="text-red-600">↗ +{blockDelta.toLocaleString()}</span>
          )
        : (
            <span className="text-green-600">↘ {Math.abs(blockDelta).toLocaleString()} fewer</span>
          );

  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden flex divide-x divide-border">
      <MetricCell
        label="Requests"
        value={totalRequests.toLocaleString()}
        subtitle={reqSubtitle}
      />
      <MetricCell
        label="Blocked"
        value={totalBlocked.toLocaleString()}
        valueClassName={totalBlocked > 0 ? 'text-red-600' : undefined}
        subtitle={blockedSubtitle}
      />
      <MetricCell
        label="Credits used"
        value={creditsUsed.toLocaleString()}
        subtitle={`avg ${avgPerDay.toLocaleString()}/day`}
      />
      {analytics.latency !== null && (
        <MetricCell
          label="Gateway p50"
          value={`${analytics.latency.p50}ms`}
          subtitle={`p95 ${analytics.latency.p95}ms · p99 ${analytics.latency.p99}ms`}
        />
      )}
      <MetricCell
        label="Active keys"
        value={String(activeKeyCount)}
        subtitle={
          keysWithBlocks > 0
            ? `${keysWithBlocks} with blocks`
            : undefined
        }
      />
    </div>
  );
}
