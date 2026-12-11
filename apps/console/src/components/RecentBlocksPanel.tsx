import { NavLink } from 'react-router';
import { cn, timeAgo } from '@/lib/utils';
import type { RecentEvent } from '@/lib/api';
import { CopyButton } from '@/components/CopyButton';

interface RecentBlocksPanelProps {
  events: RecentEvent[];
  // outcome=BLOCKED is a synonym accepted by /trace/sessions backend — expands
  // to 6 non-ALLOWED codes MEDIUM 2; keeps URL short.
  currentPeriod: string;
}

// Inline risk score color — mirrors TraceSessionsTable.tsx logic at a smaller size
function riskScoreClass(score: number): string {
  if (score <= 30) return 'text-green-600';
  if (score <= 70) return 'text-amber-600';
  return 'text-red-600';
}

// Inline outcome badge — duplicated from TraceSessionsTable at a smaller rendering size
// (no reuse across different size variants is intentional per spec)
function outcomePill(outcome: string) {
  if (outcome === 'BLOCKED') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-red-100 text-red-700 border border-red-200">
        BLOCKED
      </span>
    );
  }
  if (outcome === 'DRY_RUN_BLOCKED') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-100 text-amber-700 border border-amber-200">
        DRY_RUN
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-muted text-muted-foreground border border-border">
      {outcome}
    </span>
  );
}

// eslint-disable-next-line max-lines-per-function -- event row renders 8 inline elements with distinct style rules + session-hash deep-link fallback + copy button; splitting would fragment an atomic visual unit
function EventRow({
  event,
  isLast,
  currentPeriod,
}: Readonly<{ event: RecentEvent; isLast: boolean; currentPeriod: string }>) {
  // Per-row Investigate link: includes session_hash when non-null
  const investigateHref = event.session_hash
    ? `/trace?period=${encodeURIComponent(currentPeriod)}&outcome=BLOCKED&key=${encodeURIComponent(event.key_id)}&session=${encodeURIComponent(event.session_hash)}`
    : `/trace?period=${encodeURIComponent(currentPeriod)}&key=${encodeURIComponent(event.key_id)}`;

  return (
    <div
      className={cn(
        'flex items-center gap-3 px-4 py-2.5 text-[13px]',
        !isLast && 'border-b border-border',
      )}
    >
      {outcomePill(event.outcome)}
      <span className="font-mono text-primary text-xs shrink-0">{event.key_name}</span>
      <span className="font-mono text-xs shrink-0">{event.method}</span>
      <span className="text-xs text-muted-foreground shrink-0">{event.category}</span>
      <span className={cn('text-xs tabular-nums shrink-0', riskScoreClass(event.risk_score))}>
        {event.risk_score}
      </span>
      <span className="flex-1 text-xs text-muted-foreground truncate">
        {event.rationale ?? '(no rationale)'}
      </span>
      {event.rationale !== null && <CopyButton text={event.rationale} />}
      <span className="text-xs text-muted-foreground tabular-nums shrink-0">
        {timeAgo(event.created_at)}
      </span>
      <NavLink
        to={investigateHref}
        className="text-xs text-primary hover:underline ml-auto shrink-0"
      >
        Investigate →
      </NavLink>
    </div>
  );
}

export function RecentBlocksPanel({ events, currentPeriod }: Readonly<RecentBlocksPanelProps>) {
  // outcome=BLOCKED is a synonym accepted by /trace/sessions backend
  // expands to 6 non-ALLOWED codes MEDIUM 2; keeps URL short
  const traceHref = `/trace?period=${encodeURIComponent(currentPeriod)}&outcome=BLOCKED`;

  const visibleEvents = events.slice(0, 20);

  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-border">
        <h2 className="text-sm font-semibold">Recent blocked events</h2>
        <NavLink to={traceHref} className="text-xs text-primary hover:underline">
          View all in Trace &rarr;
        </NavLink>
      </div>
      {visibleEvents.length === 0 ? (
        <div className="text-sm text-muted-foreground py-4 text-center">
          No blocked events in this period.
        </div>
      ) : (
        visibleEvents.map((event, i) => (
          <EventRow
            key={`${event.key_id}-${event.created_at}-${event.outcome}-${i}`}
            event={event}
            isLast={i === visibleEvents.length - 1}
            currentPeriod={currentPeriod}
          />
        ))
      )}
    </div>
  );
}
