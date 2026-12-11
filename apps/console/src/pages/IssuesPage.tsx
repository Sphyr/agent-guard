import { useState, useEffect, useCallback } from 'react';
import { useSearchParams } from 'react-router';
import { ExternalLink } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, Tooltip as RechartsTooltip, ResponsiveContainer } from 'recharts';
import { toast } from 'sonner';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Popover, PopoverTrigger, PopoverContent } from '@/components/ui/popover';
import { consoleApi, SessionExpiredError, type ErrorIssue } from '@/lib/api';
import { cn, timeAgo } from '@/lib/utils';

// ─── Status visual helpers ──────────────────────────────────────────────────

type IssueStatus = 'open' | 'ignored' | 'resolved';

const STATUS_DOT: Record<IssueStatus, string> = {
  open: 'bg-destructive',
  ignored: 'bg-muted-foreground',
  resolved: 'bg-green-500',
};

function StatusDot({ status }: Readonly<{ status: IssueStatus }>) {
  return <span className={cn('inline-block w-2 h-2 rounded-full flex-shrink-0', STATUS_DOT[status])} />;
}

function StatusBadge({ status }: Readonly<{ status: IssueStatus }>) {
  if (status === 'resolved') {
    return (
      <Badge variant="outline" className="text-green-700 border-green-200 bg-green-50">
        resolved
      </Badge>
    );
  }
  return <Badge variant={status === 'open' ? 'destructive' : 'secondary'}>{status}</Badge>;
}

// ─── Frequency rate helpers ─────────────────────────────────────────────────

/** Errors-per-hour rate; min 1-hour denominator avoids div-by-zero on new issues. */
function ratePerHour(count: number, firstSeen: number, lastSeen: number): number {
  return count / Math.max((lastSeen - firstSeen) / 3_600_000, 1);
}

function durationLabel(firstSeen: number, lastSeen: number): string {
  const hours = Math.max((lastSeen - firstSeen) / 3_600_000, 1);
  if (hours < 48) return `${Math.round(hours)}h`;
  return `${Math.round(hours / 24)}d`;
}

// ─── FrequencyBar — single-bar recharts rate indicator ──────────────────────

function FrequencyBar({
  count,
  firstSeen,
  lastSeen,
}: Readonly<{ count: number; firstSeen: number; lastSeen: number }>) {
  const rate = ratePerHour(count, firstSeen, lastSeen);
  const data = [{ label: 'rate', value: rate }];
  return (
    <div role="img" aria-label={`Frequency: ~${rate.toFixed(1)} errors/hr`} className="h-full w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 2, right: 0, bottom: 2, left: 0 }}>
          <XAxis hide />
          <YAxis hide />
          <RechartsTooltip formatter={(v) => `~${Number(v ?? 0).toFixed(1)} errors/hr`} cursor={false} />
          <Bar dataKey="value" fill="hsl(var(--primary))" radius={[2, 2, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

// ─── KebabMenu — status-dependent triage actions (Radix Popover) ────────────

const NEXT_ACTIONS: Record<IssueStatus, Array<{ label: string; status: IssueStatus }>> = {
  open: [
    { label: 'Resolve', status: 'resolved' },
    { label: 'Ignore', status: 'ignored' },
  ],
  ignored: [
    { label: 'Resolve', status: 'resolved' },
    { label: 'Reopen', status: 'open' },
  ],
  resolved: [
    { label: 'Reopen', status: 'open' },
    { label: 'Ignore', status: 'ignored' },
  ],
};

function KebabMenu({
  issue,
  onStatusChange,
}: Readonly<{ issue: ErrorIssue; onStatusChange: (fp: string, status: IssueStatus) => void }>) {
  const [open, setOpen] = useState(false);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={`Actions for ${issue.error_code}`}
          className="text-muted-foreground hover:text-foreground leading-none px-1"
          onClick={(e) => e.stopPropagation()}
        >
          ⋮
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-36 p-1">
        {NEXT_ACTIONS[issue.status].map((action) => (
          <button
            key={action.label}
            type="button"
            className="w-full text-left px-2 py-1.5 text-[13px] rounded hover:bg-muted"
            onClick={(e) => {
              e.stopPropagation();
              setOpen(false);
              onStatusChange(issue.fingerprint, action.status);
            }}
          >
            {action.label}
          </button>
        ))}
      </PopoverContent>
    </Popover>
  );
}

// ─── IssueRow — dense 6-column grid ─────────────────────────────────────────

const ROW_GRID = 'grid grid-cols-[1fr_80px_100px_120px_140px_40px] gap-2 px-3';

function IssueRow({
  row,
  isSelected,
  onClick,
  onStatusChange,
}: Readonly<{
  row: ErrorIssue;
  isSelected: boolean;
  onClick: () => void;
  onStatusChange: (fp: string, status: IssueStatus) => void;
}>) {
  return (
    <div
      data-testid={`issue-row-${row.fingerprint}`}
      className={cn(
        ROW_GRID,
        'py-3 border-b border-border items-center text-[13px] cursor-pointer hover:bg-[#fafafa]',
        isSelected && 'bg-[var(--primary)]/5 border-l-[3px] border-l-primary',
      )}
      onClick={onClick}
    >
      {/* Col 1: status dot + error_code (mono) + normalized_route (muted) */}
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <StatusDot status={row.status} />
          <span className="font-mono font-semibold text-[13px] truncate">{row.error_code}</span>
        </div>
        <p className="text-xs text-muted-foreground ml-4 truncate">{row.normalized_route}</p>
      </div>

      {/* Col 2: count */}
      <div className="text-right tabular-nums text-muted-foreground">{row.count.toLocaleString()}</div>

      {/* Col 3: worker badge */}
      <div>
        <Badge variant="outline">{row.worker}</Badge>
      </div>

      {/* Col 4: last seen */}
      <div className="text-muted-foreground">{timeAgo(row.last_seen)}</div>

      {/* Col 5: frequency bar */}
      <div className="h-[40px]">
        <FrequencyBar count={row.count} firstSeen={row.first_seen} lastSeen={row.last_seen} />
      </div>

      {/* Col 6: kebab */}
      <div className="flex justify-end">
        <KebabMenu issue={row} onStatusChange={onStatusChange} />
      </div>
    </div>
  );
}

// ─── IssueDrawer — 348px slide-in detail ────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- 5-section drawer (header, frequency bar, route/worker/fingerprint, timeline, observability) plus the status-dependent footer share the issue + actionError closure; splitting fragments the sticky-footer status branching and the in-flight disable lifecycle
function IssueDrawer({
  issue,
  onClose,
  onStatusChange,
  actionError,
  actionInFlight,
}: Readonly<{
  issue: ErrorIssue;
  onClose: () => void;
  onStatusChange: (fp: string, status: IssueStatus) => void;
  actionError: string | null;
  actionInFlight: boolean;
}>) {
  const rate = ratePerHour(issue.count, issue.first_seen, issue.last_seen);
  return (
    <div className="h-full bg-card border-l border-border flex flex-col" style={{ width: '348px' }}>
      {/* Section 1 — Header */}
      <div className="p-4 flex-shrink-0">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <StatusDot status={issue.status} />
            <span className="font-mono text-[13px] font-semibold text-primary truncate">{issue.error_code}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="text-muted-foreground hover:text-foreground flex-shrink-0 text-lg leading-none"
          >
            ✕
          </button>
        </div>
        <p className="text-xs text-muted-foreground mt-1 ml-4">
          {issue.worker} · {issue.count.toLocaleString()} occurrences · First seen {timeAgo(issue.first_seen)}
        </p>
        <div className="mt-2 ml-4">
          <StatusBadge status={issue.status} />
        </div>
      </div>

      {/* Section 2 — Frequency bar (larger) */}
      <div className="h-[60px] px-4 py-2 flex-shrink-0">
        <FrequencyBar count={issue.count} firstSeen={issue.first_seen} lastSeen={issue.last_seen} />
        <p className="text-[10px] text-muted-foreground text-right mt-1">
          ~{rate.toFixed(1)} errors/hr over {durationLabel(issue.first_seen, issue.last_seen)}
        </p>
      </div>

      {/* Scrollable body */}
      <div className="flex-1 overflow-y-auto">
        {/* Section 3 — Route + Worker + Fingerprint */}
        <div className="px-4 py-4 border-t border-border space-y-3">
          <div>
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-1">Route</p>
            <p className="text-[13px] font-mono truncate">{issue.normalized_route}</p>
          </div>
          <div>
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-1">Worker</p>
            <Badge variant="outline">{issue.worker}</Badge>
          </div>
          <div>
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-1">Fingerprint</p>
            <p className="text-xs font-mono text-muted-foreground break-all">{issue.fingerprint}</p>
          </div>
        </div>

        {/* Section 4 — Timeline */}
        <div className="px-4 py-4 border-t border-border space-y-2">
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">Timeline</p>
          <div className="flex justify-between text-[13px]">
            <span className="text-muted-foreground">First seen</span>
            <span>{new Date(issue.first_seen).toLocaleString()}</span>
          </div>
          <div className="flex justify-between text-[13px]">
            <span className="text-muted-foreground">Last seen</span>
            <span>{new Date(issue.last_seen).toLocaleString()}</span>
          </div>
          <div className="flex justify-between text-[13px]">
            <span className="text-muted-foreground">Total occurrences</span>
            <span className="tabular-nums font-semibold">{issue.count.toLocaleString()}</span>
          </div>
        </div>

        {/* Section 5 — Observability link */}
        <div className="px-4 py-4 border-t border-border">
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-2">Sample request</p>
          {issue.sample_request_id ? (
            <>
              <a
                href={`https://dash.cloudflare.com/workers/observability?request_id=${issue.sample_request_id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 text-[13px] text-primary hover:underline"
              >
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
                View in Workers Observability
              </a>
              <p className="text-xs text-muted-foreground mt-1">
                Request ID: <span className="font-mono">{issue.sample_request_id}</span>
              </p>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">No sample request ID available.</p>
          )}
        </div>
      </div>

      {/* Footer — status-dependent actions */}
      <div className="p-4 border-t border-border flex-shrink-0 space-y-2">
        {issue.status === 'open' && (
          <>
            <Button
              className="w-full"
              variant="default"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'resolved')}
            >
              Mark as resolved
            </Button>
            <Button
              className="w-full"
              variant="outline"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'ignored')}
            >
              Ignore
            </Button>
          </>
        )}
        {issue.status === 'ignored' && (
          <>
            <Button
              className="w-full"
              variant="default"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'resolved')}
            >
              Mark as resolved
            </Button>
            <Button
              className="w-full"
              variant="outline"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'open')}
            >
              Reopen
            </Button>
          </>
        )}
        {issue.status === 'resolved' && (
          <>
            <Button
              className="w-full"
              variant="outline"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'open')}
            >
              Reopen
            </Button>
            <Button
              className="w-full"
              variant="outline"
              disabled={actionInFlight}
              onClick={() => onStatusChange(issue.fingerprint, 'ignored')}
            >
              Ignore
            </Button>
          </>
        )}
        {actionError && <p className="text-xs text-destructive">{actionError}</p>}
      </div>
    </div>
  );
}

// ─── Sort + status filter controls ──────────────────────────────────────────

// Status chips are single-select. 'all' is an explicit sentinel value (sent as
// ?status=all) that the route maps to a show-all query — NOT the absence of the
// param. Absence of the param means "Open" (the default active view on load),
// Sending an explicit ?status=all honors line 386's
// "show all" intent while keeping the Open-default trivial.
const STATUS_CHIPS: Array<{ label: string; value: string }> = [
  { label: 'All', value: 'all' },
  { label: 'Open', value: 'open' },
  { label: 'Ignored', value: 'ignored' },
  { label: 'Resolved', value: 'resolved' },
];

// ─── IssuesPage ─────────────────────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- URL sync (sort/status/fp), list+drawer state, fetch+abort, optimistic status mutation, and the deep-link drawer-on-mount effect share the issues + selected closure; splitting fragments the abort lifecycle and the optimistic-update rollback path
export default function IssuesPage() {
  const [searchParams, setSearchParams] = useSearchParams();

  // ─── URL-driven state ───────────────────────────────────────────────────
  const sort: 'frequency' | 'recency' = searchParams.get('sort') === 'recency' ? 'recency' : 'frequency';
  // status: single value. Absent → 'open' (the default active view on load,
  // 'all' is an explicit sentinel sent as ?status=all that
  // the route maps to a show-all query — it is NOT the
  // absence of the param. The three explicit statuses filter to exactly that one.
  const statusParam = searchParams.get('status');
  const activeStatus = statusParam ?? 'open';
  const fp = searchParams.get('fp');

  const setSort = useCallback(
    (s: 'frequency' | 'recency') => {
      const next = new URLSearchParams(searchParams);
      next.set('sort', s);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const setStatus = useCallback(
    (value: string) => {
      const next = new URLSearchParams(searchParams);
      next.set('status', value);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const setFp = useCallback(
    (value: string | null) => {
      const next = new URLSearchParams(searchParams);
      if (value === null) next.delete('fp');
      else next.set('fp', value);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  // ─── List state ─────────────────────────────────────────────────────────
  const [issues, setIssues] = useState<ErrorIssue[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // ─── Status-action state ────────────────────────────────────────────────
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionInFlight, setActionInFlight] = useState(false);

  // ─── Fetch effect — re-runs on sort/status change ────────────────────────
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setLoadError(null);
    consoleApi
      .listErrorIssues({ status: activeStatus, sort }, { signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted) return;
        setIssues(res.issues);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        setLoadError('Failed to load issues — try refreshing.');
        setLoading(false);
      });
    return () => controller.abort();
  }, [activeStatus, sort]);

  // ─── Optimistic status mutation ──────────────────────────────────────────
  const handleStatusChange = useCallback(
    (fingerprint: string, status: IssueStatus) => {
      setActionError(null);
      setActionInFlight(true);
      const prev = issues;
      // Optimistic local update.
      setIssues((list) => list.map((i) => (i.fingerprint === fingerprint ? { ...i, status } : i)));
      consoleApi
        .updateErrorIssueStatus(fingerprint, status)
        .then(() => {
          toast(`Issue marked as ${status}.`);
          setActionInFlight(false);
        })
        .catch(() => {
          setIssues(prev); // rollback
          setActionError('Failed to update status — try again.');
          setActionInFlight(false);
        });
    },
    [issues],
  );

  // ─── Selected issue (drawer) ──────────────────────────────────────────────
  const selectedIssue = fp ? (issues.find((i) => i.fingerprint === fp) ?? null) : null;

  return (
    <div>
      {/* Page header */}
      <div className="flex items-center justify-between mb-7">
        <h1 className="text-xl font-semibold tracking-tight">Issues</h1>
      </div>

      {/* Sort + status filter bar */}
      <div className="flex flex-wrap items-center gap-2 py-3 border-b border-border">
        {/* Sort segmented control */}
        <div className="inline-flex rounded-lg border border-border overflow-hidden">
          <button
            type="button"
            aria-pressed={sort === 'frequency'}
            onClick={() => setSort('frequency')}
            className={cn(
              'px-3 py-1 text-[13px]',
              sort === 'frequency' ? 'bg-primary text-primary-foreground' : 'hover:bg-muted',
            )}
          >
            Frequency
          </button>
          <button
            type="button"
            aria-pressed={sort === 'recency'}
            onClick={() => setSort('recency')}
            className={cn(
              'px-3 py-1 text-[13px]',
              sort === 'recency' ? 'bg-primary text-primary-foreground' : 'hover:bg-muted',
            )}
          >
            Recency
          </button>
        </div>

        {/* Status filter chips — single-select */}
        <div className="flex items-center gap-1">
          {STATUS_CHIPS.map((chip) => {
            // activeStatus resolves an absent param to 'open', so the Open chip is
            // active on initial load. 'all' is only active when
            // the param is explicitly ?status=all.
            const isActive = activeStatus === chip.value;
            return (
              <button
                key={chip.label}
                type="button"
                aria-pressed={isActive}
                onClick={() => setStatus(chip.value)}
                className={cn(
                  'px-2 py-0.5 rounded-full text-xs font-medium border',
                  isActive
                    ? 'bg-primary text-primary-foreground border-primary'
                    : 'bg-muted text-muted-foreground border-border hover:text-foreground',
                )}
              >
                {chip.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* List + drawer side-by-side */}
      <div className="flex gap-0">
        <div className="flex-1 min-w-0">
          {/* Column headers */}
          <div className="grid grid-cols-[1fr_80px_100px_120px_140px_40px] gap-2 px-3 py-2 text-[10px] uppercase tracking-wider text-muted-foreground border-b border-border">
            <span>Error</span>
            <span className="text-right">Count</span>
            <span>Worker</span>
            <span>Last seen</span>
            <span>Frequency</span>
            <span />
          </div>

          {loading && (
            <div className="space-y-2 pt-2">
              {[...Array(3)].map((_, i) => (
                <div key={i} className="h-14 rounded bg-muted animate-pulse" />
              ))}
            </div>
          )}

          {loadError && <div className="text-destructive text-sm px-3 py-8">{loadError}</div>}

          {!loading && !loadError && issues.length === 0 && (
            <div className="px-3 py-8 text-center text-sm text-muted-foreground">
              {statusParam && statusParam !== 'all' ? (
                <>No {statusParam} issues. Try removing the filter.</>
              ) : (
                <>
                  <p className="font-medium text-foreground">No issues found</p>
                  <p className="mt-1">Unhandled exceptions on both workers will appear here when they occur.</p>
                </>
              )}
            </div>
          )}

          {!loading &&
            !loadError &&
            issues.map((issue) => (
              <IssueRow
                key={issue.fingerprint}
                row={issue}
                isSelected={selectedIssue?.fingerprint === issue.fingerprint}
                onClick={() => setFp(selectedIssue?.fingerprint === issue.fingerprint ? null : issue.fingerprint)}
                onStatusChange={handleStatusChange}
              />
            ))}
        </div>

        {/* Drawer */}
        <div
          style={{
            width: selectedIssue ? '348px' : '0',
            transition: 'width 0.25s ease',
            overflow: 'hidden',
            flexShrink: 0,
          }}
        >
          {selectedIssue && (
            <IssueDrawer
              key={selectedIssue.fingerprint}
              issue={selectedIssue}
              onClose={() => setFp(null)}
              onStatusChange={handleStatusChange}
              actionError={actionError}
              actionInFlight={actionInFlight}
            />
          )}
        </div>
      </div>
    </div>
  );
}
