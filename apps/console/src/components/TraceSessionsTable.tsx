import { useState, useEffect } from 'react';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import { Skeleton } from '@/components/ui/skeleton';
import { Badge } from '@/components/ui/badge';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { ShieldAlert, Shield } from 'lucide-react';
import { NavLink } from 'react-router';
import { cn, timeAgo, formatDuration } from '@/lib/utils';
import { consoleApi, type TraceSession, type TraceRequest } from '@/lib/api';
import { CopyButton } from '@/components/CopyButton';

// ─── Helper: risk score → Tailwind class ─────────────────────────

function riskScoreClass(score: number): string {
  if (score <= 30) return 'text-green-600';
  if (score <= 70) return 'text-amber-600';
  return 'text-red-600';
}

// ─── Helper: outcome → Badge element ──────────────────────────────

function outcomeBadge(outcome: string) {
  if (outcome === 'BLOCKED') return <Badge variant="destructive">BLOCKED</Badge>;
  if (outcome === 'DRY_RUN_BLOCKED')
    return (
      <Badge variant="outline" className="text-amber-600 border-amber-400">
        DRY_RUN_BLOCKED
      </Badge>
    );
  if (outcome === 'ALLOWED') return <Badge variant="secondary">ALLOWED</Badge>;
  return (
    <Badge variant="outline" className="text-amber-600">
      {outcome}
    </Badge>
  );
}

// ─── Helper: format request timestamp as HH:MM:SS ──────

function formatRequestTime(ms: number): string {
  return new Date(ms).toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

// ─── Helper: placeholder for no-plaintext destination ─────────────

function renderDestinationPlaceholder(privacyMode: boolean) {
  if (privacyMode) {
    return (
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="text-muted-foreground text-xs cursor-default" tabIndex={0}>
              Privacy mode
            </span>
          </TooltipTrigger>
          <TooltipContent>
            Privacy mode is on — destinations are not retained (not recorded for new requests). Manage in Settings → Privacy.
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    );
  }
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="text-muted-foreground text-xs cursor-default" tabIndex={0}>
            Not retained
          </span>
        </TooltipTrigger>
        <TooltipContent>
          Destination not available. This can happen when: the request predates destination visibility, the record was purged after 36 days, or it was recorded while privacy mode was on.
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// ─── Helper: amber-masked segment rendering ────────────────────────────
// Split pattern uses a capturing group so captured segments are included in result array.
// Non-global REDACTED_TEST_RE used for .test() to avoid lastIndex statefulness.
const REDACTED_SPLIT_RE = /(\[REDACTED\s*·[^\]]+\])/g;
const REDACTED_TEST_RE = /^\[REDACTED\s*·[^\]]+\]$/;

function renderWithAmberMasking(text: string) {
  const parts = text.split(REDACTED_SPLIT_RE);
  return parts.map((part, i) =>
    REDACTED_TEST_RE.test(part) ? (
      <span key={i} className="bg-amber-50 text-amber-800 px-0.5 rounded-sm font-mono text-xs">
        {part}
      </span>
    ) : (
      <span key={i} className="font-mono text-xs">{part}</span>
    ),
  );
}

// ─── Helper: per-request destination string ───────────────────────────

function renderRequestDestination(
  destHost: string | null | undefined,
  destPath: string | null | undefined,
  privacyMode: boolean,
) {
  const hasHost = destHost != null && destHost !== '';
  const hasPath = destPath != null && destPath !== '';

  if (!hasHost && !hasPath) {
    return renderDestinationPlaceholder(privacyMode);
  }

  let combined: string;
  if (hasHost && hasPath) {
    combined = `${destHost}${destPath}`;
  } else if (hasHost) {
    combined = destHost!;
  } else {
    combined = destPath!;
  }

  const visible = combined.length > 60 ? combined.slice(0, 60) + '…' : combined;
  const needsTruncTooltip = combined.length > 60;

  const content = renderWithAmberMasking(visible);

  if (needsTruncTooltip) {
    return (
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="cursor-default" tabIndex={0}>{content}</span>
          </TooltipTrigger>
          <TooltipContent className="max-w-xs break-all">{combined}</TooltipContent>
        </Tooltip>
      </TooltipProvider>
    );
  }

  return <span>{content}</span>;
}

// ─── Props types ─────────────────────────────────────────────────────────────

interface TraceSessionsTableProps {
  keyId: string;
  sessions: TraceSession[] | null;
  error: string | null;
  isLoading: boolean;
  /** Optional set of sess_token_hash values to expand on initial render */
  initiallyExpanded?: Set<string>;
  /** Account-level privacy mode — drives placeholder label selection */
  privacyMode?: boolean;
}

interface TraceSessionRowProps {
  keyId: string;
  row: TraceSession;
  expanded: boolean;
  onExpand: () => void;
  privacyMode: boolean;
}

// ─── TraceSessionRow (per: inline, not exported) ────────────────────────

// eslint-disable-next-line max-lines-per-function -- ordering invariants between summary row, expand state, lazy fetch, detail render, and destination helpers; splitting would break the AbortController cleanup closure
function TraceSessionRow({ keyId, row, expanded, onExpand, privacyMode }: Readonly<TraceSessionRowProps>) {
  const [detailData, setDetailData] = useState<TraceRequest[] | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  useEffect(() => {
    if (!expanded || detailData) return;
    setDetailError(null);
    const controller = new AbortController();
    // Use cross-key getSessionDetail when keyId is empty (new TracePage), otherwise per-key endpoint
    const fetchPromise = keyId
      ? consoleApi.getTraceSessionDetail(keyId, row.sess_token_hash, { signal: controller.signal })
      : consoleApi.getSessionDetail(row.sess_token_hash, { signal: controller.signal });
    fetchPromise
      .then((res) => setDetailData(res.requests))
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setDetailError('Failed to load request details — try refreshing.');
      });
    return () => controller.abort();
  }, [expanded, detailData, keyId, row.sess_token_hash]);

  return (
    <>
      <TableRow
        data-testid={`trace-session-row-${row.sess_token_hash}`}
        className="cursor-pointer hover:bg-muted/50"
        onClick={() => onExpand()}
        tabIndex={0}
        aria-expanded={expanded}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onExpand();
          }
        }}
      >
        <TableCell className="w-8 px-2 text-muted-foreground">
          <span className="text-xs">{expanded ? '▼' : '▶'}</span>
        </TableCell>
        <TableCell className="text-[13px]">
          <div className="flex items-center gap-1">
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="font-mono text-xs cursor-default">
                    {row.sess_token_hash.slice(0, 8)}…
                  </span>
                </TooltipTrigger>
                <TooltipContent>{row.sess_token_hash}</TooltipContent>
              </Tooltip>
            </TooltipProvider>
            <CopyButton text={row.sess_token_hash} aria-label="Copy session ID" />
          </div>
        </TableCell>
        <TableCell className="text-[13px]">
          {row.agent_id ? (
            <div className="flex items-center gap-1">
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="font-mono text-xs cursor-default">
                      {row.agent_id.slice(0, 8)}…
                    </span>
                  </TooltipTrigger>
                  <TooltipContent>{row.agent_id}</TooltipContent>
                </Tooltip>
              </TooltipProvider>
              <CopyButton text={row.agent_id} aria-label="Copy agent ID" />
            </div>
          ) : (
            <span className="text-muted-foreground">—</span>
          )}
        </TableCell>
        <TableCell className="text-[13px]">
          <span className="text-sm text-muted-foreground">{timeAgo(row.started_at)}</span>
        </TableCell>
        <TableCell className="text-[13px]">{formatDuration(row.last_seen_at - row.started_at)}</TableCell>
        <TableCell className="text-right tabular-nums text-[13px]">{row.request_count}</TableCell>
        <TableCell className="text-right text-[13px]">
          {row.blocked_count > 0 ? (
            <Badge variant="destructive">{row.blocked_count}</Badge>
          ) : (
            <span className="text-muted-foreground">—</span>
          )}
        </TableCell>
        <TableCell className="text-right text-[13px]">
          <span className={cn('tabular-nums', riskScoreClass(row.max_risk_score))}>
            {row.max_risk_score}
          </span>
        </TableCell>
        {/* Destinations column — top-3 hosts comma-separated with +N overflow tooltip */}
        <TableCell className="text-[13px]">
          {!row.dest_hosts || row.dest_hosts.length === 0 ? (
            renderDestinationPlaceholder(privacyMode)
          ) : row.dest_hosts.length <= 3 ? (
            <span className="font-mono text-xs">{row.dest_hosts.join(', ')}</span>
          ) : (
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="font-mono text-xs cursor-default" tabIndex={0}>
                    {row.dest_hosts.slice(0, 3).join(', ')}, +{row.dest_hosts.length - 3}
                  </span>
                </TooltipTrigger>
                <TooltipContent>{row.dest_hosts.join(', ')}</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          )}
        </TableCell>
      </TableRow>
      {expanded && (
        <TableRow>
          <TableCell colSpan={9} className="bg-muted/40 p-4">
            {detailData === null && !detailError ? (
              <Skeleton className="h-12 w-full" />
            ) : detailError ? (
              <div className="text-destructive text-sm">{detailError}</div>
            ) : (
              detailData?.map((req) => (
                <div key={req.id} className="flex flex-col gap-1 py-2 border-b last:border-b-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-xs tabular-nums">{formatRequestTime(req.created_at)}</span>
                    <Badge variant="outline" className="font-mono text-xs">
                      {req.method}
                    </Badge>
                    <span className="text-xs text-muted-foreground">{req.category}</span>
                    {outcomeBadge(req.outcome)}
                    {/* Per-request destination: combined host/path with amber masking */}
                    {renderRequestDestination(req.dest_host, req.dest_path, privacyMode)}
                    <TooltipProvider>
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span className={cn('text-xs tabular-nums', riskScoreClass(req.risk_score))}>
                            {req.risk_score}
                          </span>
                        </TooltipTrigger>
                        <TooltipContent>Rule severity (0–100) — assigned per rule, not a cumulative score</TooltipContent>
                      </Tooltip>
                    </TooltipProvider>
                    {req.trace_id !== null && (
                      <TooltipProvider>
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="font-mono text-xs">{req.trace_id.slice(0, 8)}</span>
                          </TooltipTrigger>
                          <TooltipContent>{req.trace_id}</TooltipContent>
                        </Tooltip>
                      </TooltipProvider>
                    )}
                  </div>
                  {/* eslint-disable-next-line max-lines-per-function -- rationale block now has rule label + tinted container + copy button + similar-blocks affordance gated on multiple nullable fields; extraction would fragment the conditional cohort */}
                  {(req.outcome === 'BLOCKED' || req.outcome === 'DRY_RUN_BLOCKED') && (
                    <div>
                      {/* Rule label — above container, not inside (specifics + Sentry vertical-hierarchy precedent) */}
                      {req.rule_name != null && req.rationale !== null && (
                        <div className="mt-1 mb-0.5 text-xs font-semibold text-foreground">
                          {req.rule_name}
                          {req.docs_url != null && /^https:\/\//.test(req.docs_url) && (
                            <a
                              href={req.docs_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="ml-1 text-primary hover:underline font-normal"
                            >
                              [docs →]
                            </a>
                          )}
                        </div>
                      )}
                      {/* Tinted container — full-width with 1px border + tinted bg (side-stripe removed per impeccable absolute-ban) */}
                      <div className={cn(
                        'mt-1 flex items-start gap-2 px-3 py-2 text-sm rounded border',
                        req.outcome === 'BLOCKED'
                          ? 'border-red-200 bg-red-50 text-red-900'
                          : 'border-amber-200 bg-amber-50 text-amber-900',
                      )}>
                        {req.outcome === 'BLOCKED'
                          ? <ShieldAlert className="size-4 shrink-0 mt-0.5" />
                          : <Shield className="size-4 shrink-0 mt-0.5" />}
                        <span className="flex-1">{req.rationale ?? '(rationale expired)'}</span>
                        {req.rationale !== null && <CopyButton text={req.rationale} />}
                      </div>
                      {/* Similar-blocks affordance — only when rationale non-null + analytics_bucket non-null + similar_blocks_count non-null (: backend resolves bucket via registry) */}
                      {req.rationale !== null && req.analytics_bucket != null && req.similar_blocks_count != null && (
                        req.similar_blocks_count > 0
                          ? <NavLink
                              to={`/trace?key=${encodeURIComponent(req.key_id ?? '')}&category=${req.analytics_bucket}&outcome=BLOCKED&period=24h`}
                              className="text-xs text-primary hover:underline mt-0.5 block"
                            >
                              View {req.similar_blocks_count} similar blocks in last 24h →
                            </NavLink>
                          : <span className="text-xs text-muted-foreground mt-0.5 block">
                              No other similar blocks in last 24h
                            </span>
                      )}
                    </div>
                  )}
                </div>
              ))
            )}
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

// ─── TraceSessionsTable (exported per plan) ───────────────────────────────────

export function TraceSessionsTable({
  keyId,
  sessions,
  error,
  isLoading,
  initiallyExpanded,
  privacyMode = false,
}: Readonly<TraceSessionsTableProps>) {
  const [expandedSessionHash, setExpandedSessionHash] = useState<string | null>(
    initiallyExpanded ? (initiallyExpanded.values().next().value ?? null) : null,
  );

  if (isLoading) {
    return (
      <div aria-busy="true" className="space-y-2">
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
      </div>
    );
  }

  if (error) {
    return <div className="text-destructive text-sm">Failed to load sessions — try refreshing.</div>;
  }

  const sessionList = sessions ?? [];

  if (sessionList.length === 0) {
    return (
      <div className="text-center py-12">
        <h3 className="text-lg font-semibold">No Trace sessions yet</h3>
        <p className="text-sm text-muted-foreground mt-1">
          Sessions appear here once your agent begins making requests through Sphyr with this key.
        </p>
      </div>
    );
  }

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-8 px-2"></TableHead>
          <TableHead>Session</TableHead>
          <TableHead>Agent</TableHead>
          <TableHead>Started</TableHead>
          <TableHead>Duration</TableHead>
          <TableHead className="text-right">Requests</TableHead>
          <TableHead className="text-right">Blocked</TableHead>
          <TableHead className="text-right">Peak risk</TableHead>
          <TableHead>Destinations</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {sessionList.map((row) => (
          <TraceSessionRow
            key={row.sess_token_hash}
            keyId={keyId}
            row={row}
            expanded={expandedSessionHash === row.sess_token_hash}
            onExpand={() =>
              setExpandedSessionHash((prev) =>
                prev === row.sess_token_hash ? null : row.sess_token_hash,
              )
            }
            privacyMode={privacyMode}
          />
        ))}
      </TableBody>
    </Table>
  );
}
