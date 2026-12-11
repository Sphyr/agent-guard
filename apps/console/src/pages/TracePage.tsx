import { useState, useEffect, useRef, useCallback } from 'react';
import { useSearchParams } from 'react-router';
import { consoleApi, SessionExpiredError, type TraceSession, type TraceRequest } from '@/lib/api';
import { FilterBar, type ActiveFilters } from '@/components/FilterBar';
import { TraceSessionsTable } from '@/components/TraceSessionsTable';

// ─── Privacy mode refetch helper ──────────────────────────────────────────────
// Fetches privacy_mode state and updates the given setter.
// Errors are swallowed — stale state is preferable to crashing the Trace view.
async function fetchPrivacyMode(
  setter: (v: boolean) => void,
  signal?: AbortSignal,
): Promise<void> {
  try {
    const res = await consoleApi.getPrivacyMode({ signal });
    if (!signal?.aborted) setter(res.privacy_mode);
  } catch {
    // Ignore — stale privacyMode is safe (placeholder label may be wrong, not a security issue)
  }
}

// ─── PinnedSession type ────────────────────────────────────────────────────────

interface PinnedSession extends TraceSession {
  requests: TraceRequest[];
}

// eslint-disable-next-line max-lines-per-function -- URL sync, multi-filter state, primary fetch with AbortController, pinned session fetch with separate AbortController, scrollIntoView gating, and layout render share state and effect-cleanup closures; splitting fragments effect ordering and abort lifecycles
export default function TracePage() {
  const [searchParams, setSearchParams] = useSearchParams();

  // ─── Read all filter dims from URL ──────────────────────────────────────────
  const period = searchParams.get('period') ?? '24h';
  const from = searchParams.get('from') ?? undefined;
  const to = searchParams.get('to') ?? undefined;
  const keys = searchParams.getAll('key');
  const outcomes = searchParams.getAll('outcome');
  const categories = searchParams.getAll('category');
  const riskGteRaw = searchParams.get('risk_gte');
  const riskGte = riskGteRaw ? (isNaN(parseInt(riskGteRaw, 10)) ? undefined : parseInt(riskGteRaw, 10)) : undefined;
  const sessionHash = searchParams.get('session') ?? undefined;

  // ─── Derive ActiveFilters from URL ──────────────────────────────────────────
  const filters: ActiveFilters = {
    ...(keys.length > 0 ? { key: keys } : {}),
    ...(outcomes.length > 0 ? { outcome: outcomes } : {}),
    ...(categories.length > 0 ? { category: categories } : {}),
    ...(riskGte !== undefined ? { risk_gte: riskGte } : {}),
  };

  // ─── setFilters / setPeriod — merge into searchParams, replace: true ────────
  const setFilters = useCallback(
    (newFilters: ActiveFilters) => {
      const next = new URLSearchParams(searchParams);
      next.delete('key');
      for (const v of newFilters.key ?? []) next.append('key', v);
      next.delete('outcome');
      for (const v of newFilters.outcome ?? []) next.append('outcome', v);
      next.delete('category');
      for (const v of newFilters.category ?? []) next.append('category', v);
      if (newFilters.risk_gte === undefined) next.delete('risk_gte');
      else next.set('risk_gte', String(newFilters.risk_gte));
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const setPeriod = useCallback(
    (p: string) => {
      const next = new URLSearchParams(searchParams);
      next.set('period', p);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  // ─── Privacy mode state — account-level flag for placeholder labels ──
  const [privacyMode, setPrivacyMode] = useState(false);

  // Fetch privacy_mode once on mount, then refetch on window focus/visibilitychange
  // so the Trace placeholder labels stay fresh after a Settings → Privacy toggle (cross-AI review MEDIUM, Cursor).
  useEffect(() => {
    const controller = new AbortController();
    void fetchPrivacyMode(setPrivacyMode, controller.signal);

    const handleRefetch = () => {
      if (!controller.signal.aborted) {
        void fetchPrivacyMode(setPrivacyMode);
      }
    };

    window.addEventListener('focus', handleRefetch);
    document.addEventListener('visibilitychange', handleRefetch);

    return () => {
      controller.abort();
      window.removeEventListener('focus', handleRefetch);
      document.removeEventListener('visibilitychange', handleRefetch);
    };
  }, []);

  // ─── Sessions state ──────────────────────────────────────────────────────────
  const [sessions, setSessions] = useState<TraceSession[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [dataLoaded, setDataLoaded] = useState(false);
  const [activityError, setActivityError] = useState<string | null>(null);
  const [activityLoading, setActivityLoading] = useState(false);

  // ─── Pinned session state ────────────────────────────────────────────────────
  const [pinnedSession, setPinnedSession] = useState<PinnedSession | null>(null);
  const [pinnedNotFound, setPinnedNotFound] = useState(false);

  // ─── ScrollIntoView gating ───────────────────────────────────────────────────
  const pinnedRowRef = useRef<HTMLDivElement>(null);
  const hasScrolled = useRef(false);

  // Reset scroll gate when session hash changes
  useEffect(() => {
    hasScrolled.current = false;
    setPinnedSession(null);
    setPinnedNotFound(false);
  }, [sessionHash]);

  // ─── Primary fetch effect ─────────────────────────────────────────────────────
  // AbortController for primary getActivity fetch — distinct from session detail fetch below
  useEffect(() => {
    const controller = new AbortController();
    setActivityLoading(true);
    setActivityError(null);
    setDataLoaded(false);

    consoleApi.getActivity(
      {
        period,
        from,
        to,
        key: keys.length > 0 ? keys : undefined,
        outcome: outcomes.length > 0 ? outcomes : undefined,
        category: categories.length > 0 ? categories : undefined,
        risk_gte: riskGte,
      },
      { signal: controller.signal },
    )
      .then((res) => {
        if (controller.signal.aborted) return;
        setSessions(res.sessions);
        setNextCursor(res.next_cursor);
        setDataLoaded(true);
        setActivityLoading(false);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        setActivityError('Failed to load sessions — try refreshing.');
        setActivityLoading(false);
      });

    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [period, from, to, JSON.stringify({ keys, outcomes, categories, riskGte })]);

  // ─── Pinned session detail fetch ───────────────────────────────────────────
  // Separate AbortController for session detail fetch — independent lifecycle from primary fetch
  useEffect(() => {
    if (!sessionHash || !dataLoaded) return;

    // If the hash is already in loaded sessions, no need for a fallback fetch
    if (sessions.some((s) => s.sess_token_hash === sessionHash)) return;

    const detailController = new AbortController();
    setPinnedNotFound(false);

    consoleApi.getSessionDetail(sessionHash, { signal: detailController.signal })
      .then((res) => {
        if (detailController.signal.aborted) return;
        // Build a synthetic TraceSession from the requests for the pinned row
        const now = Date.now();
        const syntheticSession: PinnedSession = {
          sess_token_hash: sessionHash,
          request_count: res.requests.length,
          blocked_count: res.requests.filter((r) => r.outcome !== 'ALLOWED').length,
          max_risk_score: res.requests.reduce((m, r) => Math.max(m, r.risk_score), 0),
          started_at: res.requests.length > 0 ? (res.requests[0]?.created_at ?? now) : now,
          last_seen_at: res.requests.length > 0 ? (res.requests[res.requests.length - 1]?.created_at ?? now) : now,
          requests: res.requests,
        };
        setPinnedSession(syntheticSession);
      })
      .catch((err: unknown) => {
        if (detailController.signal.aborted) return;
        setPinnedNotFound(true);
        void err; // 404 or other — surface the amber callout
      });

    return () => detailController.abort();
  }, [sessionHash, dataLoaded, sessions]);

  // ─── ScrollIntoView — once after session found ───────────────────────────────
  useEffect(() => {
    if (!sessionHash) return;
    const found = sessions.some((s) => s.sess_token_hash === sessionHash) || pinnedSession !== null;
    if (found && !hasScrolled.current && pinnedRowRef.current) {
      pinnedRowRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
      hasScrolled.current = true;
    }
  }, [sessionHash, sessions, pinnedSession]);

  // ─── Render ──────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-col h-full">
      <h1 className="px-7 pt-6 pb-2 text-xl font-bold tracking-tight">Trace</h1>

      <FilterBar
        filters={filters}
        onFiltersChange={setFilters}
        period={period}
        onPeriodChange={setPeriod}
      />

      <div className="flex-1 overflow-y-auto px-7 py-4">
        {/* Pinned not-found callout */}
        {pinnedNotFound && (
          <div className="mb-4 px-3 py-2 rounded-md bg-amber-50 border border-amber-200 text-amber-900 text-sm">
            Session not found or not accessible
          </div>
        )}

        {/* Pinned session row (fallback fetch result) */}
        {pinnedSession && !pinnedNotFound && (
          <>
            <div
              ref={pinnedRowRef}
              className="border-l-[2px] border-primary mb-2 pl-3"
            >
              <TraceSessionsTable
                keyId=""
                sessions={[pinnedSession]}
                isLoading={false}
                error={null}
                initiallyExpanded={new Set([pinnedSession.sess_token_hash])}
                privacyMode={privacyMode}
              />
            </div>
            <p className="text-xs text-muted-foreground mb-4">
              Showing linked session · Scroll for all results
            </p>
          </>
        )}

        {/* Scroll anchor for when session is in the regular table */}
        {sessionHash && sessions.some((s) => s.sess_token_hash === sessionHash) && (
          <div ref={pinnedRowRef} />
        )}

        {/* Regular sessions table */}
        <TraceSessionsTable
          keyId=""
          sessions={sessions}
          isLoading={activityLoading}
          error={activityError}
          initiallyExpanded={
            sessionHash && sessions.some((s) => s.sess_token_hash === sessionHash)
              ? new Set([sessionHash])
              : undefined
          }
          privacyMode={privacyMode}
        />

        {/* Load more */}
        {nextCursor && (
          <button
            type="button"
            className="mt-4 w-full py-2 text-sm border border-border rounded hover:bg-muted transition-colors"
            onClick={() => {
              // Third fetch — reuse primary fetch approach; simple append
              const loadController = new AbortController();
              consoleApi.getActivity(
                {
                  period,
                  from,
                  to,
                  key: keys.length > 0 ? keys : undefined,
                  outcome: outcomes.length > 0 ? outcomes : undefined,
                  category: categories.length > 0 ? categories : undefined,
                  risk_gte: riskGte,
                  cursor: nextCursor ?? undefined,
                },
                { signal: loadController.signal },
              )
                .then((res) => {
                  if (loadController.signal.aborted) return;
                  setSessions((prev) => [...prev, ...res.sessions]);
                  setNextCursor(res.next_cursor);
                })
                .catch(() => void 0);
            }}
          >
            Load more
          </button>
        )}
      </div>
    </div>
  );
}
