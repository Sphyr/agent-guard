import { NavLink } from 'react-router';
import { cn, timeAgo } from '@/lib/utils';
import type { ConsoleKey } from '@/lib/api';
import { Button } from '@/components/ui/button';

interface OverviewKeysTableProps {
  keys: ConsoleKey[];
  onCreate?: () => void;
}

// Check if a product is enabled in the comma-separated products_enabled field
const isTraceEnabled = (productsEnabled: string): boolean =>
  productsEnabled.split(',').map((s) => s.trim()).includes('trace');

// Status dot logic state table
function StatusDot({ k }: Readonly<{ k: ConsoleKey }>) {
  if (k.revoked_at !== null) {
    return <span className="inline-block size-2 rounded-full bg-gray-400 mr-1.5 shrink-0" />;
  }
  if (k.blocked_24h > 0) {
    return (
      <span className="relative inline-flex size-2 mr-1.5 shrink-0">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75" />
        <span className="relative inline-flex rounded-full size-2 bg-amber-500" />
      </span>
    );
  }
  if (k.last_used != null && k.last_used >= Date.now() - 86_400_000) {
    return (
      <span className="relative inline-flex size-2 mr-1.5 shrink-0">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />
        <span className="relative inline-flex rounded-full size-2 bg-green-500" />
      </span>
    );
  }
  return <span className="inline-block size-2 rounded-full bg-gray-300 mr-1.5 shrink-0" />;
}

// eslint-disable-next-line max-lines-per-function -- 5-column row with distinct style/link logic per column; splitting would break the cohesive grid layout contract
function KeyRow({ k }: Readonly<{ k: ConsoleKey }>) {
  const isRevoked = k.revoked_at !== null;
  const traceEnabled = isTraceEnabled(k.products_enabled);

  return (
    <div
      className={cn(
        'grid grid-cols-[1fr_110px_90px_140px_60px] gap-2 px-4 py-2 text-[13px] border-b border-border last:border-b-0 items-center',
        isRevoked && 'opacity-45',
      )}
    >
      {/* Key column */}
      <div className="flex flex-col gap-0.5 min-w-0">
        <div className="flex items-center min-w-0">
          <StatusDot k={k} />
          <span className="font-mono truncate">{k.name}</span>
        </div>
        <div className="flex items-center gap-1 ml-3.5">
          {k.dry_run && (
            <span className="inline-flex items-center px-1 py-px rounded text-[10px] font-semibold bg-amber-100 text-amber-700 border border-amber-200">
              dry run
            </span>
          )}
          {traceEnabled && (
            <span className="inline-flex items-center px-1 py-px rounded text-[10px] font-semibold bg-primary/10 text-primary border border-primary/20">
              trace
            </span>
          )}
        </div>
      </div>

      {/* 24h requests */}
      <div className="text-right tabular-nums text-[13px]">
        {k.requests_24h.toLocaleString()}
      </div>

      {/* 24h blocked */}
      <div className="text-right">
        {k.blocked_24h > 0 ? (
          <span className="text-red-600 font-semibold tabular-nums">{k.blocked_24h}</span>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </div>

      {/* Last active */}
      <div className="text-[13px] text-muted-foreground">
        {timeAgo(k.last_used)}
      </div>

      {/* Trace link */}
      <div className="text-right">
        {traceEnabled ? (
          <NavLink
            to={`/trace?key=${encodeURIComponent(k.key_id)}`}
            className="text-primary text-xs hover:underline"
          >
            Trace &rarr;
          </NavLink>
        ) : (
          <span />
        )}
      </div>
    </div>
  );
}

export function OverviewKeysTable({ keys, onCreate }: Readonly<OverviewKeysTableProps>) {
  return (
    <div className="rounded-xl border border-border bg-card overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-border">
        <h2 className="text-sm font-semibold">API keys</h2>
        <NavLink to="/keys" className="text-xs text-primary hover:underline">
          Manage &rarr;
        </NavLink>
      </div>

      {/* Column header row */}
      <div className="grid grid-cols-[1fr_110px_90px_140px_60px] gap-2 px-4 py-1.5 text-[10px] uppercase tracking-[0.07em] text-muted-foreground font-medium border-b border-border">
        <div>Key</div>
        <div className="text-right">24h requests</div>
        <div className="text-right">24h blocked</div>
        <div>Last active</div>
        <div className="text-right">Trace</div>
      </div>

      {keys.length === 0 ? (
        <div className="text-center py-8">
          <p className="text-sm text-muted-foreground">No keys yet.</p>
          {onCreate && (
            <Button variant="outline" size="sm" className="mt-3" onClick={onCreate}>
              + Create a key
            </Button>
          )}
        </div>
      ) : (
        keys.map((k) => <KeyRow key={k.key_id} k={k} />)
      )}
    </div>
  );
}
