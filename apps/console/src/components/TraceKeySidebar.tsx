import { cn, timeAgo } from '@/lib/utils';
import { isProductEnabled, type ConsoleKey } from '@/lib/api';

// ─── Status dot class ────────────────────────────────────────────────────────

function computeStatusDotClass(k: ConsoleKey): string {
  if (k.revoked_at !== null) return 'bg-muted-foreground';
  if (k.blocked_24h > 0) return 'bg-amber-500 ring-2 ring-amber-500/30';
  if (k.last_used !== null && k.last_used >= Date.now() - 86_400_000) {
    return 'bg-green-500 ring-2 ring-green-500/30';
  }
  return 'bg-muted-foreground';
}

// ─── SidebarItem ─────────────────────────────────────────────────────────────

interface SidebarItemProps {
  keyData: ConsoleKey;
  disabled: boolean;
  active: boolean;
  onClick?: () => void;
}

function SidebarItem({ keyData, disabled, active, onClick }: Readonly<SidebarItemProps>) {
  const dotClass = computeStatusDotClass(keyData);
  return (
    <button
      type="button"
      onClick={disabled ? undefined : onClick}
      disabled={disabled}
      className={cn(
        'w-full text-left px-3 py-2 flex flex-col gap-0.5',
        disabled && 'opacity-40 cursor-not-allowed',
        !disabled && 'hover:bg-muted',
        active && 'border-r-2 border-r-primary bg-primary/5',
      )}
    >
      <div className="flex items-center gap-2">
        <span className={cn('w-1.5 h-1.5 rounded-full', dotClass)} />
        <span className="font-mono text-xs truncate">{keyData.name}</span>
      </div>
      <span className="text-[11px] text-muted-foreground">
        {keyData.last_used !== null ? `Last ${timeAgo(keyData.last_used)}` : 'No requests yet'}
      </span>
    </button>
  );
}

// ─── TraceKeySidebarProps ────────────────────────────────────────────────────

interface TraceKeySidebarProps {
  keys: ConsoleKey[];
  selectedKeyId: string | null;
  onSelect: (keyId: string) => void;
  sessionCountsByKey?: Record<string, number>; // optional — not yet used (see SUMMARY: deferred to future)
}

// ─── TraceKeySidebar ────────────────────────────────────────────────────────

export function TraceKeySidebar({
  keys,
  selectedKeyId,
  onSelect,
}: Readonly<TraceKeySidebarProps>) {
  const isTrace = (k: ConsoleKey) => isProductEnabled(k.products_enabled, 'trace');

  // Non-revoked trace-enabled keys
  const enabled = keys.filter((k) => k.revoked_at === null && isTrace(k));
  // Non-revoked trace-disabled keys
  const disabled = keys.filter((k) => k.revoked_at === null && !isTrace(k));
  // Revoked keys (shown dimmed at bottom)
  const revoked = keys.filter((k) => k.revoked_at !== null);

  const showDivider = enabled.length > 0 && (disabled.length > 0 || revoked.length > 0);

  return (
    <div className="w-[200px] flex-shrink-0 border-r border-border h-full overflow-y-auto bg-card">
      <div className="px-3 py-3 text-[10px] uppercase tracking-wider text-muted-foreground">
        Keys
      </div>
      <div>
        {enabled.map((k) => (
          <SidebarItem
            key={k.key_id}
            keyData={k}
            disabled={false}
            active={k.key_id === selectedKeyId}
            onClick={() => onSelect(k.key_id)}
          />
        ))}
        {showDivider && <hr className="my-2 border-border" />}
        {[...disabled, ...revoked].map((k) => (
          <SidebarItem key={k.key_id} keyData={k} disabled={true} active={false} />
        ))}
      </div>
    </div>
  );
}
