import { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router';
import { Button } from '@/components/ui/button';
import { CreateKeyModal } from '@/components/CreateKeyModal';
import { CopyKeyModal } from '@/components/CopyKeyModal';
import { RevokeKeyModal } from '@/components/RevokeKeyModal';
import KeyDrawer from '@/components/KeyDrawer';
import { useKeys } from '@/hooks/useKeys';
import { isProductEnabled, type ConsoleKey } from '@/lib/api';
import { cn, timeAgo } from '@/lib/utils';

// ─── KeyListRow — inline component, 5-column grid ────────────────────────────

interface KeyListRowProps {
  row: ConsoleKey;
  isSelected: boolean;
  onClick: () => void;
}

function KeyListRow({ row, isSelected, onClick }: Readonly<KeyListRowProps>) {
  const isRevoked = row.revoked_at !== null;
  const hasTrace = isProductEnabled(row.products_enabled, 'trace');
  const hasBlocks = row.blocked_24h > 0;
  // Status dot color: amber pulse if has blocks; green pulse if active (last_used < 7d); grey if idle
  const isActive =
    row.last_used !== null && row.last_used > Date.now() - 7 * 86_400_000;
  const dotColor = isRevoked
    ? 'bg-muted-foreground'
    : hasBlocks
      ? 'bg-amber-500'
      : isActive
        ? 'bg-green-500'
        : 'bg-gray-400';

  // 7d column: render a small brand-color dot if key was active in the last 7 days; else empty.
  // the ConsoleKey does not provide per-day request history, only requests_24h and
  // last_used. A genuine 7-bar sparkline is not renderable without per-day data. Decision: render
  // a single brand-color dot (●) when last_used > now - 7d, empty otherwise. This avoids
  // synthetic/misleading data while giving a useful signal. See SUMMARY for rationale.
  const sevenDayIndicator =
    !isRevoked && isActive ? (
      <span
        className="text-primary text-[16px] leading-none"
        title={`Active within 7 days — last active ${timeAgo(row.last_used)}`}
      >
        ●
      </span>
    ) : null;

  return (
    <div
      data-testid={`key-row-${row.key_id}`}
      className={cn(
        'grid grid-cols-[1fr_130px_110px_140px_72px] gap-2 px-3 py-3 border-b border-border items-center text-[13px]',
        isRevoked
          ? 'opacity-[0.45] pointer-events-none'
          : 'cursor-pointer hover:bg-[#fafafa]',
        isSelected && !isRevoked && 'bg-[var(--primary)]/5 border-l-[3px] border-l-primary',
      )}
      onClick={isRevoked ? undefined : onClick}
    >
      {/* Key cell — status dot + monospace name + flag badges */}
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <span className={cn('inline-block w-2 h-2 rounded-full flex-shrink-0', dotColor)} />
          <span className="font-mono font-semibold text-[13px] truncate">{row.name}</span>
        </div>
        {(hasTrace || row.dry_run) && (
          <div className="flex gap-1 mt-1 ml-4">
            {hasTrace && (
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-primary/10 text-primary font-medium">
                trace
              </span>
            )}
            {row.dry_run && (
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-100 text-amber-700 font-medium">
                dry run
              </span>
            )}
          </div>
        )}
      </div>

      {/* Total requests — tabular-nums right-aligned */}
      <div className="text-right tabular-nums text-muted-foreground">
        {row.requests.toLocaleString()}
      </div>

      {/* 24h blocked — red if > 0, muted dash otherwise */}
      <div className="text-right tabular-nums font-semibold">
        {hasBlocks ? (
          <span className="text-destructive">{row.blocked_24h.toLocaleString()}</span>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </div>

      {/* Last active — relative time, left-aligned */}
      <div className="text-muted-foreground">{timeAgo(row.last_used)}</div>

      {/* 7d sparkline column — single indicator dot */}
      <div className="flex justify-end items-center">{sevenDayIndicator}</div>
    </div>
  );
}

// ─── KeysPage ─────────────────────────────────────────────────────────────────

export default function KeysPage() {
  const { keys, error, reload, isLoading } = useKeys();
  const [selectedKey, setSelectedKey] = useState<ConsoleKey | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [copyKey, setCopyKey] = useState<{
    credential: string;
    isFirstKey: boolean;
  } | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<{
    keyId: string;
    name: string;
  } | null>(null);

  // ?create=true — opened by the Overview "+ New key" button
  const [searchParams, setSearchParams] = useSearchParams();
  useEffect(() => {
    if (searchParams.get('create') === 'true') {
      setCreateOpen(true);
      setSearchParams({}, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // REVIEW.md W-14: re-sync the open drawer's snapshot after reload() refreshes
  // the list — otherwise a saved spend cap shows stale usage and the drawer's
  // dirty-check compares against pre-save values ("Unsaved changes" forever).
  useEffect(() => {
    if (!selectedKey || !keys) return;
    const fresh = keys.find((k) => k.key_id === selectedKey.key_id) ?? null;
    if (fresh && fresh !== selectedKey) setSelectedKey(fresh);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed on the list identity; selectedKey is intentionally read, not depended on, to avoid a self-triggering loop
  }, [keys]);

  // Backend sorts revoked keys last; do NOT re-sort client-side
  const sortedKeys = keys ?? [];

  const handleCreated = (
    _keyId: string,
    _key: string,
    _name: string,
    isFirstKey: boolean,
    credential: string,
  ) => {
    setCreateOpen(false);
    setCopyKey({ credential, isFirstKey });
    void reload();
  };

  const handleRevoked = () => {
    setRevokeTarget(null);
    setSelectedKey(null);
    void reload();
  };

  const handleRowClick = (k: ConsoleKey) => {
    if (k.revoked_at !== null) return;
    if (selectedKey?.key_id === k.key_id) {
      setSelectedKey(null);
    } else {
      setSelectedKey(k);
    }
  };

  const handleDrawerClose = () => {
    setSelectedKey(null);
  };

  return (
    <div>
      {/* Page header */}
      <div className="flex items-center justify-between mb-7">
        <h1 className="text-xl font-bold tracking-tight">Keys</h1>
        <Button onClick={() => setCreateOpen(true)} data-testid="create-key-button">
          + New key
        </Button>
      </div>

      {/* List + Drawer side-by-side */}
      <div className="flex gap-0">
        {/* List area */}
        <div className="flex-1 min-w-0">
          {isLoading && (
            <div className="space-y-2">
              {[...Array(3)].map((_, i) => (
                <div
                  key={i}
                  className="h-14 rounded bg-muted animate-pulse"
                />
              ))}
            </div>
          )}
          {error && (
            <div className="text-destructive text-sm">
              Failed to load keys — try refreshing.
            </div>
          )}
          {!isLoading && !error && (
            <>
              {/* Column headers — 10px uppercase muted, alignment matches data */}
              <div className="grid grid-cols-[1fr_130px_110px_140px_72px] gap-2 px-3 py-2 text-[10px] uppercase tracking-wider text-muted-foreground border-b border-border">
                <span>Key</span>
                <span className="text-right">Total requests</span>
                <span className="text-right">24h blocked</span>
                <span>Last active</span>
                <span className="text-right">7d</span>
              </div>

              {sortedKeys.length === 0 && (
                <div className="px-3 py-8 text-center text-sm text-muted-foreground">
                  No keys yet.{' '}
                  <button
                    className="underline hover:text-foreground"
                    onClick={() => setCreateOpen(true)}
                  >
                    Create your first key
                  </button>
                  .
                </div>
              )}

              {sortedKeys.map((k) => (
                <KeyListRow
                  key={k.key_id}
                  row={k}
                  isSelected={selectedKey?.key_id === k.key_id}
                  onClick={() => handleRowClick(k)}
                />
              ))}
            </>
          )}
        </div>

        {/* Drawer container — width animates via CSS transition */}
        <div
          style={{
            width: selectedKey ? '348px' : '0',
            transition: 'width 0.25s ease',
            overflow: 'hidden',
            flexShrink: 0,
          }}
        >
          {selectedKey && (
            <KeyDrawer
              key={selectedKey.key_id}
              keyData={selectedKey}
              onClose={handleDrawerClose}
              onSaved={() => void reload()}
              onRevoke={(name) =>
                setRevokeTarget({ keyId: selectedKey.key_id, name })
              }
            />
          )}
        </div>
      </div>

      {/* Modals */}
      <CreateKeyModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={handleCreated}
      />

      {revokeTarget && (
        <RevokeKeyModal
          open={true}
          keyId={revokeTarget.keyId}
          keyName={revokeTarget.name}
          onClose={() => setRevokeTarget(null)}
          onRevoked={handleRevoked}
        />
      )}

      {copyKey && (
        <CopyKeyModal
          open={true}
          credential={copyKey.credential}
          isFirstKey={copyKey.isFirstKey}
          isCli={false}
          onClose={() => setCopyKey(null)}
        />
      )}
    </div>
  );
}
