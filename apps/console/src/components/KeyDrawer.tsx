import { useState, useEffect, useRef } from 'react';
import { NavLink } from 'react-router';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
} from 'recharts';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { consoleApi, isProductEnabled, type ConsoleKey, type ChartDay, type AuditEvent } from '@/lib/api';
import { Skeleton } from '@/components/ui/skeleton';
import { humanizeShortAction } from '@/lib/audit-labels';
import { cn, timeAgo } from '@/lib/utils';
import DestinationAllowlistField, {
  allowlistEntriesFromText,
  allowlistValueKey,
  type DestinationAllowlistValue,
} from '@/components/DestinationAllowlistField';

// ─── Props ────────────────────────────────────────────────────────────────────

interface KeyDrawerProps {
  keyData: ConsoleKey;
  onClose: () => void;
  onSaved: () => void;
  onRevoke: (name: string) => void;
}

// ─── Small custom toggle — no @radix-ui/react-switch ───

interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  id?: string;
  disabled?: boolean;
}

function Toggle({ checked, onChange, id, disabled }: Readonly<ToggleProps>) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        'relative inline-flex h-5 w-9 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent',
        'transition-colors duration-200 ease-in-out focus-visible:outline-none focus-visible:ring-2',
        'focus-visible:ring-ring focus-visible:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed',
        checked ? 'bg-primary' : 'bg-muted-foreground/30',
      )}
    >
      <span
        className={cn(
          'pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0',
          'transition duration-200 ease-in-out',
          checked ? 'translate-x-4' : 'translate-x-0',
        )}
      />
    </button>
  );
}

// ─── KeyDrawer ────────────────────────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- 7 ordered drawer sections + save handler + dirty-ref pattern + Section 6c recent activity; invariant: sections must render in spec order; splitting would obscure the layout contract
function KeyDrawer({ keyData, onClose, onSaved, onRevoke }: Readonly<KeyDrawerProps>) {
  const isRevoked = keyData.revoked_at !== null;

  // ── Chart state ─────────────────────────────────────────────────────────────
  const [chartData, setChartData] = useState<ChartDay[] | null>(null);

  useEffect(() => {
    if (isRevoked) return;
    const controller = new AbortController();
    consoleApi
      .getKeyChart(keyData.key_id, { signal: controller.signal })
      .then((res) => setChartData(res.days))
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setChartData([]);
      });
    return () => controller.abort();
  }, [keyData.key_id, isRevoked]);

  // ── Recent activity state (Section 6c —; no isRevoked guard; renders for revoked keys too) ──
  const [recentActivity, setRecentActivity] = useState<AuditEvent[] | null>(null);
  const [activityError, setActivityError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    setRecentActivity(null);
    setActivityError(false);
    consoleApi
      .listActivity({ target_id: keyData.key_id, limit: 3 }, { signal: controller.signal })
      .then((res) => setRecentActivity(res.events))
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setActivityError(true);
      });
    return () => controller.abort();
  }, [keyData.key_id]);

  // ── Form state ────────────────────────────────────────────────────
  // Use ref-based initial tracking so post-save dirty state clears immediately
  // without waiting for the parent useKeys() reload (see SUMMARY for rationale).
  const initialRef = useRef({
    inbound_safety_mode: keyData.inbound_safety_mode,
    dry_run: keyData.dry_run,
    trace_enabled: isProductEnabled(keyData.products_enabled, 'trace'),
    tool_drift_mode: keyData.tool_drift_mode,
    allowlist: {
      enabled: Array.isArray(keyData.destination_allowlist),
      text: (keyData.destination_allowlist ?? []).join('\n'),
      mode: keyData.destination_allowlist_mode ?? 'ENFORCE',
    } as DestinationAllowlistValue,
  });

  const [inboundSafety, setInboundSafety] = useState<'BLOCK' | 'REPORT' | 'QUARANTINE'>(
    initialRef.current.inbound_safety_mode,
  );
  const [dryRun, setDryRun] = useState(initialRef.current.dry_run);
  const [traceEnabled, setTraceEnabled] = useState(initialRef.current.trace_enabled);
  const [toolDrift, setToolDrift] = useState<'LOG' | 'BLOCK'>(initialRef.current.tool_drift_mode);
  const [allowlist, setAllowlist] = useState<DestinationAllowlistValue>(initialRef.current.allowlist);
  const initialSpendCap = String(keyData.spend_cap_credits ?? '');
  const [spendCapInput, setSpendCapInput] = useState<string>(initialSpendCap);
  const [savingError, setSavingError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Dirty: any field differs from the ref-tracked initial values, OR spend cap input changed from initial
  const dirty =
    inboundSafety !== initialRef.current.inbound_safety_mode ||
    dryRun !== initialRef.current.dry_run ||
    traceEnabled !== initialRef.current.trace_enabled ||
    toolDrift !== initialRef.current.tool_drift_mode ||
    allowlistValueKey(allowlist) !== allowlistValueKey(initialRef.current.allowlist) ||
    spendCapInput.trim() !== initialSpendCap.trim();

  // ── Save handler ─────────────────────────────────────────────────────────────
  const handleSave = async () => {
    setSaving(true);
    setSavingError(null);
    try {
      const patch: Parameters<typeof consoleApi.patchKeyFlags>[1] = {};

      if (inboundSafety !== initialRef.current.inbound_safety_mode) {
        patch.inbound_safety_mode = inboundSafety;
      }
      if (dryRun !== initialRef.current.dry_run) {
        patch.dry_run = dryRun;
      }
      if (toolDrift !== initialRef.current.tool_drift_mode) {
        patch.tool_drift_mode = toolDrift;
      }
      if (allowlistValueKey(allowlist) !== allowlistValueKey(initialRef.current.allowlist)) {
        // Off sends an explicit null (remove the allowlist). On always sends the full
        // list and the mode together so the stored pair can never be half-updated.
        if (allowlist.enabled) {
          patch.destination_allowlist = allowlistEntriesFromText(allowlist.text);
          patch.destination_allowlist_mode = allowlist.mode;
        } else {
          patch.destination_allowlist = null;
        }
      }
      if (traceEnabled !== initialRef.current.trace_enabled) {
        // Recompute products_enabled: v1 rule — 'gateway' is always present; 'trace' toggled.
        const parts = new Set(
          keyData.products_enabled
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        );
        parts.add('gateway');
        if (traceEnabled) {
          parts.add('trace');
        } else {
          parts.delete('trace');
        }
        patch.products_enabled = [...parts].join(',');
      }
      if (spendCapInput.trim() !== initialSpendCap.trim()) {
        const trimmed = spendCapInput.trim();
        if (trimmed === '') {
          // REVIEW.md W-13: clearing the field is the "remove cap" gesture — send
          // an explicit null (server treats null as cap removal). Previously this
          // branch was silently dropped and the old cap kept blocking the key
          // while the form reported success.
          patch.spend_cap_credits = null;
        } else {
          const num = Number(trimmed);
          if (!Number.isFinite(num) || num < 0 || !Number.isInteger(num) || !/^\d+$/.test(trimmed)) {
            setSavingError('Spend cap must be a non-negative whole number (e.g. 1000).');
            setSpendCapInput('');
            setSaving(false);
            return;
          }
          patch.spend_cap_credits = num;
        }
      }

      if (Object.keys(patch).length === 0) {
        setSaving(false);
        return;
      }

      await consoleApi.patchKeyFlags(keyData.key_id, patch);

      // Update the ref so dirty flag clears immediately (before parent re-renders with new keyData)
      initialRef.current = {
        inbound_safety_mode: inboundSafety,
        dry_run: dryRun,
        trace_enabled: traceEnabled,
        tool_drift_mode: toolDrift,
        allowlist,
      };

      setSpendCapInput(spendCapInput.trim());
      onSaved();
    } catch (err) {
      setSavingError(err instanceof Error ? err.message : 'Save failed. Try again.');
    } finally {
      setSaving(false);
    }
  };

  // ── Status dot ───────────────────────────────────────────────────────────────
  const hasBlocks = keyData.blocked_24h > 0;
  const isActive =
    keyData.last_used !== null && keyData.last_used > Date.now() - 7 * 86_400_000;
  const dotColor = isRevoked
    ? 'bg-muted-foreground'
    : hasBlocks
      ? 'bg-amber-500'
      : isActive
        ? 'bg-green-500'
        : 'bg-gray-400';

  // ── Footer sub-text ───────────────────────────────────────────────────────────
  // Third branch (lastSavedAt timestamp) removed — Section 6c replaces it
  let footerSubText: React.ReactNode = null;
  if (savingError) {
    footerSubText = <p className="text-xs text-destructive mt-2">{savingError}</p>;
  } else if (dirty) {
    footerSubText = <p className="text-xs text-muted-foreground mt-2">Unsaved changes</p>;
  }
  // Note: "Last saved by you" ephemeral line removed — Section 6c (Recent activity) replaces it

  // ─────────────────────────────────────────────────────────────────────────────

  return (
    <div className="h-full bg-card border-l border-border flex flex-col" style={{ width: '348px' }}>
      {/* Section 1 — Header */}
      <div className="p-4 flex-shrink-0">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className={cn('inline-block w-2 h-2 rounded-full flex-shrink-0', dotColor)} />
            <span className="font-mono text-[15px] font-semibold text-primary truncate">
              {keyData.name}
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground flex-shrink-0 text-lg leading-none"
            aria-label="Close drawer"
          >
            ✕
          </button>
        </div>
        <p className="text-xs text-muted-foreground mt-1 ml-4">
          Created {new Date(keyData.created_at).toLocaleDateString()} · {keyData.requests.toLocaleString()} requests · Last active{' '}
          {timeAgo(keyData.last_used)}
        </p>
      </div>

      {/* Section 2 — 7-day chart */}
      <div className="h-[60px] px-4 py-2 flex-shrink-0">
        {chartData && chartData.length > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 0, right: 0, bottom: 0, left: 0 }}>
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
              <XAxis dataKey="day" hide />
              <YAxis hide />
              <RechartsTooltip />
              <Bar dataKey="requests" fill="hsl(var(--primary))" radius={[2, 2, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <div className="flex items-center justify-center h-full text-xs text-muted-foreground">
            {chartData === null ? 'Loading...' : 'No data'}
          </div>
        )}
      </div>

      {/* Scrollable middle sections */}
      <div className="flex-1 overflow-y-auto">
        {/* Section 3 — Security settings */}
        <div className="px-4 py-4 space-y-4 border-t border-border">
          {/* Inbound safety */}
          <div className="space-y-1">
            <Label htmlFor="inbound-safety-select">Inbound safety</Label>
            <p className="text-xs text-muted-foreground">
              Action when an inbound request matches a safety pattern.
            </p>
            <select
              id="inbound-safety-select"
              value={inboundSafety}
              onChange={(e) =>
                setInboundSafety(e.target.value as 'BLOCK' | 'REPORT' | 'QUARANTINE')
              }
              className="mt-1 w-full text-sm border border-border rounded-md px-2 py-1.5 bg-background focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="BLOCK">BLOCK</option>
              <option value="REPORT">REPORT</option>
              <option value="QUARANTINE">QUARANTINE</option>
            </select>
          </div>

          {/* Dry run */}
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <Label htmlFor="dry-run-toggle">Dry run mode</Label>
              <Toggle
                id="dry-run-toggle"
                checked={dryRun}
                onChange={(next) => setDryRun(next)}
              />
            </div>
            {dryRun && (
              <div className="mt-2 p-2 bg-amber-50 border border-amber-200 text-amber-900 text-xs rounded">
                Threats will not be blocked. All requests pass through. Use only for testing policy
                rules.
              </div>
            )}
          </div>

          {/* Sphyr Trace */}
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <Label htmlFor="trace-toggle">Sphyr Trace</Label>
              <Toggle
                id="trace-toggle"
                checked={traceEnabled}
                onChange={(next) => setTraceEnabled(next)}
              />
            </div>
            <p className="text-xs text-muted-foreground">
              Enable per-request audit timeline for this key.
            </p>
          </div>
        </div>

        {/* Section 3b — Destination allowlist */}
        <div className="px-4 py-4 border-t border-border">
          <DestinationAllowlistField
            value={allowlist}
            onChange={setAllowlist}
            renderToggle={(toggleProps) => <Toggle {...toggleProps} />}
          />
        </div>

        {/* Section 4 — SDK settings */}
        <div className="px-4 py-4 border-t border-border">
          <div className="space-y-1">
            <Label htmlFor="tool-drift-select">Tool drift</Label>
            <p className="text-xs text-muted-foreground">
              How agents react to tool schema changes from MCP servers.
            </p>
            <select
              id="tool-drift-select"
              value={toolDrift}
              onChange={(e) => setToolDrift(e.target.value as 'LOG' | 'BLOCK')}
              className="mt-1 w-full text-sm border border-border rounded-md px-2 py-1.5 bg-background focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="LOG">LOG</option>
              <option value="BLOCK">BLOCK</option>
            </select>
          </div>
        </div>

        {/* Section 5 — Budget */}
        <div className="px-4 py-4 border-t border-border">
          <div className="space-y-1">
            <Label htmlFor="spend-cap-input">Credit spend cap</Label>
            <Input
              id="spend-cap-input"
              type="number"
              placeholder="Unlimited"
              className="text-right"
              value={spendCapInput}
              onChange={(e) => setSpendCapInput(e.target.value)}
              min={0}
            />
            {keyData.spend_cap_credits !== null && (() => {
              const pct = (keyData.spend_used_credits / keyData.spend_cap_credits) * 100;
              const colorClass = pct >= 95 ? 'text-red-500' : pct >= 80 ? 'text-amber-500' : 'text-muted-foreground';
              return (
                <p className={cn('text-xs', colorClass)}>
                  {keyData.spend_used_credits} / {keyData.spend_cap_credits} credits used
                </p>
              );
            })()}
          </div>
        </div>
      </div>

      {/* Section 6 — Footer (Save) */}
      <div className="px-4 py-3 border-t border-border bg-muted/30 flex-shrink-0">
        <Button
          onClick={() => void handleSave()}
          disabled={!dirty || saving}
          className={cn('w-full', dirty ? 'bg-primary text-primary-foreground' : 'bg-foreground/80 text-background')}
        >
          {saving ? 'Saving…' : 'Save changes'}
        </Button>
        {footerSubText}
      </div>

      {/* Section 6b — Trace link: per-key Trace entry point */}
      {!isRevoked && (
        <div className="px-4 py-2 border-t border-border flex-shrink-0">
          <NavLink
            to={`/trace?key=${encodeURIComponent(keyData.key_id)}`}
            className="text-xs text-primary hover:underline"
          >
            View this key's sessions →
          </NavLink>
        </div>
      )}

      {/* Section 6c — Recent activity: replaces ephemeral "Last saved" footer; renders for revoked keys too */}
      <div className="border-t border-border flex-shrink-0">
        <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wide px-4 pt-3 pb-2">
          Recent activity
        </h3>
        <div className="px-4 pb-3">
          {recentActivity === null && !activityError ? (
            <>
              <Skeleton className="h-4 w-full rounded mb-2" />
              <Skeleton className="h-4 w-full rounded mb-2" />
              <Skeleton className="h-4 w-full rounded mb-2" />
            </>
          ) : activityError ? (
            <p className="text-xs text-destructive">Could not load recent activity.</p>
          ) : recentActivity !== null && recentActivity.length === 0 ? (
            <p className="text-xs text-muted-foreground">No changes recorded</p>
          ) : recentActivity !== null ? (
            <>
              {recentActivity.map((e) => (
                <p key={e.id} className="text-sm mb-1">
                  {humanizeShortAction(e)} ·{' '}
                  <span className="text-xs text-muted-foreground">{timeAgo(e.created_at)}</span>
                </p>
              ))}
            </>
          ) : null}
          <NavLink
            to={`/settings/activity?target_id=${encodeURIComponent(keyData.key_id)}`}
            className="text-xs text-primary hover:underline mt-1 block"
          >
            View all →
          </NavLink>
        </div>
      </div>
      <div className="border-t border-border" />

      {/* Section 7 — Revoke (double border for visual separation) */}
      <div className="px-4 py-4 border-t-2 border-border flex-shrink-0">
        <div className="flex items-center justify-between gap-2">
          <div>
            <p className="text-sm font-medium">Revoke key</p>
            <p className="text-xs text-muted-foreground">Permanently disables this key</p>
          </div>
          <Button
            variant="ghost"
            className="flex-shrink-0 text-destructive bg-destructive/10 hover:bg-destructive/20"
            onClick={() => onRevoke(keyData.name)}
            disabled={isRevoked}
          >
            Revoke…
          </Button>
        </div>
      </div>
    </div>
  );
}

export default KeyDrawer;
