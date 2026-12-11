// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Settings → Notifications UI
// Renders Destinations (PRIMARY FOCAL POINT) + Rules subsections; replaces the prior stub.
// Section layout: Destinations table above Separator, Rules table below.

import { useState, useEffect, useCallback } from 'react';
import { useNavigate, useLocation, NavLink, useSearchParams } from 'react-router';
import {
  Dialog,
  DialogContent,
  DialogTitle,
  DialogDescription,
} from '@/components/ui/dialog';
import { toast } from 'sonner';
import { Plus, Zap, RotateCcw, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  consoleApi,
  SessionExpiredError,
  type ConsoleWebhookWithDeliveries,
  type NotificationRule,
  type AuditEvent,
} from '@/lib/api';
import ActivityFilterBar, { type ActivityFilters } from '@/components/ActivityFilterBar';
import { cn, timeAgo } from '@/lib/utils';
import { humanizeTrigger } from '@/lib/triggers';
import { humanizeAction } from '@/lib/audit-labels';
import { useKeys } from '@/hooks/useKeys';
import { WebhookSecretModal } from '@/components/WebhookSecretModal';
import AddDestinationDialog from '@/components/AddDestinationDialog';
import AddRuleDialog from '@/components/AddRuleDialog';
import DeleteConfirmDialog from '@/components/DeleteConfirmDialog';
import RotateConfirmDialog from '@/components/RotateConfirmDialog';
import AutoTopupCard from '@/components/AutoTopupCard';

// ─── Small inline toggle (same pattern as KeyDrawer.tsx:36-60) ────────────────

interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
}

function Toggle({ checked, onChange, disabled, ariaLabel }: Readonly<ToggleProps>) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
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

// ─── HTTP status color helper ─────────────────────────────────────────────────

function statusCodeClass(code: number | null): string {
  if (code === null) return 'text-muted-foreground italic';
  if (code >= 200 && code < 300) return 'text-emerald-600';
  return 'text-destructive';
}

// ─── BillingTab ─────────────────────────
// Rendered inside SettingsPage when activeTab === 'billing'.
// Reads ?setup=success|cancel from useSearchParams — clears param after showing notice.

function BillingTab() {
  const [searchParams, setSearchParams] = useSearchParams();
  // Snapshot ?setup= on first render. The mount effect below clears the param from the URL,
  // which would otherwise erase the notice on the same re-render — so the banner must read
  // from a state snapshot, not the live searchParams.
  const [setupResult] = useState(() => searchParams.get('setup'));

  // Clear the ?setup= param from URL after first render so back-navigation is clean
  useEffect(() => {
    if (setupResult !== null) {
      const next = new URLSearchParams(searchParams);
      next.delete('setup');
      setSearchParams(next, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []); // intentionally runs once on mount

  return (
    <section className="mt-8">
      <h2 className="text-xl font-semibold">Billing — Auto-Topup</h2>

      {/* ?setup=success notice — card re-fetch inside AutoTopupCard shows new PM */}
      {setupResult === 'success' && (
        <div className="mt-4 text-sm text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-md px-4 py-3">
          Payment method added successfully. Auto-topup can now be configured below.
        </div>
      )}
      {setupResult === 'cancel' && (
        <div className="mt-4 text-sm text-muted-foreground bg-muted border border-border rounded-md px-4 py-3">
          Payment method setup was cancelled. Your settings have not changed.
        </div>
      )}

      {/* AutoTopupCard always mounts fresh — on ?setup=success it will see the new PM via getAutoTopup() */}
      <AutoTopupCard />
    </section>
  );
}

// ─── SettingsPage ─────────────────────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- page composes 5 dialogs + 2 tables + 8 action handlers + Activity tab with useEffect/filter/table inline; tab routing adds URL-driven tab detection, Activity useSearchParams filter state, and audit table with expandable diff rows; splitting fragments the tab-shared state coordination and filter-close lifecycle
export default function SettingsPage() {
  const navigate = useNavigate();
  const { keys } = useKeys();

  // ── Tab detection (path-based — uses useLocation; distinct from useSearchParams filter state) ──
  const location = useLocation();
  const activeTab = location.pathname.endsWith('/activity')
    ? 'activity'
    : location.pathname.endsWith('/privacy')
      ? 'privacy'
      : location.pathname.endsWith('/billing')
        ? 'billing'
        : 'notifications';

  // ── Privacy tab state ──────────────────────────────────────────────────────
  const [privacyMode, setPrivacyMode] = useState<boolean | null>(null);
  const [privacySaving, setPrivacySaving] = useState(false);
  const [privacyDialogOpen, setPrivacyDialogOpen] = useState(false);

  // ── Activity tab state (useSearchParams for filter state — distinct concern from useLocation LOW) ──
  const [searchParams, setSearchParams] = useSearchParams();
  const period = searchParams.get('period') ?? '7d';
  const actionTypes = searchParams.getAll('action_type');
  const targetTypes = searchParams.getAll('target_type');
  const targetId = searchParams.get('target_id') ?? undefined;
  const cursor = searchParams.get('cursor') ?? undefined;

  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [activityLoading, setActivityLoading] = useState(false);
  const [activityError, setActivityError] = useState<string | null>(null);
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);

  // ── Activity fetch effect ────────────────────────────────────────────────────
  useEffect(() => {
    if (activeTab !== 'activity') return;
    const controller = new AbortController();
    setActivityLoading(true);
    setActivityError(null);
    consoleApi
      .listActivity(
        {
          period,
          action_type: actionTypes.length > 0 ? actionTypes : undefined,
          target_type: targetTypes.length > 0 ? targetTypes : undefined,
          target_id: targetId,
          cursor,
        },
        { signal: controller.signal },
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        setEvents(res.events);
        setNextCursor(res.next_cursor);
        setActivityLoading(false);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        setActivityError('Failed to load activity. Refresh to try again.');
        setActivityLoading(false);
      });
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, period, JSON.stringify(actionTypes), JSON.stringify(targetTypes), targetId, cursor]);

  // ── Filter setters — MUST delete cursor on change ──

  const setPeriod = (p: string) => {
    const next = new URLSearchParams(searchParams);
    next.set('period', p);
    next.delete('cursor'); // filter change → page-1 fetch
    setSearchParams(next, { replace: true });
  };

  const setActivityFilters = (f: ActivityFilters) => {
    const next = new URLSearchParams(searchParams);
    next.delete('action_type');
    for (const t of f.action_type ?? []) next.append('action_type', t);
    next.delete('target_type');
    for (const t of f.target_type ?? []) next.append('target_type', t);
    if (f.target_id) next.set('target_id', f.target_id);
    else next.delete('target_id');
    next.delete('cursor'); // filter change → page-1 fetch
    setSearchParams(next, { replace: true });
  };

  // ── Data state ──────────────────────────────────────────────────────────────
  const [destinations, setDestinations] = useState<ConsoleWebhookWithDeliveries[] | null>(null);
  const [rules, setRules] = useState<NotificationRule[] | null>(null);

  // ── UI state ────────────────────────────────────────────────────────────────
  const [expandedDestId, setExpandedDestId] = useState<string | null>(null);
  const [addDestOpen, setAddDestOpen] = useState(false);
  const [addRuleOpen, setAddRuleOpen] = useState(false);
  const [pendingSecret, setPendingSecret] = useState<string | null>(null);
  const [rotateConfirm, setRotateConfirm] = useState<{
    destinationId: string;
    destinationLabel: string;
  } | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<{
    subject: 'destination' | 'rule';
    id: string;
    label: string;
    dependentRules?: NotificationRule[];
  } | null>(null);
  const [testInFlight, setTestInFlight] = useState<Set<string>>(new Set());

  // ── Data fetching ───────────────────────────────────────────────────────────

  const loadData = async (signal?: AbortSignal) => {
    try {
      const [dRes, rRes] = await Promise.all([
        consoleApi.listWebhooks({ signal }),
        consoleApi.listRules({ signal }),
      ]);
      setDestinations(dRes.webhooks);
      setRules(rRes.rules);
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') return;
      if (err instanceof SessionExpiredError) {
        void navigate('/login');
        return;
      }
      toast.error('Failed to load notification settings. Please refresh.');
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // ── Privacy fetch effect ─────────────────────────────────────────────────
  useEffect(() => {
    if (activeTab !== 'privacy') return;
    const controller = new AbortController();
    consoleApi
      .getPrivacyMode({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted) return;
        setPrivacyMode(res.privacy_mode);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        toast.error('Failed to load privacy settings. Please refresh.');
      });
    return () => controller.abort();
  }, [activeTab]);

  // ── Action: Send test ───────────────────────────────────────────────────────

  const handleSendTest = async (id: string) => {
    setTestInFlight((prev) => new Set(prev).add(id));
    try {
      const { status_code } = await consoleApi.testWebhook(id);
      toast.success(`Test delivered (HTTP ${status_code ?? '?'}).`);
    } catch {
      toast.error('Test failed — check the destination URL and try again.');
    } finally {
      setTestInFlight((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  // ── Action: Rotate secret ───────────────────────────────────────────────────

  const handleRotateConfirm = async () => {
    if (!rotateConfirm) return;
    const { secret } = await consoleApi.rotateWebhookSecret(rotateConfirm.destinationId);
    setRotateConfirm(null);
    setPendingSecret(secret);
  };

  // ── Action: Delete destination ──────────────────────────────────────────────

  const handleDeleteDestination = async (id: string) => {
    await consoleApi.deleteWebhook(id);
    setDeleteConfirm(null);
    toast.success('Destination deleted.');
    void loadData();
  };

  // ── Action: Delete rule ─────────────────────────────────────────────────────

  const handleDeleteRule = async (id: string) => {
    await consoleApi.deleteRule(id);
    setDeleteConfirm(null);
    toast.success('Rule deleted.');
    void loadData();
  };

  // ── Action: Toggle rule active ─────────────────────────────────────────────

  const handleToggleRule = async (rule: NotificationRule) => {
    const newActive = rule.active === 1 ? 0 : 1;
    // Optimistic update
    setRules((prev) =>
      prev?.map((r) => (r.id === rule.id ? { ...r, active: newActive } : r)) ?? prev,
    );
    try {
      await consoleApi.patchRule(rule.id, { active: newActive });
    } catch {
      // Revert on error
      setRules((prev) =>
        prev?.map((r) => (r.id === rule.id ? { ...r, active: rule.active } : r)) ?? prev,
      );
      toast.error('Failed to update rule.');
    }
  };

  // ── Action: Toggle privacy mode ────────────────────────────────────────────

  // eslint-disable-next-line max-lines-per-function -- privacy toggle handler; disable path (no dialog) + enable path (dialog guard) + optimistic revert; splitting would fragment the saving/revert state management
  const handlePrivacyToggle = useCallback(async (next: boolean) => {
    if (next) {
      // Toggle ON: open confirmation dialog first — API call deferred to dialog confirm
      setPrivacyDialogOpen(true);
      return;
    }
    // Toggle OFF: immediate — no dialog
    setPrivacySaving(true);
    setPrivacyMode(false); // optimistic
    try {
      await consoleApi.setPrivacyMode(false);
      toast.success('Privacy mode disabled. Destination host and path will be recorded from each agent\'s next session.');
    } catch {
      setPrivacyMode(true); // revert
      toast.error('Failed to update privacy settings — please try again.');
    } finally {
      setPrivacySaving(false);
    }
  }, []);

  const handlePrivacyConfirm = useCallback(async () => {
    setPrivacyDialogOpen(false);
    setPrivacySaving(true);
    setPrivacyMode(true); // optimistic
    try {
      await consoleApi.setPrivacyMode(true);
      toast.success('Privacy mode enabled. Destinations will not be recorded from each agent\'s next session.');
    } catch {
      setPrivacyMode(false); // revert
      toast.error('Failed to update privacy settings — please try again.');
    } finally {
      setPrivacySaving(false);
    }
  }, []);

  // ── Helper: get key name by key_id ─────────────────────────────────────────

  const getKeyName = (keyId: string | null): string => {
    if (!keyId) return 'All keys';
    const k = (keys ?? []).find((key) => key.key_id === keyId);
    return k ? (k.name || keyId.slice(0, 12) + '…') : keyId.slice(0, 12) + '…';
  };

  // ── Helpers: destination status/kind badges ─────────────────────────────────

  const destStatusBadge = (status: string) => {
    if (status === 'active') {
      return (
        <Badge className="text-emerald-700 bg-emerald-50 border-emerald-200">
          Active
        </Badge>
      );
    }
    if (status === 'failing') {
      return (
        <Badge className="text-destructive bg-destructive/10 border-destructive/20">
          Failing
        </Badge>
      );
    }
    return (
      <Badge className="text-muted-foreground bg-muted">Disabled</Badge>
    );
  };

  const destKindBadge = (kind: string) => {
    if (kind === 'slack') {
      return (
        <Badge className="text-sky-700 bg-sky-50 border-sky-200">Slack</Badge>
      );
    }
    return (
      <Badge className="text-muted-foreground bg-muted">Webhook</Badge>
    );
  };

  // ── Helpers: rule trigger display ──────────────────────────────────────────

  const ruleTriggerDisplay = (rule: NotificationRule): string => {
    const label = humanizeTrigger(rule.trigger_type);
    const threshold = rule.threshold_value !== null ? ` > ${rule.threshold_value}` : '';
    const windowStr = rule.window_seconds !== null ? ` / ${rule.window_seconds}s` : '';
    return `${label}${threshold}${windowStr}`;
  };

  // humanizeAction imported from @/lib/audit-labels (shared module — single source of truth)

  // ── Render diff for expanded row ─────────────────────────────────────────────

  const renderDiff = (e: AuditEvent) => {
    const payload = e.payload;
    const diff = Array.isArray(payload.diff)
      ? (payload.diff as Array<{ field: string; old: unknown; new: unknown }>)
      : null;

    if (diff !== null) {
      return (
        <table className="w-full text-xs font-mono">
          <thead>
            <tr>
              <th className="text-left text-xs font-semibold text-muted-foreground uppercase tracking-wide pb-1 pr-4">Field</th>
              <th className="text-left text-xs font-semibold text-muted-foreground uppercase tracking-wide pb-1 pr-4">Before</th>
              <th className="text-left text-xs font-semibold text-muted-foreground uppercase tracking-wide pb-1">After</th>
            </tr>
          </thead>
          <tbody>
            {diff.map((entry) => {
              const isSecretRotated = entry.field === 'secret_rotated';
              return (
                <tr key={entry.field} className="border-t border-border/30">
                  <td className="py-1 pr-4 text-muted-foreground">{entry.field}</td>
                  {isSecretRotated ? (
                    <>
                      <td className="py-1 pr-4 text-muted-foreground italic" aria-label="Secret rotated">—</td>
                      <td className="py-1 text-muted-foreground italic" aria-label="Secret rotated">—</td>
                    </>
                  ) : (
                    <>
                      <td className="py-1 pr-4 text-destructive/80">{String(entry.old ?? '—')}</td>
                      <td className="py-1 text-emerald-700">{String(entry.new ?? '—')}</td>
                    </>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      );
    }

    // For trace.* events or entries without diff: flat key:value list
    return (
      <div className="text-xs font-mono text-muted-foreground">
        {Object.entries(payload).map(([k, v]) => (
          <div key={k}>{k}: {String(v)}</div>
        ))}
      </div>
    );
  };

  const hasActiveFilters = actionTypes.length > 0 || targetTypes.length > 0 || !!targetId;

  // ─────────────────────────────────────────────────────────────────────────────

  return (
    <TooltipProvider>
      <div className="px-6 py-6 max-w-5xl mx-auto">
        <h1 className="text-2xl font-semibold">Settings</h1>

        {/* ── Tab bar (URL-driven via useLocation) ─────────────────── */}
        <nav aria-label="Settings navigation" className="flex gap-0 border-b border-border mt-6 mb-0">
          <NavLink
            to="/settings"
            end
            className={cn(
              'px-4 py-2 text-sm font-semibold border-b-2 -mb-px transition-colors',
              activeTab === 'notifications'
                ? 'border-primary text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
            aria-current={activeTab === 'notifications' ? 'page' : undefined}
          >
            Notifications
          </NavLink>
          <NavLink
            to="/settings/activity"
            className={cn(
              'px-4 py-2 text-sm font-semibold border-b-2 -mb-px transition-colors',
              activeTab === 'activity'
                ? 'border-primary text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
            aria-current={activeTab === 'activity' ? 'page' : undefined}
          >
            Activity
          </NavLink>
          <NavLink
            to="/settings/privacy"
            className={cn(
              'px-4 py-2 text-sm font-semibold border-b-2 -mb-px transition-colors',
              activeTab === 'privacy'
                ? 'border-primary text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
            aria-current={activeTab === 'privacy' ? 'page' : undefined}
          >
            Privacy
          </NavLink>
          <NavLink
            to="/settings/billing"
            className={cn(
              'px-4 py-2 text-sm font-semibold border-b-2 -mb-px transition-colors',
              activeTab === 'billing'
                ? 'border-primary text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
            aria-current={activeTab === 'billing' ? 'page' : undefined}
          >
            Billing
          </NavLink>
        </nav>

        {/* ── Notifications tab (path /settings — existing content) ── */}
        {activeTab === 'notifications' && (
        <section className="mt-8">
          {/* ── Destinations subsection (PRIMARY FOCAL POINT) ──────────────── */}
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-semibold">Destinations</h2>
            <Button
              variant="default"
              size="sm"
              onClick={() => setAddDestOpen(true)}
              aria-label="Add destination"
            >
              <Plus className="size-4 mr-1" aria-hidden="true" />
              Add destination
            </Button>
          </div>

          {/* Destinations table */}
          {destinations === null ? (
            <div className="space-y-2">
              <Skeleton className="h-16 w-full" />
              <Skeleton className="h-16 w-full" />
            </div>
          ) : destinations.length === 0 ? (
            <div className="text-center py-12 border rounded-lg bg-card">
              <p className="text-sm font-semibold">No destinations yet</p>
              <p className="text-sm text-muted-foreground mt-1">
                Add a Slack channel or webhook URL to start receiving alerts.
              </p>
              <Button
                variant="default"
                size="sm"
                className="mt-4"
                onClick={() => setAddDestOpen(true)}
                aria-label="Add your first destination"
              >
                <Plus className="size-4 mr-1" aria-hidden="true" />
                Add destination
              </Button>
            </div>
          ) : (
            <div className="border rounded-lg overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b bg-muted/40">
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Label / URL
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Kind
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Last delivery
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Status
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {destinations.map((dest) => (
                    <>
                      <tr
                        key={dest.id}
                        className="border-b last:border-b-0 hover:bg-muted/20 cursor-pointer"
                        onClick={(e) => {
                          // Don't toggle if clicking action buttons
                          if ((e.target as HTMLElement).closest('button')) return;
                          setExpandedDestId((prev) => (prev === dest.id ? null : dest.id));
                        }}
                        aria-expanded={expandedDestId === dest.id}
                      >
                        <td className="px-4 py-3">
                          <span
                            className="block max-w-[200px] truncate"
                            title={dest.label ?? dest.url}
                          >
                            {dest.label ?? dest.url}
                          </span>
                        </td>
                        <td className="px-4 py-3">{destKindBadge(dest.kind)}</td>
                        <td className="px-4 py-3">
                          {dest.last_delivery_at !== null ? (
                            <span
                              title={new Date(dest.last_delivery_at).toISOString()}
                              className="text-sm"
                            >
                              {timeAgo(dest.last_delivery_at)}{' '}
                              {dest.last_delivery_status !== null && (
                                <span className={statusCodeClass(dest.last_delivery_status)}>
                                  ({dest.last_delivery_status})
                                </span>
                              )}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3">{destStatusBadge(dest.status)}</td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-1">
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`Send test for ${dest.label ?? dest.url}`}
                                  disabled={testInFlight.has(dest.id)}
                                  onClick={() => void handleSendTest(dest.id)}
                                >
                                  <Zap className="size-4" aria-hidden="true" />
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Send test</TooltipContent>
                            </Tooltip>

                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`Rotate secret for ${dest.label ?? dest.url}`}
                                  onClick={() =>
                                    setRotateConfirm({
                                      destinationId: dest.id,
                                      destinationLabel: dest.label ?? dest.url,
                                    })
                                  }
                                >
                                  <RotateCcw className="size-4" aria-hidden="true" />
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Rotate</TooltipContent>
                            </Tooltip>

                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`Delete destination ${dest.label ?? dest.url}`}
                                  onClick={() => {
                                    const dependentRules = (rules ?? []).filter(
                                      (r) => r.channel_id === dest.id,
                                    );
                                    setDeleteConfirm({
                                      subject: 'destination',
                                      id: dest.id,
                                      label: dest.label ?? dest.url,
                                      dependentRules,
                                    });
                                  }}
                                >
                                  <Trash2 className="size-4" aria-hidden="true" />
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Delete</TooltipContent>
                            </Tooltip>
                          </div>
                        </td>
                      </tr>

                      {/* Recent Deliveries sub-view */}
                      {expandedDestId === dest.id && (
                        <tr key={`${dest.id}-deliveries`} className="bg-muted/10">
                          <td colSpan={5} className="px-6 py-4">
                            <p className="text-xs font-semibold text-muted-foreground mb-2">
                              Recent Deliveries
                            </p>
                            {dest.recent_deliveries.length === 0 ? (
                              <div className="text-sm text-muted-foreground py-2">
                                <p className="font-semibold">No deliveries yet</p>
                                <p>Deliveries appear here after your first test or triggered alert.</p>
                              </div>
                            ) : (
                              <table className="w-full text-sm">
                                <thead>
                                  <tr>
                                    <th className="text-left text-xs font-semibold text-muted-foreground pb-1">
                                      Event
                                    </th>
                                    <th className="text-left text-xs font-semibold text-muted-foreground pb-1">
                                      Status
                                    </th>
                                    <th className="text-left text-xs font-semibold text-muted-foreground pb-1">
                                      Delivered
                                    </th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {dest.recent_deliveries.map((d) => (
                                    <tr key={d.id} className="border-t border-border/40">
                                      <td className="py-1 pr-4">{d.event}</td>
                                      <td className={cn('py-1 pr-4', statusCodeClass(d.status_code))}>
                                        {d.status_code ?? 'timeout'}
                                      </td>
                                      <td
                                        className="py-1"
                                        title={new Date(d.delivered_at).toISOString()}
                                      >
                                        {timeAgo(d.delivered_at)}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            )}
                          </td>
                        </tr>
                      )}
                    </>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* ── Separator ────────────────────────────────────────────────────── */}
          <Separator className="my-12" />

          {/* ── Rules subsection ─────────────────────────────────────────────── */}
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-semibold">Rules</h2>
            <Button
              variant="default"
              size="sm"
              onClick={() => setAddRuleOpen(true)}
              aria-label="Add rule"
            >
              <Plus className="size-4 mr-1" aria-hidden="true" />
              Add rule
            </Button>
          </div>

          {/* Rules table */}
          {rules === null ? (
            <div className="space-y-2">
              <Skeleton className="h-14 w-full" />
              <Skeleton className="h-14 w-full" />
            </div>
          ) : rules.length === 0 ? (
            <div className="text-center py-12 border rounded-lg bg-card">
              <p className="text-sm font-semibold">No rules yet</p>
              <p className="text-sm text-muted-foreground mt-1">
                Create a rule to get notified when security events occur.
              </p>
              <Button
                variant="default"
                size="sm"
                className="mt-4"
                onClick={() => setAddRuleOpen(true)}
                aria-label="Add your first rule"
              >
                <Plus className="size-4 mr-1" aria-hidden="true" />
                Add rule
              </Button>
            </div>
          ) : (
            <div className="border rounded-lg overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b bg-muted/40">
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Trigger
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Scope
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Channel
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Active
                    </th>
                    <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id} className="border-b last:border-b-0 hover:bg-muted/20">
                      <td className="px-4 py-3">{ruleTriggerDisplay(rule)}</td>
                      <td className="px-4 py-3">{getKeyName(rule.key_id)}</td>
                      <td className="px-4 py-3">
                        {rule.channel?.label ?? rule.channel?.url_host ?? '—'}
                      </td>
                      <td className="px-4 py-3">
                        <Toggle
                          checked={rule.active === 1}
                          onChange={() => void handleToggleRule(rule)}
                          ariaLabel={`Toggle active for ${humanizeTrigger(rule.trigger_type)} rule`}
                        />
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1">
                          {/* v1: Edit action deferred — use delete + recreate; patchRule endpoint exists for future Edit dialog */}
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                aria-label={`Delete rule ${humanizeTrigger(rule.trigger_type)}`}
                                onClick={() =>
                                  setDeleteConfirm({
                                    subject: 'rule',
                                    id: rule.id,
                                    label: humanizeTrigger(rule.trigger_type),
                                  })
                                }
                              >
                                <Trash2 className="size-4" aria-hidden="true" />
                              </Button>
                            </TooltipTrigger>
                            <TooltipContent>Delete</TooltipContent>
                          </Tooltip>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        )} {/* end activeTab === 'notifications' */}

        {/* ── Activity tab (path /settings/activity — useSearchParams for filter state) ── */}
        {activeTab === 'activity' && (
          <div className="mt-6">
            {/* Filter bar */}
            <ActivityFilterBar
              period={period}
              filters={{
                action_type: actionTypes.length > 0 ? actionTypes : undefined,
                target_type: targetTypes.length > 0 ? targetTypes : undefined,
                target_id: targetId,
              }}
              onPeriodChange={setPeriod}
              onFiltersChange={setActivityFilters}
            />

            {/* Activity table */}
            <div className="mt-4">
              {activityLoading ? (
                <div className="space-y-2">
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                  <Skeleton className="h-16 w-full" />
                </div>
              ) : activityError !== null ? (
                <p className="text-sm text-destructive py-4">{activityError}</p>
              ) : events.length === 0 ? (
                <div className="text-center py-12 border rounded-lg bg-card">
                  {hasActiveFilters ? (
                    <>
                      <p className="text-sm font-semibold">No matching events</p>
                      <p className="text-sm text-muted-foreground mt-1">No events match the current filters.</p>
                      <button
                        type="button"
                        className="mt-2 text-sm text-primary hover:underline"
                        onClick={() => {
                          const next = new URLSearchParams();
                          if (searchParams.get('period')) next.set('period', searchParams.get('period')!);
                          setSearchParams(next, { replace: true });
                        }}
                      >
                        Clear filters
                      </button>
                    </>
                  ) : (
                    <>
                      <p className="text-sm font-semibold">No activity</p>
                      <p className="text-sm text-muted-foreground mt-1">No changes were recorded in this time range.</p>
                    </>
                  )}
                </div>
              ) : (
                <div className="border rounded-lg overflow-hidden">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b bg-muted/40">
                        <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">Timestamp</th>
                        <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">Actor</th>
                        <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">Action</th>
                        <th className="text-left px-4 py-2 text-xs font-semibold text-muted-foreground">Resource</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.map((e) => (
                        <>
                          <tr
                            key={e.id}
                            className="border-b last:border-b-0 hover:bg-muted/50 cursor-pointer"
                            onClick={() => setExpandedRow((prev) => (prev === e.id ? null : e.id))}
                            aria-expanded={expandedRow === e.id}
                          >
                            <td className="px-4 py-3">
                              <span
                                title={new Date(e.created_at).toISOString()}
                                className="text-sm"
                              >
                                {timeAgo(e.created_at)}
                              </span>
                            </td>
                            <td className="px-4 py-3">
                              <div className="flex items-center gap-2">
                                <img
                                  src={e.actor.avatar_url}
                                  alt={e.actor.github_login}
                                  className="w-5 h-5 rounded-full"
                                />
                                <span>{e.actor.github_login}</span>
                              </div>
                            </td>
                            <td className="px-4 py-3">{humanizeAction(e)}</td>
                            <td className="px-4 py-3">
                              {e.target_current_label !== null ? (
                                <NavLink
                                  to={`/keys?q=${encodeURIComponent(e.target_current_label)}`}
                                  className="text-primary hover:underline"
                                >
                                  {e.target_current_label}
                                </NavLink>
                              ) : e.target_label !== null ? (
                                <span className="line-through text-muted-foreground">{e.target_label}</span>
                              ) : (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </td>
                          </tr>

                          {/* Expanded diff row */}
                          {expandedRow === e.id && (
                            <tr key={`${e.id}-expanded`} className="bg-muted/30">
                              <td colSpan={4} className="px-4 py-3 border-t border-border/50">
                                {renderDiff(e)}
                              </td>
                            </tr>
                          )}
                        </>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {/* Load more pagination */}
              {nextCursor !== null && !activityLoading && (
                <div className="mt-3 text-center">
                  <button
                    type="button"
                    className="text-sm text-primary hover:underline"
                    onClick={() => {
                      const next = new URLSearchParams(searchParams);
                      next.set('cursor', nextCursor);
                      setSearchParams(next, { replace: true });
                    }}
                  >
                    Load more
                  </button>
                </div>
              )}
            </div>
          </div>
        )} {/* end activeTab === 'activity' */}

        {/* ── Privacy tab (path /settings/privacy — SC-2) ────────────── */}
        {activeTab === 'privacy' && (
          <section className="mt-8">
            <h2 className="text-xl font-semibold">Privacy Mode</h2>
            <div className="mt-6">
              <div className="flex items-center gap-3">
                <Toggle
                  checked={privacyMode === true}
                  onChange={(next) => void handlePrivacyToggle(next)}
                  disabled={privacySaving || privacyMode === null}
                  ariaLabel="Hide destination data"
                />
                <span className="text-sm font-medium">Hide destination data</span>
              </div>
              <p className="mt-3 text-sm text-muted-foreground">
                Effect takes place at each agent&apos;s next session (up to ~30 min). Destinations recorded while privacy mode was on are permanently removed and cannot be recovered. Any rows written by in-flight sessions during the session-cache window are scrubbed by the 2-hour privacy-scrub cron — worst-case plaintext residency is bounded by the session refresh plus ~2 hours. The Trace view may need a refresh to reflect a just-changed privacy state.
              </p>
            </div>
          </section>
        )} {/* end activeTab === 'privacy' */}

        {/* ── Billing tab (path /settings/billing — R9) ──────────────── */}
        {activeTab === 'billing' && (
          <BillingTab />
        )} {/* end activeTab === 'billing' */}

        {/* ── Modal composition (outside table flow) ──────────────────────────── */}

        {/* Add destination */}
        <AddDestinationDialog
          open={addDestOpen}
          onOpenChange={setAddDestOpen}
          onCreated={(secret) => {
            setAddDestOpen(false);
            setPendingSecret(secret);
          }}
        />

        {/* Add rule */}
        <AddRuleDialog
          open={addRuleOpen}
          onOpenChange={setAddRuleOpen}
          destinations={destinations ?? []}
          onCreated={() => {
            setAddRuleOpen(false);
            toast.success('Rule saved.');
            void loadData();
          }}
        />

        {/* Rotate confirm */}
        {rotateConfirm !== null && (
          <RotateConfirmDialog
            open={rotateConfirm !== null}
            onOpenChange={(open) => {
              if (!open) setRotateConfirm(null);
            }}
            destinationLabel={rotateConfirm.destinationLabel}
            onConfirm={() => handleRotateConfirm()}
          />
        )}

        {/* Delete confirm */}
        {deleteConfirm !== null && (
          <DeleteConfirmDialog
            open={deleteConfirm !== null}
            onOpenChange={(open) => {
              if (!open) setDeleteConfirm(null);
            }}
            subject={deleteConfirm.subject}
            subjectLabel={deleteConfirm.label}
            dependentRules={deleteConfirm.dependentRules}
            onConfirm={() => {
              if (deleteConfirm.subject === 'destination') {
                return handleDeleteDestination(deleteConfirm.id);
              }
              return handleDeleteRule(deleteConfirm.id);
            }}
          />
        )}

        {/* WebhookSecretModal (reveal-once) — for both Add destination + Rotate flows */}
        <WebhookSecretModal
          secret={pendingSecret}
          onClose={() => {
            setPendingSecret(null);
            void loadData();
          }}
        />

        {/* PrivacyModeEnableDialog — confirm before enabling privacy mode (one click, no type-to-confirm) */}
        <Dialog open={privacyDialogOpen} onOpenChange={(open) => { if (!open) setPrivacyDialogOpen(false); }}>
          <DialogContent>
            <DialogTitle>Enable privacy mode?</DialogTitle>
            <DialogDescription>
              All stored destinations for your account will be permanently removed. This cannot be undone. New requests will not record destination host or path from each agent&apos;s next session (up to 30 min).
            </DialogDescription>
            <div className="flex justify-end gap-2 mt-4">
              <Button
                variant="outline"
                onClick={() => setPrivacyDialogOpen(false)}
              >
                Keep destinations
              </Button>
              <Button
                variant="destructive"
                onClick={() => void handlePrivacyConfirm()}
              >
                Enable privacy mode
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </TooltipProvider>
  );
}
