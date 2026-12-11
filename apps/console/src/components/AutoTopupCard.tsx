// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Auto-Topup self-serve billing card.
//
// Cloudflare-dashboard aesthetic (light theme default) per project memory.
// Toggle: project's own button[role=switch] — NOT Shadcn Switch.
// API: consoleApi named methods only.

import { useState, useEffect } from 'react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { consoleApi, type AutoTopupConfig, SessionExpiredError } from '@/lib/api';
import { cn } from '@/lib/utils';

// ─── Minimum recharge amount (mirrors server-side Zod min) ───────────────────
// Server stores toMicro(25_000) = 5_000_000 microcents. UI mirrors for UX only.
const MIN_AMOUNT_CREDITS = 25_000; // $5 at CREDIT_SCALE=200

// ─── Toggle (project-standard button[role=switch], same as SettingsPage.tsx) ─

interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
}

// eslint-disable-next-line max-lines-per-function -- sequential UI state branches; splitting Toggle/form/status fragments would break co-located aria + event wiring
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

// ─── AutoTopupCard ─────────────────────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- UI composes: load/error state, PM-status row, enable-toggle, threshold/amount inputs, sub-minimum validation, consent text, Save/Disable controls, status line; sequential cohesion — splitting breaks co-located state + derived validity guards
export default function AutoTopupCard() {
  const [config, setConfig] = useState<AutoTopupConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [addingCard, setAddingCard] = useState(false);

  // Editable form state — initialised from config on first load
  const [threshold, setThreshold] = useState<string>('');
  const [amount, setAmount] = useState<string>('');
  const [validationError, setValidationError] = useState<string | null>(null);

  // Load config on mount
  useEffect(() => {
    let cancelled = false;
    consoleApi
      .getAutoTopup()
      .then((data) => {
        if (cancelled) return;
        setConfig(data);
        setThreshold(data.thresholdCredits !== null ? String(data.thresholdCredits) : '');
        setAmount(data.amountCredits !== null ? String(data.amountCredits) : '');
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        toast.error('Failed to load auto-topup settings. Please refresh.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Derived: is Save permitted?
  const hasPaymentMethod = config?.paymentMethod !== null && config?.paymentMethod !== undefined;
  const amountNum = parseInt(amount, 10);
  const amountBelowMin = !isNaN(amountNum) && amountNum < MIN_AMOUNT_CREDITS;
  const saveDisabled = saving || !hasPaymentMethod || amountBelowMin || amount === '' || threshold === '';

  // Action: Add payment method (setup Checkout redirect)
  const handleAddCard = async () => {
    setAddingCard(true);
    try {
      const { url } = await consoleApi.setupPaymentMethod();
      window.location.href = url;
    } catch {
      toast.error('Could not start payment method setup. Please try again.');
      setAddingCard(false);
    }
  };

  // Action: Save (PUT /auto-topup)
  const handleSave = async () => {
    setValidationError(null);
    const thresholdNum = parseInt(threshold, 10);
    const rechargeNum = parseInt(amount, 10);

    if (isNaN(rechargeNum) || rechargeNum < MIN_AMOUNT_CREDITS) {
      setValidationError(`Minimum recharge amount is 25,000 credits ($5).`);
      return;
    }
    if (!hasPaymentMethod) return; // guard — button already disabled
    setSaving(true);
    try {
      await consoleApi.setAutoTopup({ thresholdCredits: thresholdNum, amountCredits: rechargeNum });
      toast.success('Auto-topup settings saved.');
      // Refresh to reflect new server state
      const updated = await consoleApi.getAutoTopup();
      setConfig(updated);
    } catch (err: unknown) {
      if (err instanceof SessionExpiredError) {
        window.location.href = '/login';
        return;
      }
      toast.error((err instanceof Error ? err.message : null) ?? 'Failed to save auto-topup settings. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  // Action: Toggle-off (disable)
  const handleToggle = async (next: boolean) => {
    if (!next) {
      // Toggle OFF → disable
      setDisabling(true);
      try {
        await consoleApi.disableAutoTopup();
        toast.success('Auto-topup disabled.');
        const updated = await consoleApi.getAutoTopup();
        setConfig(updated);
      } catch (err: unknown) {
        if (err instanceof SessionExpiredError) {
          window.location.href = '/login';
          return;
        }
        toast.error('Failed to disable auto-topup. Please try again.');
      } finally {
        setDisabling(false);
      }
    }
    // Toggle ON: the user must use the Save button to enable (requires inputs to be set)
  };

  // Action: Disable button (explicit)
  const handleDisable = async () => {
    setDisabling(true);
    try {
      await consoleApi.disableAutoTopup();
      toast.success('Auto-topup disabled.');
      const updated = await consoleApi.getAutoTopup();
      setConfig(updated);
    } catch (err: unknown) {
      if (err instanceof SessionExpiredError) {
        window.location.href = '/login';
        return;
      }
      toast.error('Failed to disable auto-topup. Please try again.');
    } finally {
      setDisabling(false);
    }
  };

  // ── Render ───────────────────────────────────────────────────────────────────

  if (loading) {
    return (
      <div className="space-y-3 mt-6">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-3/4" />
      </div>
    );
  }

  const isEnabled = config?.enabled ?? false;
  const hasFailed = config?.lastStatus === 'failed';

  return (
    <div className="mt-6 space-y-6">
      {/* ── Payment method row ───────────────────────────────────────────── */}
      <div>
        <h3 className="text-sm font-semibold mb-2">Payment method</h3>
        {hasPaymentMethod ? (
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium capitalize">
              {config!.paymentMethod!.brand} &bull;&bull;&bull;&bull; {config!.paymentMethod!.last4}
            </span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={addingCard}
              onClick={() => void handleAddCard()}
            >
              Change card
            </Button>
          </div>
        ) : (
          <div>
            <p className="text-sm text-muted-foreground mb-2">
              No payment method on file. Set up a card to enable auto-topup.
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={addingCard}
              onClick={() => void handleAddCard()}
              aria-label="Set up payment method"
            >
              {addingCard ? 'Redirecting…' : 'Set up card'}
            </Button>
          </div>
        )}
      </div>

      {/* ── Enable toggle ────────────────────────────────────────────────── */}
      <div className="flex items-center gap-3">
        <Toggle
          checked={isEnabled}
          onChange={(next) => void handleToggle(next)}
          disabled={disabling}
          ariaLabel="Auto-topup"
        />
        <span className="text-sm font-medium">
          {isEnabled ? 'Auto-topup is enabled' : 'Auto-topup is disabled'}
        </span>
      </div>

      {/* ── Threshold input ──────────────────────────────────────────────── */}
      <div>
        <label htmlFor="auto-topup-threshold" className="text-sm font-medium block mb-1">
          Threshold (credits)
        </label>
        <input
          id="auto-topup-threshold"
          type="number"
          min={0}
          value={threshold}
          onChange={(e) => setThreshold(e.target.value)}
          placeholder="e.g. 1000"
          className="border border-border rounded-md px-3 py-2 text-sm w-full max-w-xs focus:outline-none focus:ring-2 focus:ring-ring"
        />
        <p className="text-xs text-muted-foreground mt-1">
          Top up when balance falls below this value.
        </p>
      </div>

      {/* ── Recharge amount input ────────────────────────────────────────── */}
      <div>
        <label htmlFor="auto-topup-amount" className="text-sm font-medium block mb-1">
          Recharge amount (credits)
        </label>
        <input
          id="auto-topup-amount"
          type="number"
          min={MIN_AMOUNT_CREDITS}
          value={amount}
          onChange={(e) => {
            setAmount(e.target.value);
            setValidationError(null);
          }}
          placeholder={`Minimum ${MIN_AMOUNT_CREDITS.toLocaleString()} ($5)`}
          aria-label="Recharge amount"
          className="border border-border rounded-md px-3 py-2 text-sm w-full max-w-xs focus:outline-none focus:ring-2 focus:ring-ring"
        />
        {/* Inline validation: sub-minimum message */}
        {(validationError !== null || amountBelowMin) && (
          <p className="text-xs text-destructive mt-1" role="alert">
            {validationError ?? `Minimum recharge amount is 25,000 credits ($5).`}
          </p>
        )}
      </div>

      {/* ── Consent / mandate text ───────────────────────────── */}
      {!hasPaymentMethod && (
        <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-md px-3 py-2">
          A payment method is required before auto-topup can be saved.
        </p>
      )}
      <p className="text-xs text-muted-foreground">
        By enabling auto-topup, you authorize Sphyr to charge your payment method automatically
        when your credit balance falls below the threshold above. You can disable this at any time.
        Charges are non-refundable per the{' '}
        <a href="https://sphyr.io/legal/terms" target="_blank" rel="noopener noreferrer" className="underline">
          Terms of Service §5
        </a>
        .
      </p>

      {/* ── Save button ──────────────────────────────────────────────────── */}
      <div className="flex items-center gap-3">
        <Button
          type="button"
          disabled={saveDisabled}
          onClick={() => void handleSave()}
        >
          {saving ? 'Saving…' : 'Save'}
        </Button>

        {/* Disable button (only shown when enabled) */}
        {isEnabled && (
          <Button
            type="button"
            variant="outline"
            disabled={disabling}
            onClick={() => void handleDisable()}
          >
            {disabling ? 'Disabling…' : 'Disable auto-topup'}
          </Button>
        )}
      </div>

      {/* ── Status line ──────────────────────────────────────────────────── */}
      {config?.lastStatus !== null && config?.lastStatus !== undefined && (
        <div className="flex items-center gap-2">
          <span
            className={cn(
              'text-xs font-medium px-2 py-1 rounded-full',
              hasFailed ? 'bg-red-100 text-red-800' : 'bg-emerald-100 text-emerald-800',
            )}
          >
            {hasFailed
              ? `Last charge failed${config.consecutiveFailures > 0 ? ` (${config.consecutiveFailures} consecutive)` : ''}`
              : 'Last charge succeeded'}
          </span>
        </div>
      )}
    </div>
  );
}
