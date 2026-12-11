// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Add rule dialog — channel / trigger type / scope / conditional fields.
// The trigger_type dropdown gates which conditional fields are visible (no animation).

import { useState } from 'react';
import { toast } from 'sonner';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { consoleApi, type ConsoleWebhookWithDeliveries } from '@/lib/api';
import { useKeys } from '@/hooks/useKeys';
import {
  // All 8 trigger type values from with their humanized labels:
  // BLOCK_RATE_SPIKE → "Block rate spike"
  // FIRST_BLOCK_OF_DAY → "First block of the day"
  // CREDIT_EXPIRY_WARNING → "Credit expiry warning"
  // LOW_BALANCE → "Low balance"
  // KEY_BUDGET_EXCEEDED → "Key budget exceeded"
  // HONEYTOKEN → "Honeytoken detected"
  // KEY_PAUSED → "Key paused"
  // ENTROPY_BLOCKED → "Entropy block"
  TRIGGER_TYPES,
  humanizeTrigger,
  THRESHOLD_TRIGGERS,
  WINDOW_TRIGGERS,
} from '@/lib/triggers';

interface AddRuleDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  destinations: ConsoleWebhookWithDeliveries[];
  onCreated: () => void;
}

// eslint-disable-next-line max-lines-per-function -- channel/trigger/scope selects + 4 conditional fields + validation + submit handler; all share form closure; splitting fragments the conditional-visibility logic
export default function AddRuleDialog({
  open,
  onOpenChange,
  destinations,
  onCreated,
}: Readonly<AddRuleDialogProps>) {
  const { keys } = useKeys();

  const [channelId, setChannelId] = useState('');
  const [triggerType, setTriggerType] = useState('');
  const [scope, setScope] = useState('all');
  const [threshold, setThreshold] = useState<number | ''>('');
  const [windowSec, setWindowSec] = useState<number | ''>('');
  const [dedupWindow, setDedupWindow] = useState<number | ''>('');
  const [submitting, setSubmitting] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const reset = () => {
    setChannelId('');
    setTriggerType('');
    setScope('all');
    setThreshold('');
    setWindowSec('');
    setDedupWindow('');
    setSubmitting(false);
    setErrors({});
  };

  const handleOpenChange = (next: boolean) => {
    if (!next) reset();
    onOpenChange(next);
  };

  const showThreshold = triggerType !== '' && THRESHOLD_TRIGGERS.has(triggerType);
  const showWindow = triggerType !== '' && WINDOW_TRIGGERS.has(triggerType);

  // threshold label/placeholder is trigger-type specific
  const thresholdLabel = (() => {
    if (triggerType === 'CREDIT_EXPIRY_WARNING') return 'Days before expiry';
    if (triggerType === 'LOW_BALANCE') return 'Minimum credit balance';
    if (triggerType === 'KEY_BUDGET_EXCEEDED') return 'Percentage of cap';
    return 'Threshold (blocks)';
  })();
  const thresholdPlaceholder = (() => {
    if (triggerType === 'CREDIT_EXPIRY_WARNING') return '7';
    if (triggerType === 'LOW_BALANCE') return '1000';
    if (triggerType === 'KEY_BUDGET_EXCEEDED') return '80';
    return '10';
  })();

  const validate = (): Record<string, string> => {
    const errs: Record<string, string> = {};
    if (!channelId) errs.channelId = 'Channel is required';
    if (!triggerType) errs.triggerType = 'Trigger type is required';

    if (triggerType === 'BLOCK_RATE_SPIKE') {
      if (threshold === '') errs.threshold = 'Threshold is required for this trigger type.';
      if (windowSec === '') errs.window = 'Window (seconds) is required for this trigger type.';
    } else if (triggerType === 'CREDIT_EXPIRY_WARNING') {
      if (threshold === '') errs.threshold = 'Days before expiry is required.';
    } else if (triggerType === 'LOW_BALANCE') {
      if (threshold === '') errs.threshold = 'Minimum credit balance is required.';
    } else if (triggerType === 'KEY_BUDGET_EXCEEDED') {
      if (threshold === '') {
        errs.threshold = 'Threshold is required for this trigger type.';
      } else if (Number(threshold) < 1 || Number(threshold) > 99) {
        errs.threshold = 'Percentage must be between 1 and 99.';
      }
    }
    return errs;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length > 0) {
      setErrors(errs);
      return;
    }
    setSubmitting(true);
    setErrors({});
    try {
      await consoleApi.createRule({
        channel_id: channelId,
        trigger_type: triggerType,
        key_id: scope === 'all' ? null : scope,
        ...(threshold !== '' ? { threshold_value: Number(threshold) } : {}),
        ...(windowSec !== '' ? { window_seconds: Number(windowSec) } : {}),
        ...(dedupWindow !== '' ? { dedup_window_seconds: Number(dedupWindow) } : {}),
      });
      reset();
      onCreated();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      if (msg.toLowerCase().includes('not found') || msg.includes('404')) {
        toast.error("Destination not found or you don't have access.");
      } else {
        toast.error('Failed to save rule. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const selectClass =
    'w-full border border-input bg-background rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring';
  const labelClass = 'text-xs font-semibold text-muted-foreground';

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add rule</DialogTitle>
          <DialogDescription>
            Choose a destination and the condition that fires the alert.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 mt-2">
          {/* Channel */}
          <div className="space-y-1">
            <Label htmlFor="rule-channel" className={labelClass}>
              Channel
            </Label>
            <select
              id="rule-channel"
              value={channelId}
              onChange={(e) => setChannelId(e.target.value)}
              disabled={submitting}
              className={selectClass}
              aria-label="Notification channel"
            >
              <option value="">Select a destination</option>
              {destinations.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.label ?? d.url}
                </option>
              ))}
            </select>
            {errors.channelId && (
              <p className="text-sm text-destructive mt-1">{errors.channelId}</p>
            )}
          </div>

          {/* Trigger type */}
          <div className="space-y-1">
            <Label htmlFor="rule-trigger" className={labelClass}>
              Trigger type
            </Label>
            <select
              id="rule-trigger"
              value={triggerType}
              onChange={(e) => {
                setTriggerType(e.target.value);
                // Reset conditional fields on trigger change
                setThreshold('');
                setWindowSec('');
              }}
              disabled={submitting}
              className={selectClass}
              aria-label="Trigger type"
            >
              <option value="">Select a trigger</option>
              {TRIGGER_TYPES.map((t) => (
                <option key={t} value={t}>
                  {humanizeTrigger(t)}
                </option>
              ))}
            </select>
            {errors.triggerType && (
              <p className="text-sm text-destructive mt-1">{errors.triggerType}</p>
            )}
          </div>

          {/* Scope */}
          <div className="space-y-1">
            <Label htmlFor="rule-scope" className={labelClass}>
              Scope
            </Label>
            <select
              id="rule-scope"
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              disabled={submitting}
              className={selectClass}
              aria-label="Rule scope"
            >
              <option value="all">All keys</option>
              {(keys ?? []).map((k) => (
                <option key={k.key_id} value={k.key_id}>
                  {k.name || k.key_id.slice(0, 12) + '…'}
                </option>
              ))}
            </select>
          </div>

          {/* Threshold — conditional */}
          {showThreshold && (
            <div className="space-y-1">
              <Label htmlFor="rule-threshold" className={labelClass}>
                {thresholdLabel}
              </Label>
              <Input
                id="rule-threshold"
                type="number"
                min={1}
                max={triggerType === 'KEY_BUDGET_EXCEEDED' ? 99 : undefined}
                placeholder={thresholdPlaceholder}
                value={threshold}
                onChange={(e) =>
                  setThreshold(e.target.value === '' ? '' : Number(e.target.value))
                }
                disabled={submitting}
                aria-describedby={errors.threshold ? 'rule-threshold-error' : undefined}
              />
              {errors.threshold && (
                <p id="rule-threshold-error" className="text-sm text-destructive mt-1">
                  {errors.threshold}
                </p>
              )}
            </div>
          )}

          {/* Window seconds — only BLOCK_RATE_SPIKE */}
          {showWindow && (
            <div className="space-y-1">
              <Label htmlFor="rule-window" className={labelClass}>
                Window (seconds)
              </Label>
              <Input
                id="rule-window"
                type="number"
                min={1}
                placeholder="60"
                value={windowSec}
                onChange={(e) =>
                  setWindowSec(e.target.value === '' ? '' : Number(e.target.value))
                }
                disabled={submitting}
                aria-describedby={errors.window ? 'rule-window-error' : undefined}
              />
              {errors.window && (
                <p id="rule-window-error" className="text-sm text-destructive mt-1">
                  {errors.window}
                </p>
              )}
            </div>
          )}

          {/* Dedup window — always shown */}
          <div className="space-y-1">
            <Label htmlFor="rule-dedup" className={labelClass}>
              Dedup window (seconds)
            </Label>
            <Input
              id="rule-dedup"
              type="number"
              min={1}
              placeholder={triggerType === 'CREDIT_EXPIRY_WARNING' ? '86400' : '300'}
              value={dedupWindow}
              onChange={(e) =>
                setDedupWindow(e.target.value === '' ? '' : Number(e.target.value))
              }
              disabled={submitting}
            />
            <p className="text-xs text-muted-foreground">
              Suppresses repeat alerts within this window.
            </p>
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => handleOpenChange(false)}
              disabled={submitting}
            >
              Discard
            </Button>
            <Button type="submit" variant="default" disabled={submitting}>
              {submitting ? 'Saving…' : 'Save rule'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
