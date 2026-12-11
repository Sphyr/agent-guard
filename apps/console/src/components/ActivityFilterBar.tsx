// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Filter bar for the Settings → Activity tab.
// Mirrors the FilterBar.tsx two-step popover structure exactly; no key selector needed here.
// 11 action_type values include channel.secret_rotated HIGH (Cursor).

import { useState } from 'react';
import { cn } from '@/lib/utils';
import { FilterChip } from '@/components/FilterChip';
import { Popover, PopoverTrigger, PopoverContent } from '@/components/ui/popover';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface ActivityFilters {
  action_type?: string[];
  target_type?: string[];
  target_id?: string;
}

interface Props {
  period: string;
  filters: ActivityFilters;
  onPeriodChange: (p: string) => void;
  onFiltersChange: (f: ActivityFilters) => void;
}

// ─── Constants ────────────────────────────────────────────────────────────────

// 11 entries HIGH (Cursor) — channel.secret_rotated added alongside the 10 base action types
const ACTION_TYPE_VALUES = [
  'key.created',
  'key.revoked',
  'key.flags_patched',
  'channel.created',
  'channel.deleted',
  'channel.secret_rotated',
  'rule.created',
  'rule.patched',
  'rule.deleted',
  'trace.sessions_listed',
  'trace.session_viewed',
] as const;

// Humanized labels Action Type Humanized Labels table
// channel.secret_rotated label added HIGH (Cursor)
const ACTION_TYPE_LABELS: Record<string, string> = {
  'key.created': 'Key created',
  'key.revoked': 'Key revoked',
  'key.flags_patched': 'Patched flags',
  'channel.created': 'Destination added',
  'channel.deleted': 'Destination removed',
  'channel.secret_rotated': 'Rotated channel secret',
  'rule.created': 'Rule created',
  'rule.patched': 'Rule updated',
  'rule.deleted': 'Rule deleted',
  'trace.sessions_listed': 'Viewed sessions',
  'trace.session_viewed': 'Viewed session',
};

const TARGET_TYPE_VALUES = ['key', 'channel', 'rule', 'trace', 'session'] as const;

const FIELDS = ['Action type', 'Target type'] as const;
type FieldName = (typeof FIELDS)[number];

const PERIODS = ['24h', '7d', '30d', '90d', 'Custom...'] as const;

// ─── ActivityFilterBar component ──────────────────────────────────────────────

// eslint-disable-next-line max-lines-per-function -- two-step popover (field → value) for 2 fields, chip rendering for repeatable dims, and period segmented control share filters closure; splitting fragments state propagation back to onFiltersChange
export default function ActivityFilterBar({ period, filters, onPeriodChange, onFiltersChange }: Props) {
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [step, setStep] = useState<'field' | FieldName>('field');
  const [pendingActionTypes, setPendingActionTypes] = useState<string[]>([]);
  const [pendingTargetTypes, setPendingTargetTypes] = useState<string[]>([]);

  const handleOpenChange = (open: boolean) => {
    setPopoverOpen(open);
    if (open) {
      setStep('field');
      setPendingActionTypes([]);
      setPendingTargetTypes([]);
    }
  };

  const handleFieldSelect = (field: FieldName) => {
    setStep(field);
    if (field === 'Action type') setPendingActionTypes(filters.action_type ?? []);
    if (field === 'Target type') setPendingTargetTypes(filters.target_type ?? []);
  };

  const toggleMultiValue = (
    value: string,
    current: string[],
    setter: React.Dispatch<React.SetStateAction<string[]>>,
  ) => {
    setter(
      current.includes(value) ? current.filter((v) => v !== value) : [...current, value],
    );
  };

  const handleApply = () => {
    if (step === 'Action type') {
      onFiltersChange({
        ...filters,
        action_type: pendingActionTypes.length > 0 ? pendingActionTypes : undefined,
      });
    } else if (step === 'Target type') {
      onFiltersChange({
        ...filters,
        target_type: pendingTargetTypes.length > 0 ? pendingTargetTypes : undefined,
      });
    }
    setPopoverOpen(false);
  };

  const removeChip = (field: 'action_type' | 'target_type' | 'target_id', value?: string) => {
    if (field === 'target_id') {
      const { target_id: _dropped, ...rest } = filters;
      onFiltersChange(rest);
      return;
    }
    const current = (filters[field] ?? []) as string[];
    const next = value ? current.filter((v) => v !== value) : [];
    if (next.length === 0) {
      const updated = { ...filters };
      delete updated[field];
      onFiltersChange(updated);
    } else {
      onFiltersChange({ ...filters, [field]: next });
    }
  };

  // ─── Chip list ──────────────────────────────────────────────────────────────

  const chips: { label: string; onRemove: () => void }[] = [];
  for (const v of filters.action_type ?? []) {
    chips.push({
      label: ACTION_TYPE_LABELS[v] ?? v,
      onRemove: () => removeChip('action_type', v),
    });
  }
  for (const v of filters.target_type ?? []) {
    chips.push({ label: `Target: ${v}`, onRemove: () => removeChip('target_type', v) });
  }
  if (filters.target_id) {
    chips.push({
      label: `Key: ${filters.target_id}`,
      onRemove: () => removeChip('target_id'),
    });
  }

  // ─── Popover step content ───────────────────────────────────────────────────

  const renderStepContent = () => {
    if (step === 'field') {
      return (
        <div className="flex flex-col gap-1">
          {FIELDS.map((field) => (
            <button
              key={field}
              type="button"
              className="w-full text-left px-2 py-1.5 text-sm rounded hover:bg-muted transition-colors"
              onClick={() => handleFieldSelect(field)}
            >
              {field}
            </button>
          ))}
        </div>
      );
    }

    if (step === 'Action type') {
      return (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground mb-1 font-medium">Select action types</p>
          {ACTION_TYPE_VALUES.map((v) => (
            <label key={v} className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={pendingActionTypes.includes(v)}
                onChange={() => toggleMultiValue(v, pendingActionTypes, setPendingActionTypes)}
                aria-label={ACTION_TYPE_LABELS[v] ?? v}
              />
              {ACTION_TYPE_LABELS[v] ?? v}
            </label>
          ))}
          <button
            type="button"
            className="mt-2 w-full text-center text-xs bg-primary text-primary-foreground rounded px-2 py-1"
            onClick={handleApply}
          >
            Apply
          </button>
        </div>
      );
    }

    if (step === 'Target type') {
      return (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground mb-1 font-medium">Select target types</p>
          {TARGET_TYPE_VALUES.map((v) => (
            <label key={v} className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={pendingTargetTypes.includes(v)}
                onChange={() => toggleMultiValue(v, pendingTargetTypes, setPendingTargetTypes)}
                aria-label={v}
              />
              {v}
            </label>
          ))}
          <button
            type="button"
            className="mt-2 w-full text-center text-xs bg-primary text-primary-foreground rounded px-2 py-1"
            onClick={handleApply}
          >
            Apply
          </button>
        </div>
      );
    }

    return null;
  };

  // ─── Render ─────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-wrap items-center gap-2 py-3 px-4 border-b border-border">
      {/* Period segmented control */}
      <div className="inline-flex rounded-lg border border-border overflow-hidden">
        {PERIODS.map((p) => (
          <button
            key={p}
            type="button"
            className={cn(
              'px-3 py-1.5 text-xs font-medium transition-colors',
              p === period
                ? 'bg-primary text-primary-foreground'
                : 'bg-background text-muted-foreground hover:text-foreground hover:bg-muted',
            )}
            onClick={() => onPeriodChange(p)}
            aria-pressed={p === period ? 'true' : 'false'}
          >
            {p}
          </button>
        ))}
      </div>

      {/* + Filter popover */}
      <Popover open={popoverOpen} onOpenChange={handleOpenChange}>
        <PopoverTrigger asChild>
          <button
            type="button"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-border text-xs font-medium hover:bg-muted transition-colors"
          >
            + Filter
          </button>
        </PopoverTrigger>
        <PopoverContent>{renderStepContent()}</PopoverContent>
      </Popover>

      {/* Active filter chips */}
      {chips.map((chip) => (
        <FilterChip key={chip.label} label={chip.label} onRemove={chip.onRemove} />
      ))}
    </div>
  );
}
