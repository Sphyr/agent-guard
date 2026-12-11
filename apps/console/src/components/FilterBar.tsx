import { useState } from 'react';
import { cn } from '@/lib/utils';
import { useKeys } from '@/hooks/useKeys';
import { FilterChip } from '@/components/FilterChip';
import { Popover, PopoverTrigger, PopoverContent } from '@/components/ui/popover';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface ActiveFilters {
  key?: string[];
  outcome?: string[];
  category?: string[];
  risk_gte?: number;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const PERIODS = ['1h', '24h', '7d', '30d', 'Custom...'] as const;

const OUTCOMES = [
  'ALLOWED',
  'BLOCKED',
  'DRY_RUN_BLOCKED',
  'ERR_BLOCK',
  'HONEYTOKEN',
  'QUOTA_EXCEEDED',
  'FORMAT_ERROR',
] as const;

const CATEGORIES = [
  'rate_budget',
  'auth_session',
  'ssrf_url',
  'exfiltration',
  'inbound_safety',
] as const;

const FIELDS = ['Key', 'Outcome', 'Category', 'Risk score'] as const;

type FieldName = (typeof FIELDS)[number];

// ─── FilterBar component ──────────────────────────────────────────────────────

interface FilterBarProps {
  filters: ActiveFilters;
  onFiltersChange: (f: ActiveFilters) => void;
  period: string;
  onPeriodChange: (p: string) => void;
}

// eslint-disable-next-line max-lines-per-function -- two-step popover (field → value) for 4 fields, chip rendering for repeatable dimensions, Any block synonym handler, and FilterChip removal handlers share filters closure; splitting fragments state propagation back to onFiltersChange
export function FilterBar({ filters, onFiltersChange, period, onPeriodChange }: FilterBarProps) {
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [step, setStep] = useState<'field' | FieldName>('field');
  // Pending selections for multi-value fields (committed on Apply)
  const [pendingKeys, setPendingKeys] = useState<string[]>([]);
  const [pendingOutcomes, setPendingOutcomes] = useState<string[]>([]);
  const [pendingCategories, setPendingCategories] = useState<string[]>([]);
  const [pendingRisk, setPendingRisk] = useState('');

  const { keys } = useKeys();

  const handleOpenChange = (open: boolean) => {
    setPopoverOpen(open);
    if (open) {
      // Reset step and pending state on open
      setStep('field');
      setPendingKeys([]);
      setPendingOutcomes([]);
      setPendingCategories([]);
      setPendingRisk('');
    }
  };

  const handleFieldSelect = (field: FieldName) => {
    setStep(field);
    // Seed pending from current filters
    if (field === 'Key') setPendingKeys(filters.key ?? []);
    if (field === 'Outcome') setPendingOutcomes(filters.outcome ?? []);
    if (field === 'Category') setPendingCategories(filters.category ?? []);
    if (field === 'Risk score') setPendingRisk(filters.risk_gte !== undefined ? String(filters.risk_gte) : '');
  };

  const handleApply = () => {
    if (step === 'Key') {
      onFiltersChange({ ...filters, key: pendingKeys.length > 0 ? pendingKeys : undefined });
    } else if (step === 'Outcome') {
      onFiltersChange({ ...filters, outcome: pendingOutcomes.length > 0 ? pendingOutcomes : undefined });
    } else if (step === 'Category') {
      onFiltersChange({ ...filters, category: pendingCategories.length > 0 ? pendingCategories : undefined });
    } else if (step === 'Risk score') {
      const val = parseInt(pendingRisk, 10);
      onFiltersChange({ ...filters, risk_gte: !isNaN(val) ? val : undefined });
    }
    setPopoverOpen(false);
  };

  const handleAnyBlock = () => {
    // 'Any block' writes single synonym outcome=BLOCKED — backend expands to 6 codes server-side MEDIUM 2
    onFiltersChange({ ...filters, outcome: ['BLOCKED'] });
    setPopoverOpen(false);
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

  const removeChip = (dimension: keyof ActiveFilters, value?: string) => {
    if (dimension === 'risk_gte') {
      const { risk_gte: _dropped, ...rest } = filters;
      onFiltersChange(rest);
      return;
    }
    const current = (filters[dimension] ?? []) as string[];
    const next = value ? current.filter((v) => v !== value) : [];
    if (next.length === 0) {
      const updated = { ...filters };
      delete updated[dimension];
      onFiltersChange(updated);
    } else {
      onFiltersChange({ ...filters, [dimension]: next });
    }
  };

  // ─── Chip list ──────────────────────────────────────────────────────────────

  const chips: { label: string; onRemove: () => void }[] = [];
  for (const k of filters.key ?? []) {
    const keyName = keys?.find((key) => key.key_id === k)?.name ?? k;
    chips.push({ label: `Key: ${keyName}`, onRemove: () => removeChip('key', k) });
  }
  for (const o of filters.outcome ?? []) {
    chips.push({ label: `Outcome: ${o}`, onRemove: () => removeChip('outcome', o) });
  }
  for (const cat of filters.category ?? []) {
    chips.push({ label: `Category: ${cat}`, onRemove: () => removeChip('category', cat) });
  }
  if (filters.risk_gte !== undefined) {
    chips.push({ label: `Risk ≥ ${filters.risk_gte}`, onRemove: () => removeChip('risk_gte') });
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

    if (step === 'Key') {
      const keyList = keys?.filter((k) => k.revoked_at === null) ?? [];
      return (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground mb-1 font-medium">Select keys</p>
          {keyList.map((k) => (
            <label key={k.key_id} className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={pendingKeys.includes(k.key_id)}
                onChange={() => toggleMultiValue(k.key_id, pendingKeys, setPendingKeys)}
                aria-label={k.name}
              />
              {k.name}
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

    if (step === 'Outcome') {
      return (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground mb-1 font-medium">Select outcomes</p>
          {OUTCOMES.map((o) => (
            <label key={o} className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={pendingOutcomes.includes(o)}
                onChange={() => toggleMultiValue(o, pendingOutcomes, setPendingOutcomes)}
                aria-label={o}
              />
              {o}
            </label>
          ))}
          <button
            type="button"
            className="mt-1 w-full text-left text-xs text-primary hover:underline px-1 py-0.5"
            onClick={handleAnyBlock}
          >
            Any block
          </button>
          <button
            type="button"
            className="mt-1 w-full text-center text-xs bg-primary text-primary-foreground rounded px-2 py-1"
            onClick={handleApply}
          >
            Apply
          </button>
        </div>
      );
    }

    if (step === 'Category') {
      return (
        <div className="flex flex-col gap-1">
          <p className="text-xs text-muted-foreground mb-1 font-medium">Select categories</p>
          {CATEGORIES.map((cat) => (
            <label key={cat} className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={pendingCategories.includes(cat)}
                onChange={() => toggleMultiValue(cat, pendingCategories, setPendingCategories)}
                aria-label={cat}
              />
              {cat}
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

    if (step === 'Risk score') {
      return (
        <div className="flex flex-col gap-2">
          <p className="text-xs text-muted-foreground font-medium">Minimum risk score</p>
          <input
            type="number"
            min={0}
            max={100}
            value={pendingRisk}
            onChange={(e) => setPendingRisk(e.target.value)}
            className="w-full border border-border rounded px-2 py-1 text-sm"
            placeholder="0–100"
            aria-label="Minimum risk score"
          />
          <button
            type="button"
            className="w-full text-center text-xs bg-primary text-primary-foreground rounded px-2 py-1"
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
      {/* Period segmented control (inline — not extracted; out of phase scope) */}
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
