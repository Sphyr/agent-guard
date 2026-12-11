import { NavLink } from 'react-router';
import { cn } from '@/lib/utils';
import type { AnalyticsResponse } from '@/lib/api';

interface BlocksByCategoryPanelProps {
  categories: AnalyticsResponse['blocks_by_category'];
}

interface CategoryCellProps {
  label: string;
  value: number;
}

function CategoryCell({ label, value }: Readonly<CategoryCellProps>) {
  return (
    <div className="flex flex-col gap-1 p-2 rounded-lg bg-muted/30">
      <span className="text-[10px] uppercase tracking-[0.07em] text-muted-foreground font-medium">
        {label}
      </span>
      {value === 0 ? (
        <span className="text-[17px] font-semibold tabular-nums text-muted-foreground">0</span>
      ) : (
        <span className="text-[17px] font-semibold tabular-nums">{value.toLocaleString()}</span>
      )}
    </div>
  );
}

export function BlocksByCategoryPanel({ categories }: Readonly<BlocksByCategoryPanelProps>) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-semibold">Blocks by category</h2>
        <NavLink
          to="/trace"
          className={cn('text-xs text-primary hover:underline')}
        >
          Full breakdown &rarr;
        </NavLink>
      </div>
      <div className="grid grid-cols-2 grid-rows-2 gap-2">
        <CategoryCell label="Exfiltration" value={categories.exfiltration} />
        <CategoryCell label="SSRF / URL" value={categories.ssrf_url} />
        <CategoryCell label="Inbound safety" value={categories.inbound_safety} />
        <CategoryCell label="Rate / budget" value={categories.rate_budget} />
      </div>
    </div>
  );
}
