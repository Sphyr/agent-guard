// Display-only chip component — no URL coupling.
// Must not import any URL hook; purely presentational.

export function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-muted text-muted-foreground border border-border">
      {label}
      <button
        type="button"
        onClick={onRemove}
        aria-label={`Remove ${label}`}
        className="hover:text-foreground leading-none"
      >
        ×
      </button>
    </span>
  );
}
