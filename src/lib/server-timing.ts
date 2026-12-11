// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Formats a per-phase timings map into an RFC 7230 / W3C Server-Timing header value.
 *
 * Output format: `phaseTimestamp;dur=0.4, phaseHmac;dur=3.2, …, total;dur=42.8`
 *   - Metric names MUST be RFC 7230 `token` characters. The 12 gateway phase names
 *     (phaseTimestamp, phaseHmac, …, phaseResponse) are pure camelCase ASCII and
 *     satisfy the grammar by construction. Callers MUST NOT pass keys containing
 *     space, comma, semicolon, quote, parentheses, brackets, or control characters.
 *   - `dur=` uses a compact format: integer values are emitted without a decimal
 *     suffix (`3`), non-integers are rounded to one decimal place (`3.2`).
 *     The spec does not mandate precision; this preserves readability while
 *     making quantized block-path values unambiguous on the wire.
 *   - Entries with `undefined` value are filtered out (partial timings are valid).
 *   - The `total` entry is always appended last.
 *   - When `timings` is empty (after filtering), returns the empty string — the caller MUST NOT set a
 *     header with the empty string value; it must skip the header entirely.
 *
 * This function is pure: no I/O, no bindings, no async. Import it from route handlers
 * without pulling in Hono or Worker runtime.
 *
 * @param timings  Map of phase name → duration in milliseconds (insertion order preserved)
 * @param total    Total pipeline duration in milliseconds (appended as `total;dur=N.N`)
 * @returns RFC 7230 `Server-Timing` header value, or `''` when `timings` is empty
 * @example
 *   formatServerTiming({ phaseHmac: 3.21, phaseRateLimit: 2.14 }, 5.35)
 *   // → 'phaseHmac;dur=3.2, phaseRateLimit;dur=2.1, total;dur=5.4'
 * @public
 */
export function formatServerTiming(timings: Record<string, number>, total: number): string {
  const formatDur = (ms: number): string => (Number.isInteger(ms) ? String(ms) : ms.toFixed(1));
  const entries = Object.entries(timings)
    .filter(([, ms]) => typeof ms === 'number' && Number.isFinite(ms))
    .map(([name, ms]) => `${name};dur=${formatDur(ms)}`);
  if (entries.length === 0) return '';
  entries.push(`total;dur=${formatDur(total)}`);
  return entries.join(', ');
}
