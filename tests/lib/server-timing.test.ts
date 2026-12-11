// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it } from 'vitest';
import { formatServerTiming } from '../../src/lib/server-timing';

describe('formatServerTiming', () => {
  it('formats full happy path with phases and total last', () => {
    const s = formatServerTiming(
      { phaseTimestamp: 0.41, phaseHmac: 3.23, phaseRateLimit: 2.14 },
      5.78,
    );
    expect(s).toBe(
      'phaseTimestamp;dur=0.4, phaseHmac;dur=3.2, phaseRateLimit;dur=2.1, total;dur=5.8',
    );
  });

  it('returns empty string when timings map has no finite entries', () => {
    expect(formatServerTiming({}, 0)).toBe('');
  });

  it('returns empty string when all timing entries are non-finite', () => {
    const s = formatServerTiming(
      { phaseHmac: Number.NaN, phaseRateLimit: Number.POSITIVE_INFINITY } as Record<string, number>,
      0,
    );
    expect(s).toBe('');
  });

  it('formats block-path style partial timings', () => {
    const s = formatServerTiming({ phaseTimestamp: 0.4, phaseHmac: 3.2 }, 3.6);
    expect(s).toBe('phaseTimestamp;dur=0.4, phaseHmac;dur=3.2, total;dur=3.6');
  });

  it('filters NaN and keeps finite entries', () => {
    const s = formatServerTiming(
      { phaseHmac: Number.NaN, phaseRateLimit: 2.1 } as Record<string, number>,
      2.1,
    );
    expect(s).toBe('phaseRateLimit;dur=2.1, total;dur=2.1');
  });

  it('uses one decimal place for integers', () => {
    const s = formatServerTiming({ phaseHmac: 10 }, 10);
    expect(s).toBe('phaseHmac;dur=10, total;dur=10');
  });

  it('appends pipeline total after any timings entry named total', () => {
    const s = formatServerTiming(
      { phaseHmac: 1, total: 999 as unknown as number },
      42,
    );
    expect(s.endsWith('total;dur=42')).toBe(true);
    expect(s).toBe('phaseHmac;dur=1, total;dur=999, total;dur=42');
  });
});
