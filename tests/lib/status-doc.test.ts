// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  deriveStatusState,
  buildLiveStatusDoc,
  buildCachedStatusDoc,
  buildDegradedStatusDoc,
  normalizeHistory,
  parseAeDateTime,
  buildIdleStatusDoc,
  buildNotConfiguredStatusDoc,
} from '../../src/lib/status-doc';

describe('deriveStatusState()', () => {
  it('returns outage when uptime < 0.95', () => {
    expect(deriveStatusState(0, 0.94)).toBe('outage');
    expect(deriveStatusState(100, 0.0)).toBe('outage');
  });

  it('returns degraded when uptime is in [0.95, 0.995)', () => {
    expect(deriveStatusState(0, 0.96)).toBe('degraded');
    expect(deriveStatusState(0, 0.95)).toBe('degraded');
    expect(deriveStatusState(0, 0.994)).toBe('degraded');
  });

  it('returns degraded when latency > 600 even with healthy uptime', () => {
    expect(deriveStatusState(700, 0.999)).toBe('degraded');
    expect(deriveStatusState(601, 1.0)).toBe('degraded');
  });

  it('returns operational for healthy uptime and latency within bounds', () => {
    expect(deriveStatusState(100, 0.999)).toBe('operational');
    expect(deriveStatusState(0, 1.0)).toBe('operational');
  });

  it('returns operational at exact boundary values (600ms latency, 0.995 uptime)', () => {
    // boundary: latencyP95 === 600 is NOT > 600, so not degraded on latency
    // boundary: uptime24hRatio === 0.995 is NOT < 0.995, so not degraded on uptime
    expect(deriveStatusState(600, 0.995)).toBe('operational');
  });
});

describe('buildLiveStatusDoc()', () => {
  it('returns live source and derives status from inputs', () => {
    const result = buildLiveStatusDoc({
      data_as_of: '2026-05-09T00:00:00Z',
      latency_p95_ms: 100,
      uptime_24h_ratio: 0.999,
      sample_count_24h: 10,
      history: [],
    });
    expect(result.source).toBe('live');
    expect(result.status).toBe('operational');
    expect(result.stale_as_of).toBeNull();
    expect(result.data_as_of).toBe('2026-05-09T00:00:00Z');
    expect(result.schema_version).toBe('1.0');
  });

  it('returns degraded status for degraded inputs', () => {
    const result = buildLiveStatusDoc({
      data_as_of: '2026-05-09T00:00:00Z',
      latency_p95_ms: 700,
      uptime_24h_ratio: 0.999,
      sample_count_24h: 10,
      history: [],
    });
    expect(result.status).toBe('degraded');
    expect(result.source).toBe('live');
  });
});

describe('buildCachedStatusDoc()', () => {
  it('overlays source: cache on a given payload', () => {
    const base = {
      schema_version: '1.0' as const,
      status: 'operational' as const,
      data_as_of: '2026-05-09T00:00:00Z',
      stale_as_of: null,
      latency_p95_ms: 100,
      uptime_24h_ratio: 0.999,
      sample_count_24h: 10,
      history: [],
    };
    const result = buildCachedStatusDoc(base);
    expect(result.source).toBe('cache');
    expect(result.status).toBe('operational');
    expect(result.stale_as_of).toBeNull();
  });
});

describe('buildDegradedStatusDoc()', () => {
  it('returns safe defaults when no lastKnown is provided', () => {
    const result = buildDegradedStatusDoc();
    expect(result.source).toBe('degraded-fallback');
    expect(result.status).toBe('degraded');
    expect(result.latency_p95_ms).toBe(0);
    expect(result.history).toEqual([]);
    expect(result.data_as_of).toBe(new Date(0).toISOString());
    expect(result.stale_as_of).toBeNull();
  });

  it('preserves lastKnown payload and sets stale_as_of when lastKnown provided', () => {
    const lastKnown = {
      schema_version: '1.0' as const,
      status: 'operational' as const,
      data_as_of: '2026-05-08T12:00:00Z',
      stale_as_of: null,
      latency_p95_ms: 200,
      uptime_24h_ratio: 0.999,
      sample_count_24h: 10,
      history: [],
    };
    const result = buildDegradedStatusDoc(lastKnown);
    expect(result.source).toBe('degraded-fallback');
    expect(result.status).toBe('degraded');
    expect(result.stale_as_of).toBe('2026-05-08T12:00:00Z');
    expect(result.latency_p95_ms).toBe(200);
  });
});

describe('normalizeHistory()', () => {
  it('returns [] for undefined input', () => {
    expect(normalizeHistory(undefined)).toEqual([]);
  });

  it('returns [] for non-array input', () => {
    expect(normalizeHistory('not array')).toEqual([]);
    expect(normalizeHistory(42)).toEqual([]);
    expect(normalizeHistory(null)).toEqual([]);
  });

  it('passes through valid history points', () => {
    const result = normalizeHistory([{ timestamp: 't1', p95_ms: 50 }]);
    expect(result).toEqual([{ timestamp: 't1', p95_ms: 50 }]);
  });

  it('coerces negative p95_ms to 0', () => {
    const result = normalizeHistory([{ timestamp: 't1', p95_ms: -1 }]);
    expect(result).toEqual([{ timestamp: 't1', p95_ms: 0 }]);
  });

  it('fills missing timestamp with epoch ISO string', () => {
    const result = normalizeHistory([{ p95_ms: 50 }]);
    expect(result).toEqual([{ timestamp: new Date(0).toISOString(), p95_ms: 50 }]);
  });

  it('slices to maxPoints (last N)', () => {
    const input = Array(100).fill({ timestamp: 't', p95_ms: 1 });
    const result = normalizeHistory(input, 5);
    expect(result).toHaveLength(5);
  });

  it('defaults maxPoints to 60 when not provided', () => {
    const input = Array(100).fill({ timestamp: 't', p95_ms: 1 });
    const result = normalizeHistory(input);
    expect(result).toHaveLength(60);
  });
});

describe('parseAeDateTime()', () => {
  it('reads the Analytics Engine DateTime wire format as UTC', () => {
    expect(parseAeDateTime('2026-11-26 08:41:32')).toBe('2026-11-26T08:41:32.000Z');
  });

  it('keeps ISO-8601 input and rejects non-dates', () => {
    expect(parseAeDateTime('2026-04-23T14:00:00.000Z')).toBe('2026-04-23T14:00:00.000Z');
    expect(parseAeDateTime('t1')).toBeNull();
    expect(parseAeDateTime('')).toBeNull();
    expect(parseAeDateTime(1700000000)).toBeNull();
  });
});

describe('normalizeHistory() with Analytics Engine timestamps', () => {
  it('converts the DateTime wire format to ISO-8601', () => {
    const result = normalizeHistory([{ timestamp: '2026-04-23 13:55:00', p95_ms: 121.1 }]);
    expect(result).toEqual([{ timestamp: '2026-04-23T13:55:00.000Z', p95_ms: 121.1 }]);
  });
});

describe('buildIdleStatusDoc()', () => {
  it('reports a healthy check with zero samples, stamped with the check time', () => {
    expect(buildIdleStatusDoc('2026-12-09T02:00:00.000Z')).toEqual({
      schema_version: '1.0',
      status: 'operational',
      source: 'live',
      data_as_of: '2026-12-09T02:00:00.000Z',
      stale_as_of: null,
      latency_p95_ms: 0,
      uptime_24h_ratio: 1,
      sample_count_24h: 0,
      history: [],
    });
  });
});

describe('buildNotConfiguredStatusDoc()', () => {
  it('reports operational with the not-configured source and no figures', () => {
    const result = buildNotConfiguredStatusDoc('2026-12-09T10:00:00.000Z');
    expect(result.source).toBe('not-configured');
    expect(result.status).toBe('operational');
    expect(result.sample_count_24h).toBe(0);
    expect(result.history).toEqual([]);
    expect(result.data_as_of).toBe('2026-12-09T10:00:00.000Z');
    expect(result.stale_as_of).toBeNull();
  });
});
