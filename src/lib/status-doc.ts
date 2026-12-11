// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

export type PublicStatusState = 'operational' | 'degraded' | 'outage';
export type PublicStatusSource = 'live' | 'cache' | 'degraded-fallback' | 'not-configured';

export interface StatusHistoryPoint {
  timestamp: string;
  p95_ms: number;
}

export interface PublicStatusDoc {
  schema_version: '1.0';
  status: PublicStatusState;
  source: PublicStatusSource;
  data_as_of: string;
  stale_as_of: string | null;
  latency_p95_ms: number;
  uptime_24h_ratio: number;
  /**
   * Gateway requests sampled in the 24-hour window. 0 means the latency and
   * uptime figures are placeholders (no traffic), not measurements.
   */
  sample_count_24h: number;
  history: StatusHistoryPoint[];
}

export interface StatusTelemetrySnapshot {
  data_as_of: string;
  latency_p95_ms: number;
  uptime_24h_ratio: number;
  sample_count_24h: number;
  history: StatusHistoryPoint[];
}

/**
 * Maps telemetry signals to the public status state contract.
 *
 * Invariants:
 * - Returned value is always one of operational/degraded/outage.
 * - Inputs are already normalized to bounded numeric ranges.
 */
export function deriveStatusState(latencyP95Ms: number, uptime24hRatio: number): PublicStatusState {
  if (uptime24hRatio < 0.95) return 'outage';
  if (uptime24hRatio < 0.995 || latencyP95Ms > 600) return 'degraded';
  return 'operational';
}

/**
 * Builds the canonical public status document from live telemetry inputs.
 *
 * Freshness/provenance assumptions:
 * - `snapshot.data_as_of` comes from server-side telemetry sampling time.
 * - `history` entries must be server-generated and bounded before calling.
 */
export function buildLiveStatusDoc(snapshot: StatusTelemetrySnapshot): PublicStatusDoc {
  return {
    schema_version: '1.0',
    status: deriveStatusState(snapshot.latency_p95_ms, snapshot.uptime_24h_ratio),
    source: 'live',
    data_as_of: snapshot.data_as_of,
    stale_as_of: null,
    latency_p95_ms: snapshot.latency_p95_ms,
    uptime_24h_ratio: snapshot.uptime_24h_ratio,
    sample_count_24h: snapshot.sample_count_24h,
    history: snapshot.history,
  };
}

/**
 * Builds the status document for a healthy telemetry read that found no gateway
 * traffic in the window.
 *
 * No traffic is not an outage: the telemetry store answered and this Worker is
 * serving the request. Reporting it through deriveStatusState would turn a null
 * uptime ratio into 0 and publish "outage". `sample_count_24h: 0` tells
 * consumers that latency and uptime are placeholders, not measurements.
 */
export function buildIdleStatusDoc(nowIso: string): PublicStatusDoc {
  return {
    schema_version: '1.0',
    status: 'operational',
    source: 'live',
    data_as_of: nowIso,
    stale_as_of: null,
    latency_p95_ms: 0,
    uptime_24h_ratio: 1,
    sample_count_24h: 0,
    history: [],
  };
}

/**
 * Builds the status document for a gateway with no Analytics Engine read access
 * (CF_ACCOUNT_ID or CF_AE_READ_TOKEN unset), as on a self-hosted gateway-only deployment.
 *
 * Not being able to measure is not a fault: this Worker is serving the request.
 * `source: 'not-configured'` and `sample_count_24h: 0` say that latency and uptime
 * are placeholders, not measurements.
 */
export function buildNotConfiguredStatusDoc(nowIso: string): PublicStatusDoc {
  return { ...buildIdleStatusDoc(nowIso), source: 'not-configured' };
}

/**
 * Returns cached status with a cache provenance marker.
 */
export function buildCachedStatusDoc(cached: Omit<PublicStatusDoc, 'source'>): PublicStatusDoc {
  return { ...cached, source: 'cache' };
}

/**
 * Builds a degraded fallback contract when live telemetry is unavailable.
 *
 * Fallback behavior:
 * - If `lastKnown` exists, preserve its payload and mark stale timestamp.
 * - Without `lastKnown`, return deterministic degraded-safe defaults.
 */
export function buildDegradedStatusDoc(lastKnown?: Omit<PublicStatusDoc, 'source'>): PublicStatusDoc {
  if (lastKnown) {
    return {
      ...lastKnown,
      source: 'degraded-fallback',
      status: 'degraded',
      stale_as_of: lastKnown.data_as_of,
    };
  }

  return {
    schema_version: '1.0',
    status: 'degraded',
    source: 'degraded-fallback',
    data_as_of: new Date(0).toISOString(),
    stale_as_of: null,
    latency_p95_ms: 0,
    uptime_24h_ratio: 0,
    sample_count_24h: 0,
    history: [],
  };
}

/**
 * Analytics Engine serialises DateTime as 'YYYY-MM-DD HH:MM:SS' in UTC with no
 * zone marker. Returns an ISO-8601 string, or null when the value is not a date.
 */
export function parseAeDateTime(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw === '') return null;
  const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw) ? `${raw.replace(' ', 'T')}Z` : raw;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

export function normalizeHistory(history: unknown, maxPoints = 60): StatusHistoryPoint[] {
  if (!Array.isArray(history)) return [];
  return history
    .filter((point): point is { timestamp: unknown; p95_ms: unknown } => !!point && typeof point === 'object')
    .map((point) => {
      const timestamp =
        typeof point.timestamp === 'string'
          ? (parseAeDateTime(point.timestamp) ?? point.timestamp)
          : new Date(0).toISOString();
      const rawP95 = Number(point.p95_ms);
      return {
        timestamp,
        p95_ms: Number.isFinite(rawP95) && rawP95 >= 0 ? rawP95 : 0,
      };
    })
    .slice(-maxPoints);
}
