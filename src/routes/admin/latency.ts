// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * GET /api/admin/metrics/latency — rolling p50/p95/p99 from the `pipeline_latency` AE dataset.
 *
 * Auth: inherited from `admin-api.ts` bearer middleware only.
 */

import { Hono } from 'hono';
import type { Env } from '../../types';
import { errorResponse } from '../../lib/errors';
import { queryAESQL, AeSqlError } from '../../lib/ae-sql';
import { LATENCY_DOUBLE_INDEX } from '../../lib/analytics';

const CACHE_KEY = 'metrics:latency:cache';
const CACHE_TTL_SECONDS = 30;

const OUTCOMES_QUERY = `
  SELECT
    blob1 AS outcome,
    quantileExactWeighted(0.5)(double${LATENCY_DOUBLE_INDEX.total},  _sample_interval) AS p50,
    quantileExactWeighted(0.95)(double${LATENCY_DOUBLE_INDEX.total}, _sample_interval) AS p95,
    quantileExactWeighted(0.99)(double${LATENCY_DOUBLE_INDEX.total}, _sample_interval) AS p99,
    SUM(_sample_interval)                                                              AS count
  FROM pipeline_latency
  WHERE timestamp > NOW() - INTERVAL '1' HOUR
  GROUP BY blob1
  LIMIT 100
`;

const PER_PHASE_QUERY = `
  SELECT
    quantileExactWeighted(0.95)(double${LATENCY_DOUBLE_INDEX.phaseHmac},      _sample_interval) AS phaseHmac,
    quantileExactWeighted(0.95)(double${LATENCY_DOUBLE_INDEX.phaseRateLimit}, _sample_interval) AS phaseRateLimit,
    quantileExactWeighted(0.95)(double${LATENCY_DOUBLE_INDEX.phaseCredits},   _sample_interval) AS phaseCredits,
    quantileExactWeighted(0.95)(double${LATENCY_DOUBLE_INDEX.phaseProxy},     _sample_interval) AS phaseProxy
  FROM pipeline_latency
  WHERE timestamp > NOW() - INTERVAL '1' HOUR
`;

interface OutcomeRow {
  outcome: string;
  p50: number;
  p95: number;
  p99: number;
  count: number;
}

interface PerPhaseRow {
  phaseHmac?: number | null;
  phaseRateLimit?: number | null;
  phaseCredits?: number | null;
  phaseProxy?: number | null;
}

interface LatencyMetricsPayload {
  window: '1h';
  dataset: 'pipeline_latency';
  outcomes: Record<string, { p50: number; p95: number; p99: number; count: number }>;
  per_phase_p95: {
    phaseHmac?: number;
    phaseRateLimit?: number;
    phaseCredits?: number;
    phaseProxy?: number;
  };
  cached_at: number;
  source: 'live' | 'cache';
  cache_ttl_remaining_seconds: number;
}

interface CachedEnvelope {
  payload: Omit<LatencyMetricsPayload, 'source' | 'cache_ttl_remaining_seconds'>;
  cached_at_seconds: number;
}

const latencyRouter = new Hono<{ Bindings: Env; Variables: { sessionToken: string } }>();

latencyRouter.get('/', async (c) => {
  const nowSeconds = Math.floor(Date.now() / 1000);

  const cachedRaw = await c.env.SESSIONS.get(CACHE_KEY);
  if (cachedRaw !== null) {
    try {
      const envelope = JSON.parse(cachedRaw) as CachedEnvelope;
      if (
        envelope &&
        typeof envelope === 'object' &&
        envelope.payload &&
        typeof envelope.cached_at_seconds === 'number'
      ) {
        const age = nowSeconds - envelope.cached_at_seconds;
        // Serve cache only when the envelope is still fresh by local age check.
        // This prevents stale reads from being returned indefinitely when old KV
        // data is still present for any reason.
        if (age >= 0 && age < CACHE_TTL_SECONDS) {
          const remaining = Math.max(1, Math.min(CACHE_TTL_SECONDS - 1, CACHE_TTL_SECONDS - age));
          return c.json<LatencyMetricsPayload>({
            ...envelope.payload,
            source: 'cache',
            cache_ttl_remaining_seconds: remaining,
          });
        }
      }
    } catch {
      /* fall through to live */
    }
  }

  let outcomesResult: Awaited<ReturnType<typeof queryAESQL>>;
  let perPhaseResult: Awaited<ReturnType<typeof queryAESQL>>;
  try {
    [outcomesResult, perPhaseResult] = await Promise.all([
      queryAESQL(c.env, OUTCOMES_QUERY),
      queryAESQL(c.env, PER_PHASE_QUERY),
    ]);
  } catch (err) {
    if (err instanceof AeSqlError) {
      return c.json(errorResponse('INTERNAL_ERROR', 'Metrics unavailable'), 503);
    }
    throw err;
  }

  const outcomes: LatencyMetricsPayload['outcomes'] = {};
  for (const row of outcomesResult.data as OutcomeRow[]) {
    if (!row || typeof row.outcome !== 'string') continue;
    outcomes[row.outcome] = {
      p50: Number(row.p50) || 0,
      p95: Number(row.p95) || 0,
      p99: Number(row.p99) || 0,
      count: Number(row.count) || 0,
    };
  }

  const perPhaseRow = (perPhaseResult.data[0] as PerPhaseRow | undefined) ?? {};
  const per_phase_p95: LatencyMetricsPayload['per_phase_p95'] = {};
  if (typeof perPhaseRow.phaseHmac === 'number') per_phase_p95.phaseHmac = perPhaseRow.phaseHmac;
  if (typeof perPhaseRow.phaseRateLimit === 'number') per_phase_p95.phaseRateLimit = perPhaseRow.phaseRateLimit;
  if (typeof perPhaseRow.phaseCredits === 'number') per_phase_p95.phaseCredits = perPhaseRow.phaseCredits;
  if (typeof perPhaseRow.phaseProxy === 'number') per_phase_p95.phaseProxy = perPhaseRow.phaseProxy;

  const basePayload: CachedEnvelope['payload'] = {
    window: '1h',
    dataset: 'pipeline_latency',
    outcomes,
    per_phase_p95,
    cached_at: nowSeconds,
  };

  const envelope: CachedEnvelope = {
    payload: basePayload,
    cached_at_seconds: nowSeconds,
  };
  try {
    await c.env.SESSIONS.put(CACHE_KEY, JSON.stringify(envelope), {
      expirationTtl: CACHE_TTL_SECONDS,
    });
  } catch {
    /* non-fatal */
  }

  return c.json<LatencyMetricsPayload>({
    ...basePayload,
    source: 'live',
    cache_ttl_remaining_seconds: CACHE_TTL_SECONDS,
  });
});

export default latencyRouter;
