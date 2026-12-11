// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { GatewayContext } from '../mcp/gateway/context';
import type { McpToolResult } from '../mcp/utils/errors';
import log from './log';
import { SphyrError } from './server-error';

/**
 * Emits a gateway outcome data point to Cloudflare Analytics Engine.
 *
 * Field layout (canonical — AE SQL queries reference positions, not names):
 *   blobs[0]   = outcome string   (e.g. 'ALLOWED', 'HMAC_INVALID')
 *   blobs[1]   = pipeline phase   (e.g. 'phase03', 'phase12')
 *   indexes[0] = key_id           (sampling key — omitted for unauthenticated outcomes)
 *
 * key_id is omitted entirely when keyId is null/undefined. Do not emit a
 * sentinel — AE handles sparse fields, and unauthenticated probes must not
 * pollute key-attribution queries.
 *
 * writeDataPoint is synchronous and fire-and-forget — do NOT await, do NOT
 * wrap in ctx.waitUntil. The runtime buffers writes internally.
 */
export function emitOutcome(
  dataset: AnalyticsEngineDataset | undefined,
  outcome: string,
  keyId: string | null | undefined,
  pipelinePhase: string,
): void {
  if (!dataset) return; // Guard: binding absent in some local dev setups
  const point: AnalyticsEngineDataPoint = {
    blobs: [outcome, pipelinePhase],
    doubles: [],
  };
  // omit indexes entirely when key_id is unavailable
  if (keyId) {
    point.indexes = [keyId];
  }
  dataset.writeDataPoint(point);
}

/**
 * Canonical phase order for AE column mapping.
 *
 * AE SQL uses positional column names (`double1`, `double2`, …). The order of
 * this array MUST match the `PHASES` array in `src/mcp/gateway/pipeline.ts` —
 * any reordering here or there makes p95 queries return the wrong phase's data.
 *
 * Mapping:
 *   doubles[0]  → double1  = total pipeline ms
 *   doubles[1]  → double2  = phaseTimestamp
 *   doubles[2]  → double3  = phaseHmac
 *   doubles[3]  → double4  = phaseSessionChecks
 *   doubles[4]  → double5  = phaseRateLimit
 *   doubles[5]  → double6  = phasePauseChecks
 *   doubles[6]  → double7  = phaseUrlSafety
 *   doubles[7]  → double8  = phaseEntropy
 *   doubles[8]  → double9  = phaseHoneytoken
 *   doubles[9]  → double10 = phaseDnsPinning
 *   doubles[10] → double11 = phaseCredits
 *   doubles[11] → double12 = phaseProxy
 *   doubles[12] → double13 = phaseResponse
 *
 * @internal
 */
const PHASE_NAMES = [
  'phaseTimestamp',
  'phaseHmac',
  'phaseSessionChecks',
  'phaseRateLimit',
  'phasePauseChecks',
  'phaseUrlSafety',
  'phaseEntropy',
  'phaseHoneytoken',
  'phaseDnsPinning',
  'phaseCredits',
  'phaseProxy',
  'phaseResponse',
] as const;

/**
 * Short-circuit phase identifiers in 1-indexed canonical order.
 * `phase12` = happy path exit (phaseResponse returned a non-null McpToolResult).
 *
 * @internal
 */
const PHASE_IDS = [
  'phase01',
  'phase02',
  'phase03',
  'phase04',
  'phase05',
  'phase06',
  'phase07',
  'phase08',
  'phase09',
  'phase10',
  'phase11',
  'phase12',
] as const;

/**
 * Canonical AE SQL column-number map — THE single source of truth shared by
 * `emitLatency` (write side) and the admin `/metrics/latency` endpoint SQL
 * builder (read side, Plan 04). Both sides MUST use this map; hand-typed
 * `double3` / `double5` literals in either side are a regression waiting to
 * happen (see-TRIAGE Finding #1 for the Gemini misread that
 * motivated making this map explicit and exported).
 *
 * Values are 1-indexed AE SQL column identifiers: `total` → `double1`,
 * `phaseTimestamp` → `double2`, …, `phaseResponse` → `double13`.
 *
 * @public
 */
export const LATENCY_DOUBLE_INDEX = {
  total: 1,
  phaseTimestamp: 2,
  phaseHmac: 3,
  phaseSessionChecks: 4,
  phaseRateLimit: 5,
  phasePauseChecks: 6,
  phaseUrlSafety: 7,
  phaseEntropy: 8,
  phaseHoneytoken: 9,
  phaseDnsPinning: 10,
  phaseCredits: 11,
  phaseProxy: 12,
  phaseResponse: 13,
} as const;

// Cloudflare AE allows max 20 doubles per writeDataPoint call (double1–double20).
// Fail fast at startup rather than silently truncating data in production.
const _maxDoubleIndex = Math.max(...Object.values(LATENCY_DOUBLE_INDEX));
if (_maxDoubleIndex > 20) {
  throw new SphyrError('LATENCY_DOUBLE_INDEX', { maxDoubleIndex: _maxDoubleIndex, limit: 20 });
}

/**
 * Derives the short-circuit phase ID from populated `gctx.timings` entries.
 * The last phase with a recorded timing is the phase that short-circuited
 * (or ran to completion on the happy path).
 *
 * @internal
 */
function resolveShortCircuitPhase(gctx: GatewayContext): string {
  const timings = gctx.timings ?? {};
  let last = -1;
  for (let i = 0; i < PHASE_NAMES.length; i++) {
    const phaseName = PHASE_NAMES[i];
    if (phaseName !== undefined && timings[phaseName] !== undefined) last = i;
  }
  const shortCircuit = PHASE_IDS[last];
  return last === -1 || shortCircuit === undefined ? 'phase00' : shortCircuit;
}

/**
 * Outcome values that represent a SUCCESSFUL pipeline exit. Per the
 *  (timing oracle) mitigation: when the outcome is one of these,
 * per-phase `doubles` are emitted at full sub-ms precision (needed for
 * dev-experience: DevTools inspection of happy-path breakdown).
 * For any OTHER outcome (block/error paths) the values are rounded to
 * integer ms to reduce timing-oracle fidelity.
 *
 * @internal
 */
const ALLOW_PATH_OUTCOMES = new Set(['ALLOWED', 'PREFLIGHT_OK']);

/**
 * Emits a per-phase pipeline latency data point to Cloudflare Analytics Engine.
 *
 * AE schema:
 *   blobs[0]   = outcome string       (e.g. 'ALLOWED', 'HMAC_INVALID', 'QUOTA_EXCEEDED')
 *   blobs[1]   = short-circuit phase  ('phase01'..'phase12'; 'phase12' = happy path)
 *   doubles[0] = total pipeline ms    (sum of per-phase doubles)
 *   doubles[1..12] = per-phase ms     (indexed by PHASE_NAMES order; 0.0 for unexecuted phases)
 *   indexes[0] = key_id               (session.key_id; OMITTED when null — matches emitOutcome)
 *
 * Fire-and-forget (LOCKED): `writeDataPoint` is synchronous and returns void.
 * Do NOT await. Do NOT wrap in `ctx.waitUntil` (reviewed and REJECTED per
 * -TRIAGE Finding #5). A thrown exception from
 * the binding MUST NOT propagate — this function runs on every gateway request
 * and a throw would convert a successful MCP response into a 500.
 *
 * Block-path quantization (mitigation): when `gctx.pipelineOutcome`
 * is not in ALLOW_PATH_OUTCOMES, per-phase and total `doubles` are rounded
 * to integer ms via `Math.round()`. Happy paths keep full precision to
 * preserve developer observability.
 *
 * Called centrally from `runGatewayPipeline` — one call site
 * fires for all 13 exit paths (12 short-circuits + phase 12 happy path).
 *
 * @param dataset  `env.PIPELINE_LATENCY` — fires no-op when undefined (dev setups)
 * @param gctx     Gateway context with populated `timings` and `pipelineOutcome`
 * @param _result   The McpToolResult returned by the pipeline (reserved for future use)
 * @throws Never — all errors are caught, logged, and swallowed
 * @example
 *   emitLatency(env.PIPELINE_LATENCY, gctx, result); // inside the pipeline loop
 * @public
 */
export function emitLatency(
  dataset: AnalyticsEngineDataset | undefined,
  gctx: GatewayContext,
  _result: McpToolResult,
): void {
  if (!dataset) return; // Guard: binding absent in some local dev setups
  try {
    const timings = gctx.timings ?? {};
    const perPhaseRaw: number[] = PHASE_NAMES.map((name) => timings[name] ?? 0.0);
    const totalRaw = perPhaseRaw.reduce((a, b) => a + b, 0);
    const outcome = gctx.pipelineOutcome ?? 'UNKNOWN';
    const shortCircuit = resolveShortCircuitPhase(gctx);

    //  mitigation: quantize block-path timings to integer ms to reduce
    // timing-oracle fidelity. Happy paths keep full precision for.
    const shouldQuantize = !ALLOW_PATH_OUTCOMES.has(outcome);
    const perPhase = shouldQuantize ? perPhaseRaw.map((ms) => Math.round(ms)) : perPhaseRaw;
    const total = shouldQuantize ? Math.round(totalRaw) : totalRaw;

    const point: AnalyticsEngineDataPoint = {
      blobs: [outcome, shortCircuit],
      doubles: [total, ...perPhase],
    };
    // omit indexes entirely when key_id is unavailable (matches emitOutcome )
    const keyId = gctx.session?.key_id;
    if (keyId) {
      point.indexes = [keyId];
    }
    dataset.writeDataPoint(point);
  } catch (err) {
    //  mitigation: never propagate AE failures to the caller
    log.error('emit_latency.failed', {
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('ANALYTICS_FAILED', { caught: true, errName: err?.constructor?.name ?? 'UnknownError' }),
      request_id: gctx.request_id,
    });
  }
}
