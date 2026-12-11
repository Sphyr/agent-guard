// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it, vi } from 'vitest';
import { LATENCY_DOUBLE_INDEX, emitLatency } from '../../src/lib/analytics';
import type { SessionData } from '../../src/types';
import type { GatewayContext } from '../../src/mcp/gateway/context';
import type { McpToolResult } from '../../src/mcp/utils/errors';
import { fixtureNowMs } from '../helpers/clock';

function makeCtx(overrides: Partial<GatewayContext> = {}): GatewayContext {
  return {
    env: {} as GatewayContext['env'],
    ip: '1.2.3.4',
    ctx: {} as ExecutionContext,
    now: fixtureNowMs(),
    hourBucket: 0,
    logId: 'test-log-id',
    rawPurgeAt: 0,
    retainUntil: 0,
    request_id: 'req-123',
    args: {} as GatewayContext['args'],
    session: null,
    urlForHash: '',
    domainHash: '',
    logIndex: 0,
    dryRunFaults: [],
    creditFailSafe: false,
    creditRefunded: false,
    gatewayHeaders: {},
    cachedUrlHash: null,
    cachedIpHash: null,
    cachedUserIdHash: null,
    cachedSessTokenHash: null,
    sigValid: false,
    rl: null,
    entropyAllowlist: null,
    honeytokenDomain: null,

    urlObj: null,
    resolvedIp: null,
    creditCost: 0,
    deductResult: null,
    spendCheck: { allowed: true, remaining: undefined },
    proxyRes: null,
    timings: {},
    pipelineOutcome: undefined,
    ...overrides,
  };
}

describe('LATENCY_DOUBLE_INDEX', () => {
  it('maps each phase name to its 1-indexed AE SQL column number', () => {
    expect(LATENCY_DOUBLE_INDEX.total).toBe(1);
    expect(LATENCY_DOUBLE_INDEX.phaseTimestamp).toBe(2);
    expect(LATENCY_DOUBLE_INDEX.phaseHmac).toBe(3);
    expect(LATENCY_DOUBLE_INDEX.phaseRateLimit).toBe(5);
    expect(LATENCY_DOUBLE_INDEX.phaseCredits).toBe(11);
    expect(LATENCY_DOUBLE_INDEX.phaseProxy).toBe(12);
    expect(LATENCY_DOUBLE_INDEX.phaseResponse).toBe(13);
  });
});

describe('emitLatency', () => {
  it('ALLOWED path: full sub-ms precision preserved (no rounding)', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({
      timings: {
        phaseTimestamp: 0.4,
        phaseHmac: 3.2,
        phaseSessionChecks: 0.5,
        phaseRateLimit: 2.1,
        phasePauseChecks: 1.0,
        phaseUrlSafety: 0.8,
        phaseEntropy: 0.3,
        phaseHoneytoken: 0.2,
        phaseDnsPinning: 1.1,
        phaseCredits: 28.4,
        phaseProxy: 71.2,
        phaseResponse: 0.5,
      },
      pipelineOutcome: 'ALLOWED',
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    expect(writeDataPoint).toHaveBeenCalledTimes(1);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.blobs).toEqual(['ALLOWED', 'phase12']);
    expect(call.doubles?.[0]).toBeCloseTo(109.7, 1);
    expect(call.doubles?.[1]).toBe(0.4);
    expect(call.doubles?.[2]).toBe(3.2);
  });

  it('PREFLIGHT_OK path: full sub-ms precision preserved (success outcome)', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({
      timings: {
        phaseTimestamp: 0.4,
        phaseHmac: 3.23,
        phaseSessionChecks: 0.5,
        phaseRateLimit: 2.1,
        phasePauseChecks: 1.0,
        phaseUrlSafety: 0.8,
        phaseEntropy: 0.3,
        phaseHoneytoken: 0.2,
        phaseDnsPinning: 1.1,
        phaseCredits: 28.4,
        phaseProxy: 71.2,
        phaseResponse: 0.5,
      },
      pipelineOutcome: 'PREFLIGHT_OK',
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.doubles?.[2]).toBe(3.23);
  });

  it('HMAC_INVALID short-circuit: doubles quantized to integer ms (T-60-01 mitigation)', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({
      timings: { phaseTimestamp: 0.41, phaseHmac: 3.234 },
      pipelineOutcome: 'HMAC_INVALID',
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.blobs).toEqual(['HMAC_INVALID', 'phase02']);
    const doubles = call.doubles as number[];
    expect(Number.isInteger(doubles[0] ?? 0)).toBe(true);
    expect(Number.isInteger(doubles[1] ?? 0)).toBe(true);
    expect(Number.isInteger(doubles[2] ?? 0)).toBe(true);
    expect(doubles[1]).toBe(0);
    expect(doubles[2]).toBe(3);
    for (let i = 3; i < 13; i++) {
      expect(doubles[i]).toBe(0);
    }
  });

  it('QUOTA_EXCEEDED short-circuit: quantization also applies (non-allow outcome)', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({
      timings: {
        phaseTimestamp: 0.4,
        phaseHmac: 3.2,
        phaseSessionChecks: 0.5,
        phaseRateLimit: 2.15,
      },
      pipelineOutcome: 'QUOTA_EXCEEDED',
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.blobs).toEqual(['QUOTA_EXCEEDED', 'phase04']);
    expect(call.doubles?.[4]).toBe(2);
  });

  it('omits indexes when session.key_id is null', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({
      session: null,
      pipelineOutcome: 'HMAC_INVALID',
      timings: { phaseTimestamp: 0.1, phaseHmac: 2.0 },
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.indexes).toBeUndefined();
  });

  it('includes indexes=[key_id] when session.key_id is present', () => {
    const writeDataPoint = vi.fn();
    const session = {
      key_id: 'key_abc123',
      user_id: 'u1',
      risk_score: 0,
      created_at: 0,
      nonce: 'n',
      source_ip: null,
      user_agent: null,
      binding_mode: 'none',
      ip_hash: null,
      ua_hash: null,
      hmac_secret_version: 1,
      epoch: null,
      admin_grace_until: null,
      revoked: false,
    } as SessionData;

    const ctx = makeCtx({
      session,
      timings: {
        phaseTimestamp: 0.1,
        phaseHmac: 2.0,
        phaseSessionChecks: 0.2,
        phaseRateLimit: 0.3,
        phasePauseChecks: 0.1,
        phaseUrlSafety: 0.1,
        phaseEntropy: 0.1,
        phaseHoneytoken: 0.1,
        phaseDnsPinning: 0.1,
        phaseCredits: 0.1,
        phaseProxy: 0.1,
        phaseResponse: 0.1,
      },
      pipelineOutcome: 'ALLOWED',
    });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.indexes).toEqual(['key_abc123']);
  });

  it('skips write when dataset is undefined (dev setups)', () => {
    const ctx = makeCtx();
    expect(() => emitLatency(undefined, ctx, {} as McpToolResult)).not.toThrow();
  });

  it('is fire-and-forget — never throws when writeDataPoint throws', () => {
    const writeDataPoint = vi.fn(() => {
      throw new Error('binding exploded');
    });
    const ctx = makeCtx({ timings: { phaseHmac: 1.0 }, pipelineOutcome: 'ALLOWED' });
    expect(() => emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult)).not.toThrow();
  });

  it('defaults outcome to UNKNOWN when pipelineOutcome is unset (safety net)', () => {
    const writeDataPoint = vi.fn();
    const ctx = makeCtx({ timings: { phaseHmac: 1.0 } });
    emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);
    const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
    expect(call.blobs?.[0]).toBe('UNKNOWN');
    expect(Number.isInteger((call.doubles as number[])[0] ?? 0)).toBe(true);
  });

  it('covers broad non-allow outcome taxonomy with integer quantization + phase attribution', () => {
    const cases: Array<{
      outcome: string;
      timings: Record<string, number>;
      expectedPhase: string;
    }> = [
      { outcome: 'SIG_EXPIRED', timings: { phaseTimestamp: 0.49 }, expectedPhase: 'phase01' },
      {
        outcome: 'HEADER_INVALID',
        timings: { phaseTimestamp: 0.2, phaseHmac: 0.9, phaseSessionChecks: 1.2 },
        expectedPhase: 'phase03',
      },
      {
        outcome: 'PAUSED',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 2.6,
        },
        expectedPhase: 'phase05',
      },
      {
        outcome: 'URL_INVALID',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 0.7,
          phaseUrlSafety: 2.9,
        },
        expectedPhase: 'phase06',
      },
      {
        outcome: 'DNS_FAILED',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 0.7,
          phaseUrlSafety: 1.1,
          phaseEntropy: 0.4,
          phaseHoneytoken: 0.5,
          phaseDnsPinning: 3.2,
        },
        expectedPhase: 'phase09',
      },
      {
        outcome: 'HONEYTOKEN',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 0.7,
          phaseUrlSafety: 1.1,
          phaseEntropy: 0.4,
          phaseHoneytoken: 4.3,
        },
        expectedPhase: 'phase08',
      },
      {
        outcome: 'INBOUND_BLOCKED',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 0.7,
          phaseUrlSafety: 1.1,
          phaseEntropy: 0.4,
          phaseHoneytoken: 0.5,
          phaseDnsPinning: 0.6,
          phaseCredits: 2.4,
          phaseProxy: 3.5,
          phaseResponse: 1.9,
        },
        expectedPhase: 'phase12',
      },
      {
        outcome: 'REDIRECT_BLOCKED',
        timings: {
          phaseTimestamp: 0.2,
          phaseHmac: 0.9,
          phaseSessionChecks: 1.2,
          phaseRateLimit: 1.3,
          phasePauseChecks: 0.7,
          phaseUrlSafety: 1.1,
          phaseEntropy: 0.4,
          phaseHoneytoken: 0.5,
          phaseDnsPinning: 0.6,
          phaseCredits: 2.4,
          phaseProxy: 3.5,
        },
        expectedPhase: 'phase11',
      },
    ];

    for (const scenario of cases) {
      const writeDataPoint = vi.fn();
      const ctx = makeCtx({
        timings: scenario.timings,
        pipelineOutcome: scenario.outcome,
      });
      emitLatency({ writeDataPoint } as AnalyticsEngineDataset, ctx, {} as McpToolResult);

      expect(writeDataPoint).toHaveBeenCalledTimes(1);
      const call = writeDataPoint.mock.calls[0]?.[0] as AnalyticsEngineDataPoint;
      expect(call.blobs).toEqual([scenario.outcome, scenario.expectedPhase]);
      const doubles = call.doubles as number[];
      for (const value of doubles) expect(Number.isInteger(value)).toBe(true);
    }
  });
});
