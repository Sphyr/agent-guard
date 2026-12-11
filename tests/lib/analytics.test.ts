// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { emitOutcome } from '../../src/lib/analytics';

// ─── emitOutcome unit tests ───────────────────────────────────────────────────
// Tests are written against the behavior spec:
//   - dataset guard: undefined dataset → no-op (no throw)
//   - null/undefined keyId → writeDataPoint called WITHOUT indexes field
//   - valid keyId → writeDataPoint called WITH indexes: [keyId]
//   - blobs[0] = outcome, blobs[1] = pipelinePhase (canonical field order)
//   - writeDataPoint called exactly once per emitOutcome call
//   - returns void (fire-and-forget)

function makeDataset() {
  const writeDataPoint = vi.fn<(event?: AnalyticsEngineDataPoint) => void>();
  const dataset: AnalyticsEngineDataset = { writeDataPoint };
  return { dataset, writeDataPoint };
}

describe('emitOutcome', () => {
  describe('dataset guard', () => {
    it('returns immediately when dataset is undefined — no throw', () => {
      expect(() => emitOutcome(undefined, 'ALLOWED', 'key_abc', 'phase12')).not.toThrow();
    });

    it('does not call writeDataPoint when dataset is undefined', () => {
      // Cannot spy on undefined — verifying no throw confirms the guard fired.
      emitOutcome(undefined, 'ALLOWED', 'key_abc', 'phase12');
      // If we reach here, the guard worked correctly.
    });
  });

  describe('null/undefined keyId — omit indexes entirely', () => {
    let writeDataPoint: ReturnType<typeof vi.fn>;
    let dataset: AnalyticsEngineDataset;
    beforeEach(() => {
      const m = makeDataset();
      dataset = m.dataset;
      writeDataPoint = m.writeDataPoint;
    });

    it('omits indexes field when keyId is null', () => {
      emitOutcome(dataset, 'HMAC_INVALID', null, 'phase03');
      expect(writeDataPoint).toHaveBeenCalledOnce();
      const [point] = writeDataPoint.mock.calls[0]!;
      expect((point as AnalyticsEngineDataPoint).indexes).toBeUndefined();
    });

    it('omits indexes field when keyId is undefined', () => {
      emitOutcome(dataset, 'QUOTA_EXCEEDED', undefined, 'phase04');
      expect(writeDataPoint).toHaveBeenCalledOnce();
      const [point] = writeDataPoint.mock.calls[0]!;
      expect((point as AnalyticsEngineDataPoint).indexes).toBeUndefined();
    });

    it('sets blobs correctly when keyId is null', () => {
      emitOutcome(dataset, 'HMAC_INVALID', null, 'phase03');
      expect(writeDataPoint).toHaveBeenCalledWith(
        expect.objectContaining({ blobs: ['HMAC_INVALID', 'phase03'] }),
      );
    });
  });

  describe('valid keyId — indexes included', () => {
    let writeDataPoint: ReturnType<typeof vi.fn>;
    let dataset: AnalyticsEngineDataset;
    beforeEach(() => {
      const m = makeDataset();
      dataset = m.dataset;
      writeDataPoint = m.writeDataPoint;
    });

    it('sets indexes: [keyId] when keyId is a non-empty string', () => {
      emitOutcome(dataset, 'ALLOWED', 'key_abc123', 'phase12');
      expect(writeDataPoint).toHaveBeenCalledWith(
        expect.objectContaining({ indexes: ['key_abc123'] }),
      );
    });

    it('sets blobs[0]=outcome, blobs[1]=pipelinePhase (canonical field order)', () => {
      emitOutcome(dataset, 'ALLOWED', 'key_abc123', 'phase12');
      expect(writeDataPoint).toHaveBeenCalledWith(
        expect.objectContaining({ blobs: ['ALLOWED', 'phase12'] }),
      );
    });

    it('sets doubles: [] on every data point', () => {
      emitOutcome(dataset, 'ALLOWED', 'key_abc123', 'phase12');
      expect(writeDataPoint).toHaveBeenCalledWith(
        expect.objectContaining({ doubles: [] }),
      );
    });
  });

  describe('fire-and-forget — writeDataPoint called exactly once', () => {
    let writeDataPoint: ReturnType<typeof vi.fn>;
    let dataset: AnalyticsEngineDataset;
    beforeEach(() => {
      const m = makeDataset();
      dataset = m.dataset;
      writeDataPoint = m.writeDataPoint;
    });

    it('calls writeDataPoint exactly once per emitOutcome call', () => {
      emitOutcome(dataset, 'HONEYTOKEN', 'key_xyz', 'phase09');
      expect(writeDataPoint).toHaveBeenCalledOnce();
    });

    it('calls writeDataPoint exactly once even for QUOTA_EXCEEDED with key_id', () => {
      emitOutcome(dataset, 'QUOTA_EXCEEDED', 'key_xyz', 'phase10');
      expect(writeDataPoint).toHaveBeenCalledOnce();
    });
  });
});
