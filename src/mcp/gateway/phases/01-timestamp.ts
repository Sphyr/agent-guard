// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import { TIMEOUTS } from '../../../lib/constants';
import type { GatewayContext } from '../context';

/**
 * Phase 01 — Clock-skew check (±300s).
 *
 * Validates ts before the HMAC so we can fast-fail expired/future requests
 * without any crypto work. This is safe because ts is not secret — it is
 * part of the signed payload. The ±300s window prevents pre-computed
 * signatures and caps replay to a 5-minute window even if a sig is stolen.
 * @security Finding #1 (Context Smuggling — timestamp binding)
 */
export async function phaseTimestamp(gctx: GatewayContext): Promise<McpToolResult | null> {
  const tsNow = Math.floor(Date.now() / 1000);
  if (Math.abs(tsNow - gctx.args.ts) > TIMEOUTS.CLOCK_SKEW_WINDOW_SEC) {
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'SIG_EXPIRED';
    return makeErr(
      ERR.SIG_EXPIRED,
      'Request timestamp is outside the ±5 minute acceptance window. Ensure your clock is synchronised and re-sign the request.',
      {
        remediation: {
          action: 'RESIGN',
          description:
            'Context: The ±5-minute timestamp window prevents pre-computed signatures from being replayed later. Your ts value was outside that window. Instruction: Re-read the current Unix epoch (seconds), rebuild the HMAC payload with the fresh timestamp, and retry the call immediately.',
        },
      },
    );
  }
  return null;
}
