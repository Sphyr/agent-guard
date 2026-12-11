// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { checkRateLimit } from '../../../lib/rate-limit';
import type { RateLimitResult } from '../../../lib/rate-limit';
import { PER_AGENT_MAX_RPS, PER_KEY_MAX_RPS, GN_IP_MAX_RPS } from '../../../lib/constants';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { emitOutcome } from '../../../lib/analytics';

/**
 * Phase 04 — Three-tier RPS check: per-agent-id, per-key-id, per-IP.
 *
 * Three atomic rate-limit checks run in parallel via Promise.all:
 * - Tier 1 (per-agent): gn_agent:{agent_id} shard at PER_AGENT_MAX_RPS (10/s).
 *   Best-effort fairness limit, NOT sibling isolation: agent_id is caller-chosen
 *   (rotatable), so the per-key Tier 2 below is the true hard ceiling on a credential.
 *   Null-guarded: skipped when session.agent_id is falsy (backward-compat, fail-open).
 * - Tier 2 (per-key): bare key_id shard (same DO instance as phaseHmac's replay cache — intentional co-location).
 *   Shard key: session.key_id (no prefix). See rate-limit.ts:11 for the rationale.
 *   Caps combined throughput of all agents sharing one credential. gctx.rl is
 *   always the per-key result (CONTRACT-01 — drives X-Quota-Remaining header).
 * - Tier 3 (per-IP): gn_ip:{ip} shard at GN_IP_MAX_RPS (300/s).
 *   DoS backstop only; sized for 3 full-speed key-fleets from a corporate NAT.
 *
 * Error precedence when multiple tiers are simultaneously exhausted: per-agent → per-key → per-IP.
 *
 * @security All checks are positioned AFTER HMAC verification (to prevent
 * unauthenticated counter-poisoning) and BEFORE D1 pause checks (to prevent
 * authenticated abusers from forcing D1 reads at scale). This ordering is
 * load-bearing — do not move without security review. Audit Finding #7.
 * The per-IP shard ('gn_ip:{ip}') is intentionally distinct from the
 * entry-level shard in api-entry.ts — using the same shard would double-count
 * each request, halving usable throughput.
 * RATE-02 atomicity is inherited automatically from SessionGuardDO's input
 * gate — no new DO method required.
 */
export async function phaseRateLimit(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;

  // CRITICAL: evaluation order below is per-agent → per-key → per-IP; changing order
  // changes which message fires when multiple tiers are simultaneously exhausted.
  // agentRl is null when session.agent_id is falsy (null guard — backward-compat).
  // ipRl is null when gctx.ip is falsy. All three tiers are fail-closed: a DO outage
  // blocks the request rather than silently bypassing billing and rate enforcement.
  const [agentRl, rl, ipRl] = await Promise.all([
    session.agent_id
      ? checkRateLimit(gctx.env.SESSION_GUARD, `gn_agent:${session.agent_id}`, PER_AGENT_MAX_RPS, gctx.request_id, true)
      : Promise.resolve<RateLimitResult | null>(null),
    checkRateLimit(gctx.env.SESSION_GUARD, session.key_id, PER_KEY_MAX_RPS, gctx.request_id, true),
    gctx.ip
      ? checkRateLimit(gctx.env.SESSION_GUARD, `gn_ip:${gctx.ip}`, GN_IP_MAX_RPS, gctx.request_id, true)
      : Promise.resolve<RateLimitResult | null>(null),
  ]);

  // gctx.rl MUST be the per-key result — it drives X-Quota-Remaining.
  // The per-agent result stays in agentRl (local only — never reaches the quota header).
  gctx.rl = rl;

  // Per-agent check fires first (order: per-agent → per-key → per-IP).
  // Uses QUOTA_EXCEEDED like per-key; distinguish by rule_id 'agent_rate_limit' vs 'key_rate_limit'.
  if (agentRl && !agentRl.allowed) {
    await writeLog(gctx, {
      outcome: 'QUOTA_EXCEEDED',
      riskScore: 0,
      creditsUsed: 0,
      rationale: `agent_rate_limit:${PER_AGENT_MAX_RPS}rps:actual=${agentRl.current}/${PER_AGENT_MAX_RPS}`,
      rule_id: 'agent_rate_limit',
    });
    emitOutcome(gctx.env.ANALYTICS, 'QUOTA_EXCEEDED', session.key_id, 'phase04');
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.RATE_LIMITED, `Agent rate limit exceeded. Retry in ${agentRl.resetInMs}ms.`, {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: Your agent is sending too fast. Instruction: Pause all outbound requests for retry_after_ms milliseconds before retrying. Do not retry in a tight loop.',
        parameters: { retry_after_ms: agentRl.resetInMs },
      },
    });
  }

  if (!rl.allowed) {
    await writeLog(gctx, {
      outcome: 'QUOTA_EXCEEDED',
      riskScore: 0,
      creditsUsed: 0,
      rationale: `key_rate_limit:${PER_KEY_MAX_RPS}rps:actual=${rl.current}/${PER_KEY_MAX_RPS}`,
      rule_id: 'key_rate_limit',
    });
    emitOutcome(gctx.env.ANALYTICS, 'QUOTA_EXCEEDED', session.key_id, 'phase04');
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.RATE_LIMITED, `Rate limit exceeded. Retry in ${rl.resetInMs}ms.`, {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: All agents sharing this key have exceeded the ceiling. Instruction: Pause all outbound requests for retry_after_ms milliseconds before retrying. Do not retry in a tight loop.',
        parameters: { retry_after_ms: rl.resetInMs },
      },
    });
  }

  if (ipRl && !ipRl.allowed) {
    await writeLog(gctx, {
      outcome: 'QUOTA_EXCEEDED',
      riskScore: 0,
      creditsUsed: 0,
      rationale: `ip_rate_limit:${GN_IP_MAX_RPS}rps:actual=${ipRl.current}/${GN_IP_MAX_RPS}`,
      rule_id: 'ip_rate_limit',
    });
    emitOutcome(gctx.env.ANALYTICS, 'IP_RATE_LIMITED', session.key_id, 'phase04');
    gctx.pipelineOutcome = 'QUOTA_EXCEEDED';
    return makeErr(ERR.RATE_LIMITED, `IP rate limit exceeded. Retry in ${ipRl.resetInMs}ms.`, {
      remediation: {
        action: 'BACKOFF',
        description:
          'Context: Requests from your IP have exceeded the per-IP rate limit for this window. Instruction: Pause all outbound requests for retry_after_ms milliseconds before retrying. Do not retry in a tight loop.',
        parameters: { retry_after_ms: ipRl.resetInMs },
      },
    });
  }

  return null;
}
