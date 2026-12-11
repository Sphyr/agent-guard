// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { isGloballyPaused, getSystemConfigMulti } from '../../../lib/db/config';
import { isKeyPaused } from '../../../lib/db/keys';
import { currentCancellationId } from '../../../lib/cancellation';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { DEGRADED_WHITELIST } from '../constants';

/**
 * Phase 05 — Global + per-key pause checks with degraded whitelist.
 */
export async function phasePauseChecks(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env } = gctx;
  const { url } = gctx.args;

  // Pre-fetch system_config values consumed by phases 07, 09, 12
  // in the same Promise.all as the pause checks — zero added wall time when all
  // three are KV hits, single D1 batch round-trip on cold miss.
  // Ancestors of a child key (snapshotted at audit_sess, nearest first). Each is a
  // KV-cached pause lookup in the same Promise.all; a root key has none, so this
  // adds nothing to its path.
  const lineage = session.lineage ?? [];
  const [globalPaused, keyPaused, configs, ancestorsPaused] = await Promise.all([
    isGloballyPaused(env.DB, env.SESSIONS),
    isKeyPaused(env.DB, session.key_id, env.SESSIONS),
    getSystemConfigMulti(env.DB, env.SESSIONS, ['entropy_allowlist', 'honeytoken_domain']),
    Promise.all(lineage.map((ancestorKeyId) => isKeyPaused(env.DB, ancestorKeyId, env.SESSIONS))),
  ]);
  gctx.entropyAllowlist = configs.entropy_allowlist ?? null;
  gctx.honeytokenDomain = configs.honeytoken_domain ?? null;

  // Per-key suspension is a security event (honeytoken, emergency_stop).
  // It must block ALL destinations unconditionally — the degraded whitelist
  // exists only for the global maintenance pause, not individual revocations.
  if (keyPaused) {
    // The signed cancellation behind this pause, named in the refusal and its record.
    gctx.cancellationId = (await currentCancellationId(env.DB, session.key_id)) ?? undefined;
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 100,
      creditsUsed: 0,
      rationale: 'key_paused',
      rule_id: 'key_paused',
    });
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'PAUSED';
    return makeErr(ERR.KEY_PAUSED, 'This key is suspended. Contact support.', {
      cancellation_id: gctx.cancellationId,
      remediation: {
        action: 'ABORT_TASK',
        description:
          'Context: This API key has been suspended, either automatically (repeated violations) or manually by an administrator. Instruction: Do not retry. Notify your human operator to review the suspension in the Agent Guard admin dashboard.',
      },
    });
  }

  // Pausing a key pauses every key issued under it. Same refusal as a paused key,
  // and the signed record names the ancestor (gctx.ancestorKeyId).
  const pausedAncestorIdx = ancestorsPaused.indexOf(true);
  if (pausedAncestorIdx !== -1) {
    const ancestorKeyId = lineage[pausedAncestorIdx]!;
    gctx.ancestorKeyId = ancestorKeyId;
    // The ancestor's cancellation: a key issued after it is not in its list, but is
    // refused through this walk and still points at it.
    gctx.cancellationId = (await currentCancellationId(env.DB, ancestorKeyId)) ?? undefined;
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 100,
      creditsUsed: 0,
      rationale: `ancestor_paused:${ancestorKeyId.slice(0, 12)}`,
      rule_id: 'ancestor_paused',
    });
    gctx.pipelineOutcome = 'PAUSED';
    return makeErr(ERR.KEY_PAUSED, 'A key this key was issued under is suspended.', {
      cancellation_id: gctx.cancellationId,
      remediation: {
        action: 'ABORT_TASK',
        description:
          'Context: A parent or earlier ancestor of this API key has been suspended, which suspends every key issued under it. Instruction: Do not retry. Notify your human operator to review the suspension.',
      },
    });
  }

  // During a system-wide maintenance pause, agents may still reach foundational
  // AI providers (degraded mode). Parse the hostname safely before checking.
  if (globalPaused) {
    let pauseHostname: string;
    try {
      pauseHostname = new URL(url).hostname;
    } catch {
      gctx.pipelineOutcome = 'URL_INVALID';
      return makeErr(ERR.INVALID_URL, 'URL could not be parsed.', {
        remediation: {
          action: 'FIX_URL',
          description:
            'Context: The URL string could not be parsed by the WHATWG URL parser. Instruction: Validate the URL with new URL(url) (JS) or urllib.parse.urlparse(url) (Python) before calling sphyr_net.',
        },
      });
    }
    if (!DEGRADED_WHITELIST.has(pauseHostname)) {
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 100,
        creditsUsed: 0,
        rationale: 'global_pause',
        rule_id: 'global_pause',
      });
      gctx.pipelineOutcome = 'PAUSED';
      return makeErr(
        ERR.GLOBAL_PAUSE,
        `System paused. Only whitelist traffic permitted: ${[...DEGRADED_WHITELIST].join(', ')}`,
        {
          remediation: {
            action: 'BACKOFF',
            description:
              "Context: The gateway operator has enabled a global pause, blocking all non-whitelisted traffic. Instruction: Pause all sphyr_net calls for at least retry_after_ms milliseconds. Whitelisted fallback domains (api.openai.com, api.anthropic.com) remain available via the SDK's degraded mode.",
            parameters: { retry_after_ms: 60000 },
          },
        },
      );
    }
    // Whitelisted hostname — falls through to normal processing
  }

  return null;
}
