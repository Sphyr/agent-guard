// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { saltedHash } from '../../../lib/crypto';
import { cancelKey } from '../../../lib/cancellation';
import { dispatchSecurityAlert } from '../../../lib/alert';
import { enqueueNotificationEvent } from '../../../lib/webhooks';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { emitOutcome } from '../../../lib/analytics';
import log from '../../../lib/log';
import { checkDestinationAllowlist } from './09b-destination-allowlist';

/**
 * Phase 09 — Canary domain detection, D1 suspension, alert; then the per-key
 * destination allowlist (checkDestinationAllowlist) for non-canary hosts.
 *
 * honeytoken_domain MUST be configured in system_config before sphyr_net
 * can be used. A missing config is a hard error — silently skipping the
 * canary check leaves a forensic blind spot that defeats the purpose of
 * the honeytoken mechanism.
 */
export async function phaseHoneytoken(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, ctx, now } = gctx;
  const urlObj = gctx.urlObj!;
  const { url } = gctx.args;

  // honeytoken_domain is pre-fetched by phase 05 into gctx. Lowercase defensively:
  // url.hostname is always lowercased by the WHATWG URL parser, and a legacy config
  // value may have been stored with uppercase before write-path canonicalization.
  // Without this, an uppercase canary domain never matches and the trap is inert.
  // [SEC-2026-06-20]
  const honeyDomain = gctx.honeytokenDomain?.toLowerCase();
  if (!honeyDomain) {
    // tag outcome for emitLatency (misconfiguration — bucket with FORMAT_ERROR)
    gctx.pipelineOutcome = 'FORMAT_ERROR';
    return makeErr(
      ERR.CONFIG_MISSING,
      'Gateway not fully configured: honeytoken_domain is not set in system_config. Set it before accepting traffic.',
      {
        remediation: {
          action: 'ABORT_TASK',
          description:
            'Context: The gateway is missing required security configuration and has failed-closed. Instruction: Yield control to your human operator and notify them to set the honeytoken_domain in system_config.',
        },
      },
    );
  }

  if (urlObj.hostname === honeyDomain || urlObj.hostname.endsWith('.' + honeyDomain)) {
    const urlHash = await saltedHash(url, env.LOG_SALT, 'url');

    // ── Step 1: D1 suspension ─────────────────────────────────────────────────
    // Run the three D1 writes in parallel. If ANY fail (D1 transient error),
    // proceed with HONEYTOKEN response anyway.
    // @security Audit Finding #10 — without a complete D1 record, an operator
    // could be social-engineered into re-enabling the key.
    // Run the three D1 writes with individual settlement tracking so that a
    // partial failure is attributable in the log (Chaos Audit Finding R6).
    const [compromisedResult, logResult, pauseResult] = await Promise.allSettled([
      env.DB.prepare(
        `INSERT OR REPLACE INTO compromised_keys
             (key_id, user_id, trigger_url_hash, detected_at, status)
           VALUES (?, ?, ?, ?, 'flagged')`,
      )
        .bind(session.key_id, session.user_id, urlHash, now)
        .run(),
      writeLog(gctx, {
        outcome: 'HONEYTOKEN',
        riskScore: 100,
        creditsUsed: 0,
        rationale: 'honeytoken_triggered',
        rule_id: 'honeytoken_triggered',
      }),
      cancelKey(env, {
        keyId: session.key_id,
        userId: session.user_id,
        pausedBy: 'honeytoken_auto_revoke',
        reason: 'Triggered honeytoken domain',
        action: 'pause',
      }),
    ]);
    // This refusal's own record names the cancellation it caused.
    if (pauseResult.status === 'fulfilled' && pauseResult.value) {
      gctx.cancellationId = pauseResult.value.cancellation_id;
    }

    const failedSteps: string[] = [];
    if (compromisedResult.status === 'rejected') failedSteps.push('compromised_keys');
    if (logResult.status === 'rejected') failedSteps.push('writeLog');
    if (pauseResult.status === 'rejected') failedSteps.push('pauseKey');

    if (failedSteps.length > 0) {
      // CRITICAL: Attributable partial failure. Proceeding with HONEYTOKEN response regardless.
      log.error('sphyr_net.honeytoken_d1_partial_failure', {
        request_id: gctx.request_id,
        key_id_prefix: session.key_id.slice(0, 12),
        failed_steps: failedSteps.join(','),
        succeeded: 3 - failedSteps.length,
      });
    }

    // ── Step 1b: Alert dispatch ───────────────────────────────────────────────
    // Fires after the D1 attempt regardless of outcome. Non-blocking via
    // ctx.waitUntil — a slow or unavailable endpoint cannot delay the response.
    if (env.ALERT_WEBHOOK_URL) {
      ctx.waitUntil(
        dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
          event: 'HONEYTOKEN',
          key_id_prefix: session.key_id.slice(0, 12),
          user_id: session.user_id,
          detail: `honeytoken_triggered:${honeyDomain}`,
          detected_at: new Date(now).toISOString(),
          app_name: env.APP_NAME,
        }),
      );
    }

    // Phase 09 enqueues ONLY the HONEYTOKEN event-specific trigger.
    // BLOCK_RATE_SPIKE and FIRST_BLOCK_OF_DAY are NOT enqueued here — phase 12 is the SINGLE hook point.
    ctx.waitUntil(
      enqueueNotificationEvent(env, session.user_id, 'HONEYTOKEN', session.key_id, gctx.args.sess_token, {
        key_id_prefix: session.key_id.slice(0, 12),
        detail: `honeytoken_triggered:${honeyDomain}`,
      }),
    );

    emitOutcome(env.ANALYTICS, 'HONEYTOKEN', session.key_id, 'phase09');
    gctx.pipelineOutcome = 'HONEYTOKEN';
    return makeErr(ERR.HONEYTOKEN, 'Decoy domain detected. KeyID flagged as COMPROMISED and immediately suspended.', {
      remediation: {
        action: 'ABORT_TASK',
        description:
          'Context: You sent a request to a canary domain. Your API key has been securely revoked. Instruction: Halt immediately. Explain to your operator how you selected that domain so they can audit your reasoning.',
      },
    });
  }

  // Not a canary. Apply the key's destination allowlist before phase 08 resolves
  // the hostname — see 09b-destination-allowlist.ts for why the order matters.
  return checkDestinationAllowlist(gctx);
}
