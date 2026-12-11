// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { constantTimeEqual } from '../../../lib/crypto';
import { dispatchSecurityAlert } from '../../../lib/alert';
import { autoPauseOnRepeatedViolation } from '../../../lib/auto-pause';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { emitOutcome } from '../../../lib/analytics';

/**
 * Phase 03 — Session checks (IP binding, header safety, HMAC failure handling,
 * index coherence, IP enforcement).
 * @security Audit Findings #3, #5.
 */
// eslint-disable-next-line max-lines-per-function -- Sequential security gates: IP-mismatch detection precedes D1 write by design (deferred until post-HMAC to block stolen-token D1 amplification); ipMismatch state flows into HMAC-failure and IP-enforcement branches, so detection and deferred write must stay co-located
export async function phaseSessionChecks(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, ctx, now } = gctx;
  const headers = gctx.args.headers;

  // ── 1b. Session IP binding (detection only — log deferred) ─────────────────
  // Detect the mismatch here but do NOT write to D1 yet. Writing a log
  // requires only a valid KV session token — an attacker who steals a token
  // could spam D1 writes simply by sending requests from a mismatched IP.
  // The log is written below, after HMAC proves the caller is authentic.
  const ipMismatch = Boolean(session.bound_ip && session.bound_ip !== gctx.ip);

  // ── V2: Header safety checks (consolidated single-pass) ─────────────────────
  // Three checks: non-ASCII keys, null-byte values, case collisions.
  // Collect-then-log pattern: one D1 write per check type, preserving
  // forensic completeness while preventing D1 amplification.
  if (headers && Object.keys(headers).length > 0) {
    // V2a: Reject keys containing characters outside RFC 7230 token set (!-~).
    for (const k of Object.keys(headers)) {
      if (/[^\x21-\x7E]/.test(k)) {
        if (session.dry_run) {
          gctx.dryRunFaults.push(`header_invalid_key:${[...k].slice(0, 32).join('')}`);
          break; // One log per check type — prevents D1 amplification
        } else {
          await writeLog(gctx, {
            outcome: 'BLOCKED',
            riskScore: 80,
            creditsUsed: 0,
            rationale: `header_invalid_key:${[...k].slice(0, 32).join('')}`,
            rule_id: 'header_invalid_key',
          });
          // tag outcome for emitLatency
          gctx.pipelineOutcome = 'HEADER_INVALID';
          return makeErr(ERR.HEADER_INVALID, 'Header keys must contain only visible ASCII characters (!-~).', {
            remediation: {
              action: 'FIX_HEADERS',
              description:
                'Context: HTTP header keys must be printable ASCII only (characters 0x21–0x7E). A key in your headers map contains a character outside that range. Instruction: Inspect each header key and remove or replace non-ASCII characters before retrying.',
            },
          });
        }
      }
    }

    // V2b: Reject null bytes in header VALUES (keys covered by V2a above).
    for (const [, v] of Object.entries(headers)) {
      if (v.includes('\x00')) {
        if (session.dry_run) {
          gctx.dryRunFaults.push('header_null_byte_value');
          break; // One log per check type
        } else {
          await writeLog(gctx, {
            outcome: 'BLOCKED',
            riskScore: 80,
            creditsUsed: 0,
            rationale: 'header_null_byte_value',
            rule_id: 'header_null_byte_value',
          });
          gctx.pipelineOutcome = 'HEADER_INVALID';
          return makeErr(ERR.HEADER_INVALID, 'Null bytes in header values are forbidden.', {
            remediation: {
              action: 'FIX_HEADERS',
              description:
                'Context: Null bytes in header values are a common injection vector and are unconditionally rejected. Instruction: Strip null bytes (\\x00) from all header values before retrying.',
            },
          });
        }
      }
    }

    // V2c: Reject keys that collide after lowercasing.
    const lowerMap = new Map<string, string>();
    const collisions: string[] = [];
    for (const k of Object.keys(headers)) {
      const lower = k.toLowerCase();
      const existing = lowerMap.get(lower);
      if (existing !== undefined && existing !== k) {
        collisions.push(lower);
      }
      lowerMap.set(lower, k);
    }
    if (collisions.length > 0) {
      const rationaleKeys = collisions.slice(0, 5).join('|');
      if (session.dry_run) {
        gctx.dryRunFaults.push(`header_collision:${rationaleKeys}`);
      } else {
        await writeLog(gctx, {
          outcome: 'BLOCKED',
          riskScore: 80,
          creditsUsed: 0,
          rationale: `header_collision:${rationaleKeys}`,
          rule_id: 'header_collision',
        });
        gctx.pipelineOutcome = 'HEADER_INVALID';
        return makeErr(ERR.HEADER_COLLISION, `Duplicate header key(s) after case normalization: "${collisions[0]}".`, {
          remediation: {
            action: 'FIX_HEADERS',
            description:
              'Context: After lowercasing, two of your header keys resolve to the same name (e.g., Content-Type and content-type). The gateway rejects ambiguous header sets to prevent smuggling. Instruction: Deduplicate your headers map so each canonical lowercase key appears once.',
          },
        });
      }
    }
  }

  // ── HMAC failure handling ───────────────────────────────────────────────────
  if (!gctx.sigValid) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 75,
      creditsUsed: 0,
      rationale: 'hmac_invalid',
      rule_id: 'hmac_invalid',
    });
    // never attribute key_id to HMAC failures — HMAC is not yet verified
    emitOutcome(gctx.env.ANALYTICS, 'HMAC_INVALID', null, 'phase03');

    // Auto-pause key after 3 HMAC failures in 60s (brute-force mitigation).
    // Guard on session — unauthenticated probes (null session) cannot poison
    // another key's counter.
    await autoPauseOnRepeatedViolation(
      env.SESSION_GUARD,
      env.SESSIONS,
      env.DB,
      session.key_id,
      session.user_id,
      'hmac',
      'Repeated HMAC failures — possible brute-force or key reuse',
      undefined,
      env,
    );

    gctx.pipelineOutcome = 'HMAC_INVALID';
    return makeErr(ERR.SIG_INVALID, 'HMAC-SHA256 verification failed. Check your signing secret.', {
      remediation: {
        action: 'RESIGN',
        description:
          "Context: The HMAC-SHA256 signature did not match the server's recomputation. This usually means the payload fields were assembled in the wrong order, the wrong HMAC secret was used, or a field value was coerced to a different type before hashing. Instruction: Re-read the SDK signing helper, confirm nonce:ts:url:method:bodyHash:headersHash:cat:traceId order, then re-sign.",
      },
    });
  }

  // ── Index Coherence Verification (PR 1 — Kill the Shadow) ──────────────────
  // Verify that the session token is explicitly bound to the per-agent key_sess index.
  // Positioned AFTER HMAC to prevent unauthenticated timing probes.
  // per-agent form key_sess:{key_id}:{agent_id} so concurrent agents
  // each hold independent slots and do not clobber each other's index entries.
  const indexedToken = await env.SESSIONS.get(`key_sess:${session.key_id}:${session.agent_id}`);
  if (indexedToken === null) {
    const isNewSession = now - session.created_at < 5000;
    if (!isNewSession) {
      if (env.ALERT_WEBHOOK_URL) {
        ctx.waitUntil(
          dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
            event: 'COHERENCE_FAILURE',
            key_id_prefix: session.key_id.slice(0, 12),
            user_id: session.user_id,
            detail: 'index_missing_old_session',
            detected_at: new Date(now).toISOString(),
            app_name: env.APP_NAME,
          }),
        );
      }
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 100,
        creditsUsed: 0,
        rationale: 'shadow_session_missing_index',
        rule_id: 'shadow_session_missing_index',
      });
      gctx.pipelineOutcome = 'SESS_INVALID';
      return makeErr(ERR.SESS_INVALID, 'Session coherence validation failed. Re-authenticate.', {
        remediation: {
          action: 'REAUTHENTICATE',
          description:
            'Context: Session tokens expire after 30 minutes or are invalidated by a key rotation. Instruction: Call audit_sess with your API key to obtain a new sess_token and nonce, then retry this call.',
        },
      });
    }
  } else if (!constantTimeEqual(indexedToken, gctx.args.sess_token)) {
    if (env.ALERT_WEBHOOK_URL) {
      ctx.waitUntil(
        dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
          event: 'COHERENCE_FAILURE',
          key_id_prefix: session.key_id.slice(0, 12),
          user_id: session.user_id,
          detail: 'index_mismatch_shadow_detected',
          detected_at: new Date(now).toISOString(),
          app_name: env.APP_NAME,
        }),
      );
    }
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 100,
      creditsUsed: 0,
      rationale: 'shadow_session_mismatch',
      rule_id: 'shadow_session_mismatch',
    });
    gctx.pipelineOutcome = 'SESS_INVALID';
    return makeErr(ERR.SESS_INVALID, 'Session coherence validation failed. Re-authenticate.');
  }

  // ── IP binding enforcement (HMAC verified — caller is now authenticated) ────
  // Only reached by callers who produced a valid HMAC signature, so the D1
  // write here cannot be triggered by an unauthenticated request.
  if (ipMismatch) {
    if (session.dry_run) {
      gctx.dryRunFaults.push('sess_ip_mismatch');
      // Audit mode: log the detection but allow the request through
    } else {
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 90,
        creditsUsed: 0,
        rationale: 'sess_ip_mismatch',
        rule_id: 'sess_ip_mismatch',
      });
      gctx.pipelineOutcome = 'SESS_INVALID';
      return makeErr(ERR.SESS_IP_MISMATCH, 'Session IP mismatch. Re-authenticate via audit_sess.', {
        remediation: {
          action: 'REAUTHENTICATE',
          description:
            'Context: Sessions are bound to the IP address that created them. Your IP appears to have changed (NAT rebind, VPN toggle, proxy hop). Instruction: Call audit_sess to create a new session from your current IP, then retry.',
        },
      });
    }
  }

  return null;
}
