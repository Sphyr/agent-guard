// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { generateId, verifyHmac, getHmacSecret, buildKeyring } from '../../lib/crypto';
import { makeErr, ERR } from '../utils/errors';

import log from '../../lib/log';
import { SphyrError } from '../../lib/server-error';
import { isGloballyPaused } from '../../lib/db/config';
import { isKeyPaused, getKeyFlags, scrubDestColumnsForUser } from '../../lib/db/keys';
import { loadAncestors, resolveLineage, type AncestorRow } from '../../lib/key-lineage';
import { currentCancellationId } from '../../lib/cancellation';
import { isValidSkillLabel } from '../../lib/skill-label';
import { loadSessionSecrets } from '../../lib/registered-secrets';
import { createUser, getCreditBalance } from '../../lib/db/credits';
import { checkRateLimit } from '../../lib/rate-limit';
import {
  IP_BACKSTOP_RPS,
  DEFAULTS,
  RETRY_MS_TRANSIENT_BACKOFF,
  HANDSHAKE_CONSTANT_TIME_MS,
  TIMEOUTS,
} from '../../lib/constants';
import type { Env, SessionData } from '../../types';

/**
 * Registers the `audit_sess` MCP tool — the mandatory HMAC-SHA256 handshake that
 * issues session tokens for `sphyr_net` and `user_bal`.
 *
 * Symmetric HMAC-SHA256 is the auth scheme (see the threat model
 * Decision"). Signing payload: key_id:agent_id:ts:client_nonce.
 *
 * @security **Atomicity contract (Audit Findings #1, #2):** The primary session
 * (`sess:{token}`) and the secondary index (`key_sess:{keyId}:{agentId}`) MUST both be
 * written synchronously via `await`. If the secondary index write fails, the
 * primary session is rolled back to prevent orphaned ghost sessions that are
 * invisible to admin Sess-Bust operations.
 *
 * @security **Session nonce (Finding #1 — Context Smuggling):** A UUID nonce is
 * generated at session creation, stored in the KV session, and returned to the
 * caller. `sphyr_net` requires this nonce in the HMAC payload, binding every
 * signature to this specific session. A stolen signature cannot be replayed in
 * any other session because the nonce will not match.
 */
// ─── Discovery schema (source of truth for /mcp.json manifest) ───────────────
export { AUDIT_SESS_INPUT_SCHEMA } from '../schemas';

// eslint-disable-next-line max-lines-per-function -- MCP server.tool() API requires schema and handler co-located in one call; the nested handler's length (justified separately at line 70) drives the outer count — no extraction without restructuring the registration call
export function registerAuditSessTool(
  server: McpServer,
  env: Env,
  ip: string,
  ctx: ExecutionContext,
  request_id?: string,
): void {
  server.tool(
    'audit_sess',
    'Mandatory HMAC-SHA256 handshake. Signs key_id:agent_id:ts:client_nonce with your signing_secret ' +
      'and issues a 30-minute session token stored at the edge. MUST be called at the start of every task ' +
      'to obtain a valid sess_token for sphyr_net and user_bal.',
    {
      key_id: z
        .string()
        .min(1)
        .max(64)
        .describe('The key_id component of your SPHYR_CREDENTIAL (before the dot). Max 64 characters.'),
      agent_id: z
        .string()
        .regex(/^[A-Za-z0-9_-]{1,64}$/)
        .describe('Random UUID identifying this agent process. Non-persistent; reset on restart.'),
      ts: z
        .string()
        .min(1)
        .max(20)
        .describe('Unix timestamp in seconds (as string) at the moment of signing. Rejected outside ±300 s.'),
      client_nonce: z
        .string()
        .min(1)
        .max(64)
        .describe('UUIDv4 generated fresh per handshake. Used for replay protection. Max 64 characters.'),
      sig: z
        .string()
        .min(1)
        .max(128)
        .describe('HMAC-SHA256(key_id:agent_id:ts:client_nonce, signing_secret). Lowercase hex. Max 128 characters.'),
    },
    // eslint-disable-next-line max-lines-per-function -- HMAC handshake skew+replay+D1+timing-pad is one atomic auth op; splitting breaks the security review surface
    async ({ key_id, agent_id, ts, client_nonce, sig }) => {
      // ── 0. Per-IP rate limit ─────────────────────────────────────────────────
      // Bounds API key enumeration throughput at the gateway layer.
      // Key: ip_audit:{ip} — separate from the per-key-id rl: namespace used by
      // sphyr_net to avoid cross-contamination.
      // @security Audit Finding: audit_sess lacked gateway-level rate limiting.
      const auditSessRl = await checkRateLimit(env.SESSION_GUARD, `ip_audit:${ip}`, IP_BACKSTOP_RPS, request_id, true);
      if (!auditSessRl.allowed) {
        return makeErr(
          ERR.RATE_LIMITED,
          `Too many session requests from this IP. Retry in ${auditSessRl.resetInMs}ms.`,
          {
            request_id,
            remediation: {
              action: 'BACKOFF',
              description: 'Session creation rate limit exceeded. Back off and retry.',
              parameters: { retry_after_ms: auditSessRl.resetInMs },
            },
          },
        );
      }

      // ── 1. HMAC handshake authentication (AUTH-01/02/03/06/07/08) ────────────
      //
      // @security AUTH-06: Symmetric HMAC-SHA256 per the written 135-SPEC threat-model
      // pass. AES-256-GCM-at-rest neutralizes the DB-dump case. v1/v2 prefix leaves
      // Ed25519 open for future upgrade.
      //
      // @security (T-skew): Check timestamp before doing any replay work.
      // Reject ts outside ±CLOCK_SKEW_WINDOW_SEC (300s). AUTH-07: all handshake
      // failures return AUTH_FAILED — no new error codes.
      //
      // @security (T-timing): Constant-time padding (HANDSHAKE_CONSTANT_TIME_MS)
      // eliminates the timing oracle between valid and invalid paths. Both paths
      // consume equal wall-clock time. LATENCY-FUTURE-01: measure production P99
      // and adjust if observed P99 > HANDSHAKE_CONSTANT_TIME_MS.
      const handshakeStart = Date.now();

      const tsNow = Math.floor(Date.now() / 1000);
      const tsNum = parseInt(ts, 10);
      if (Math.abs(tsNow - tsNum) > TIMEOUTS.CLOCK_SKEW_WINDOW_SEC) {
        // Pad before returning to preserve timing oracle defense.
        const skewElapsed = Date.now() - handshakeStart;
        const skewPadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - skewElapsed);
        if (skewPadMs > 0) await new Promise<void>((r) => setTimeout(r, skewPadMs));
        return makeErr(ERR.AUTH_FAILED, 'Request timestamp outside ±5 min window.', {
          request_id,
          remediation: {
            action: 'RESIGN',
            description:
              'Context: The request timestamp is outside the ±300 second window. Instruction: Re-sign with the current Unix timestamp and retry.',
          },
        });
      }

      // Build AUTH-08 payload: key_id:agent_id:ts:client_nonce
      const payload = `${key_id}:${agent_id}:${ts}:${client_nonce}`;
      const normalizedSig = sig.toLowerCase();

      // @security (T-replay): claim() and verifyHmac() run concurrently.
      // claim() writes the sig to the DO replay store; verifyHmac() checks the sig
      // against the stored HMAC secret. If claim() throws, fail-closed.
      // @security (T-timing): getHmacSecret returns the random unresolvable-secret
      // dummy for an unknown/undecryptable key — verifyHmac STILL RUNS (no early return),
      // ensuring both paths take the same time. The dummy is unguessable, so an
      // existing-but-undecryptable key cannot be forged against it (SEC-2026-0630-01).
      const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(key_id));
      const hmacSecret = await getHmacSecret(key_id, env.DB, buildKeyring(env), request_id);

      let notReplay: boolean;
      let sigValid: boolean;
      try {
        [notReplay, sigValid] = await Promise.all([
          stub.claim(normalizedSig, TIMEOUTS.CLOCK_SKEW_WINDOW_SEC * 2),
          verifyHmac(payload, normalizedSig, hmacSecret),
        ]);
      } catch (doErr) {
        // Fail-closed: claim() throw → cannot guarantee non-replay → reject.
        log.error('audit_sess.replay_cache_error', {
          request_id,
          error:
            doErr instanceof SphyrError
              ? doErr
              : new SphyrError('AUDIT_SESS_REPLAY_CACHE_ERROR', {
                  caught: true,
                  errName: doErr?.constructor?.name ?? 'UnknownError',
                }),
        });
        const doElapsed = Date.now() - handshakeStart;
        const doPadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - doElapsed);
        if (doPadMs > 0) await new Promise<void>((r) => setTimeout(r, doPadMs));
        return makeErr(ERR.SIG_PROCESSING_ERROR, 'Request validation failed. Please retry.', {
          request_id,
          remediation: {
            action: 'RESIGN',
            description:
              'Context: An internal error occurred during signature verification. Instruction: Wait 500 ms and retry with a fresh signature.',
          },
        });
      }

      // Both notReplay AND sigValid must be true for auth to succeed.
      if (!notReplay || !sigValid) {
        const authElapsed = Date.now() - handshakeStart;
        const authPadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - authElapsed);
        if (authPadMs > 0) await new Promise<void>((r) => setTimeout(r, authPadMs));
        return makeErr(ERR.AUTH_FAILED, 'Invalid credential or replay detected.', {
          request_id,
          remediation: {
            description:
              'Context: HMAC verification failed or the nonce was already used. Instruction: Check your SPHYR_CREDENTIAL and ensure you are generating a fresh client_nonce per handshake.',
          },
        });
      }

      // ── 1a. Pause checks (parallel) ──────────────────────────────────────────
      // Run both KV-backed checks concurrently. isKeyPaused uses KV-cached D1
      // state for outage resilience. isGloballyPaused same.
      const [keyPaused, globalPaused] = await Promise.all([
        isKeyPaused(env.DB, key_id, env.SESSIONS),
        isGloballyPaused(env.DB, env.SESSIONS),
      ]);

      if (keyPaused) {
        // The signed cancellation behind the pause (lib/cancellation.ts), read before
        // the padding so the reply time stays constant.
        const cancellationId = await currentCancellationId(env.DB, key_id);
        const kpElapsed = Date.now() - handshakeStart;
        const kpPadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - kpElapsed);
        if (kpPadMs > 0) await new Promise<void>((r) => setTimeout(r, kpPadMs));
        return makeErr(ERR.KEY_PAUSED, 'This API key is suspended.', {
          request_id,
          cancellation_id: cancellationId,
          remediation: { description: 'Contact support to reinstate your key.' },
        });
      }

      if (globalPaused) {
        const gpElapsed = Date.now() - handshakeStart;
        const gpPadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - gpElapsed);
        if (gpPadMs > 0) await new Promise<void>((r) => setTimeout(r, gpPadMs));
        return makeErr(ERR.GLOBAL_PAUSE, 'System is globally paused.', {
          request_id,
          remediation: {
            action: 'BACKOFF',
            description: 'In DEGRADED MODE you may only communicate with the whitelist domains.',
            parameters: {
              retry_after_ms: 60000,
              degraded_mode: true,
              whitelist: ['api.openai.com', 'api.anthropic.com'],
            },
          },
        });
      }

      // ── 1b. D1 user_id binding ────────────────────────────────────
      // @security (T-access): user_id from D1 console_keys, fail-closed.
      // Deny if row missing OR revoked_at NOT NULL.
      const keyRow = await env.DB.prepare('SELECT user_id, revoked_at FROM console_keys WHERE key_id = ? LIMIT 1')
        .bind(key_id)
        .first<{ user_id: string; revoked_at: string | null }>();

      if (!keyRow || keyRow.revoked_at !== null) {
        const d1Elapsed = Date.now() - handshakeStart;
        const d1PadMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - d1Elapsed);
        if (d1PadMs > 0) await new Promise<void>((r) => setTimeout(r, d1PadMs));
        return makeErr(ERR.AUTH_FAILED, 'Invalid credential.', {
          request_id,
          remediation: {
            description: 'Context: Credential not found or revoked. Instruction: Check your SPHYR_CREDENTIAL.',
          },
        });
      }

      // Apply constant-time padding here — main crypto path complete.
      // Both valid and invalid paths reach this point by the time padding fires
      // on successful auth (invalid paths return early with their own padding above).
      const authElapsed = Date.now() - handshakeStart;
      const padMs = Math.max(0, HANDSHAKE_CONSTANT_TIME_MS - authElapsed);
      if (padMs > 0) await new Promise<void>((r) => setTimeout(r, padMs));

      // ── 2. Issue session token ──────────────────────────────────────────────
      // Read dry_run flag once here and cache in the session so sphyr_net
      // can check session.dry_run without additional D1 I/O per request.
      const keyFlags = await getKeyFlags(env.DB, key_id);
      const {
        has_hourly_limit,
        inbound_safety_mode,
        max_response_bytes,
        products_enabled,
        tool_drift_mode,
        entropy_allow_rules,
        entropy_builtin_rules_enabled,
        parent_key_id,
        card_fingerprint,
      } = keyFlags;

      // ── 1c. Key lineage (child keys, migration 0051) ─────────────────────────
      // A child key is checked against its ancestors as they are now: a paused,
      // revoked or unknown ancestor, a cycle, a chain deeper than 8 or an ancestor
      // of another user (LINEAGE_CROSS_USER) refuses the session; the child's
      // allowlist is cut to what every ancestor still covers.
      // A root key (no parent) skips this block and keeps its own settings.
      let ancestors: AncestorRow[] = [];
      if (parent_key_id !== null) {
        const lineage = await loadAncestors(env.DB, key_id, parent_key_id);
        if (!lineage.ok) {
          log.warn('audit_sess.lineage_refused', {
            key_id_prefix: key_id.slice(0, 12),
            reason: lineage.reason,
            ancestor_key_id_prefix: lineage.key_id.slice(0, 12),
          });
          // A link to another user's key can only come from data written before the
          // admin route checked users (or written around it). Refuse the session with
          // its own code; nothing about the other user's key (state, cancellation) is read.
          if (lineage.reason === 'cross_user') {
            return makeErr(ERR.LINEAGE_CROSS_USER, 'This key is linked to a parent key of a different user.', {
              request_id,
              remediation: {
                description:
                  'Context: The key chain this key belongs to crosses users, which is never allowed. Instruction: Do not retry. Ask your human operator to reissue this key under a key of the same user.',
              },
            });
          }
          // A revoked ancestor points at its signed cancellation, when it has one.
          const cancellationId =
            lineage.reason === 'ancestor_revoked' ? await currentCancellationId(env.DB, lineage.key_id) : null;
          return makeErr(ERR.AUTH_FAILED, 'This key was issued under a key that is not valid.', {
            request_id,
            cancellation_id: cancellationId,
            remediation: {
              description: `Context: The key chain this key belongs to failed a check (${lineage.reason}). Instruction: Do not retry. Ask your human operator to reissue this key under a valid parent.`,
            },
          });
        }
        ancestors = lineage.ancestors;
        const ancestorPaused = await Promise.all(ancestors.map((a) => isKeyPaused(env.DB, a.key_id, env.SESSIONS)));
        const pausedIdx = ancestorPaused.indexOf(true);
        if (pausedIdx !== -1) {
          const cancellationId = await currentCancellationId(env.DB, ancestors[pausedIdx]!.key_id);
          return makeErr(ERR.KEY_PAUSED, 'A key this key was issued under is suspended.', {
            request_id,
            cancellation_id: cancellationId,
            remediation: {
              description: `Context: Ancestor key ${ancestors[pausedIdx]!.key_id} is suspended, which suspends every key issued under it. Instruction: Do not retry. Notify your human operator.`,
            },
          });
        }
      }
      const resolved = resolveLineage(
        {
          destination_allowlist: keyFlags.destination_allowlist,
          destination_allowlist_mode: keyFlags.destination_allowlist_mode,
          dry_run: keyFlags.dry_run,
          owner: keyFlags.owner,
        },
        ancestors,
      );
      if (resolved.dropped.length > 0) {
        log.warn('audit_sess.lineage_narrowed', {
          key_id_prefix: key_id.slice(0, 12),
          dropped_entries: resolved.dropped.length,
        });
      }
      const { dry_run, destination_allowlist, destination_allowlist_mode, owner } = resolved;

      // Skill label (migration 0055): copied into records only for a child key, the
      // only kind admin_set_key_lineage labels. A label on a root key (written some
      // other way) or one that is not a valid label is left out, never signed.
      const skill = ancestors.length > 0 && isValidSkillLabel(keyFlags.skill) ? keyFlags.skill : undefined;

      // Shared budget (WP6): a child's spend counts against every ancestor's cap, so
      // the session charges the chain when any member of it has a lifetime cap.
      // Phase 10 charges [key_id, ...lineage]; a root key keeps its own flag.
      const has_spend_limit = keyFlags.has_spend_limit || ancestors.some((a) => a.has_spend_limit === true);

      // ── 1d. Registered secrets (migration 0052) ──────────────────────────────
      // The key's own registered values and every ancestor's. A child cannot drop
      // or relax an ancestor's. An unreadable row refuses the session (fail closed).
      const registered = await loadSessionSecrets(env.DB, [key_id, ...ancestors.map((a) => a.key_id)]);
      if (!registered.ok) {
        log.warn('audit_sess.registered_secrets_refused', {
          key_id_prefix: key_id.slice(0, 12),
          reason: registered.reason,
        });
        return makeErr(ERR.AUTH_FAILED, 'The registered secrets of this key cannot be read.', {
          request_id,
          remediation: {
            description: `Context: The registered secrets of this key or a key above it failed a check (${registered.reason}). Instruction: Do not retry. Notify your human operator.`,
          },
        });
      }

      if (!has_spend_limit) {
        log.warn('audit_sess.no_spend_limit', { key_id_prefix: key_id.slice(0, 12) });
      }

      // ── privacy_mode: read once at handshake and cache in session ──
      // This is the ONLY correct place to read privacy_mode — per-request D1 reads
      // on the hot path are prohibited. The cached flag can lag a privacy_mode
      // change by up to the session TTL (same staleness class as cached dry_run flag).
      // The retroactive scrub (scrubDestColumnsForUser) covers already-stored rows,
      // but in-flight sessions may write plaintext until renewal — this is accepted and
      // documented (Pitfall 1).'s toggle endpoint calls
      // scrubDestColumnsForUser to clean pre-opt-in rows retroactively.
      const privacyModeRow = await env.DB.prepare('SELECT privacy_mode FROM users WHERE id = ? LIMIT 1')
        .bind(keyRow.user_id)
        .first<{ privacy_mode: number }>();
      const privacyMode = (privacyModeRow?.privacy_mode ?? 0) === 1;

      // a: idempotent handshake re-scrub (closure).
      // When privacy_mode=1, fire-and-forget scrub via the CANONICAL helper
      // (scrubDestColumnsForUser — do NOT hand-roll inline SQL; DRY per cross-AI review).
      // IS NOT NULL guard in the helper bounds work to unscrubbed rows.
      // Explicit .catch with log.error ensures failure is observable and
      // never blocks session creation (Gemini LOW + Cursor convergence).
      if (privacyMode) {
        scrubDestColumnsForUser(env.DB, keyRow.user_id).catch((err) => {
          // Idempotent re-scrub; must not block session creation
          log.error('audit_sess.handshake_rescrub_failed', {
            error:
              err instanceof SphyrError
                ? err
                : new SphyrError('AUDIT_SESS_RESCRUB_FAILED', {
                    caught: true,
                    errName: err?.constructor?.name ?? 'UnknownError',
                  }),
          });
        });
      }

      const sess_token = generateId();
      const ttl = parseInt(env.SESSION_TTL_SEC, 10) || DEFAULTS.SESSION_TTL_SEC;
      const now = Date.now();

      // store verified agent_id in SessionData
      const session: SessionData = {
        key_id,
        user_id: keyRow.user_id,
        agent_id,
        risk_score: 0, // Placeholder — per-request rule severity from IP/geo/velocity signals.
        created_at: now,
        nonce: generateId(),
        bound_ip: ip,
        dry_run: dry_run || undefined,
        // Omit when false (default off) — follows the dry_run omit-when-false pattern.
        // Up-to-session-TTL lag after opt-in is accepted (Pitfall 1) —'s
        // toggle endpoint calls scrubDestColumnsForUser to scrub already-stored rows retroactively.
        privacy_mode: privacyMode || undefined,
        has_spend_limit: has_spend_limit || undefined,
        has_hourly_limit: has_hourly_limit || undefined,
        inbound_safety_mode: inbound_safety_mode && inbound_safety_mode !== 'BLOCK' ? inbound_safety_mode : undefined,
        max_response_bytes: max_response_bytes ?? undefined,
        products_enabled: products_enabled !== 'gateway,trace' ? products_enabled : undefined,
        entropy_allow_rules: entropy_allow_rules ?? undefined,
        // Omit when enabled (the default) to keep the session compact; store false to disable.
        entropy_builtin_rules_enabled: entropy_builtin_rules_enabled ? undefined : false,
        destination_allowlist: destination_allowlist ?? undefined,
        // Omit ENFORCE (the default) to keep the session compact.
        destination_allowlist_mode: destination_allowlist_mode === 'MONITOR' ? 'MONITOR' : undefined,
        // Lineage fields are omitted for a root key with no owner or card, keeping
        // such a session byte-identical to one made before migration 0051.
        lineage: ancestors.length > 0 ? ancestors.map((a) => a.key_id) : undefined,
        owner: owner ?? undefined,
        card_fingerprint: card_fingerprint ?? undefined,
        // Omitted when none, keeping such a session byte-identical to one made before 0055.
        skill,
        // Omitted when none, keeping such a session byte-identical to one made before 0052.
        registered_secrets: registered.secrets.length > 0 ? registered.secrets : undefined,
      };

      // @security **Sess-Bust concurrent auth race:** Steps 2b–2c form a 4-step KV
      // sequence (read old token → delete old session → write new session → write index)
      // that is not atomic. Two concurrent handshakes from the same key_id+agent_id can
      // both read the same oldToken, both attempt to delete it, and produce two live sessions
      // (ghost + real). Mitigations that make this non-exploitable:
      //   1. The phase 03 coherence check (index_mismatch) blocks ghost sessions — the index
      //      points to whichever new session won the write race; the other is orphaned.
      //   2. Ghost sessions expire naturally via SESSION_TTL_SEC (30 min max).
      //   3. A stolen ghost session still requires a valid HMAC signed with the key's nonce.
      // Durable Objects are the correct atomic fix for full elimination of this window.

      // ── Step 2b. Evict ONLY this agent's prior session ──────────
      // @security SESSION-05: per-agent eviction — MUST NOT touch any other agent's
      // key_sess:${key_id}:* entry. Other agents keep their sessions.
      const oldToken = await env.SESSIONS.get(`key_sess:${key_id}:${agent_id}`);
      if (oldToken) {
        try {
          await env.SESSIONS.delete(`sess:${oldToken}`);
        } catch (evictErr) {
          // Old session survives — it will expire naturally via TTL but is
          // replayable until then. Log for forensic awareness.
          log.error('audit_sess.old_session_eviction_failed', {
            key_id_prefix: key_id.slice(0, 12),
            agent_id,
            error:
              evictErr instanceof SphyrError
                ? evictErr
                : new SphyrError('AUDIT_SESS_EVICTION_FAILED', {
                    caught: true,
                    errName: evictErr?.constructor?.name ?? 'UnknownError',
                  }),
            ttl_expiry_sec: 1800,
            mitigation: 'phase03_index_mismatch_coherence_check',
            runbook:
              'ghost session expires naturally via SESSION_TTL_SEC (1800s); safe to monitor and ignore unless frequency increases',
          });
        }
      }

      await env.SESSIONS.put(`sess:${sess_token}`, JSON.stringify(session), {
        expirationTtl: ttl,
      });

      // ── Step 2c. Write per-agent secondary index (SESSION-01/02) ─────────────
      // key_sess:{key_id}:{agent_id} → sess_token
      // MUST be `await` (not ctx.waitUntil) — admin_set_dry_run reads this
      // index to patch live sessions. A deferred write creates a race window
      // where concurrent handshakes produce ghost sessions invisible to admin
      // operations. @security Audit Findings #1, #2.
      //
      // If this write fails, roll back the primary session to fail-closed:
      // no ghost session can exist without a working secondary index.
      try {
        await env.SESSIONS.put(`key_sess:${key_id}:${agent_id}`, sess_token, { expirationTtl: ttl });
      } catch (indexErr) {
        log.error('audit_sess.secondary_index_write_failed', {
          key_id_prefix: key_id.slice(0, 12),
          agent_id,
          error:
            indexErr instanceof SphyrError
              ? indexErr
              : new SphyrError('AUDIT_SESS_INDEX_WRITE_FAILED', {
                  caught: true,
                  errName: indexErr?.constructor?.name ?? 'UnknownError',
                }),
          rollback: 'primary_session_delete_attempted',
        });
        try {
          await env.SESSIONS.delete(`sess:${sess_token}`);
        } catch {
          /* best-effort cleanup */
        }
        return makeErr(ERR.SESSION_CREATE_FAILED, 'Session creation failed due to a transient error. Please retry.', {
          request_id,
          remediation: {
            action: 'BACKOFF',
            description: 'A transient KV error prevented session creation. Wait and retry audit_sess.',
            parameters: { retry_after_ms: RETRY_MS_TRANSIENT_BACKOFF },
          },
        });
      }

      // ── 3. Bootstrap user + credit row (INSERT OR IGNORE — safe to repeat) ──
      // Ensures adjustCredits never fails due to a missing row, regardless of
      // whether the user arrived via Stripe webhook or direct API key issuance.
      await createUser(env.DB, { id: session.user_id });

      // ── 3a. Read credit balance ────────────────────────────────────
      // MUST run AFTER createUser — INSERT OR IGNORE guarantees the credit_balances
      // row exists before this read (reversing order returns 0 on first handshake).
      // @security wrapped in try/catch — a transient D1 error on this
      // NON-CRITICAL field must not fail the auth handshake (review W1).
      let balance: number | null = null;
      try {
        balance = await getCreditBalance(env.DB, session.user_id);
      } catch (balanceErr) {
        log.warn('audit_sess.balance_read_failed', {
          request_id,
          error:
            balanceErr instanceof SphyrError
              ? balanceErr
              : new SphyrError('AUDIT_SESS_BALANCE_READ_FAILED', {
                  caught: true,
                  errName: balanceErr?.constructor?.name ?? 'UnknownError',
                }),
        });
        // balance remains null — degraded response, handshake still succeeds
      }

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              sess_token,
              // nonce must be included in all sphyr_net HMAC signatures.
              // Signing payload (v2, length-prefixed): "sphyr-net-v2:" + LP(nonce) + LP(ts)
              //   + LP(url) + LP(method) + LP(bodyHash) + LP(headersHash) + LP(cat) + LP(trace_id)
              // @security Finding #1 (Context Smuggling)
              nonce: session.nonce,
              expires_in_sec: ttl,
              key_id,
              // Field removed post-135: per-request quota counting is internal; SDKs must not depend on it.
              issued_at: new Date(now).toISOString(),
              // absolute expiry as ISO-8601; uses existing `now` (same epoch as issued_at) for consistency.
              expires_at: new Date(now + ttl * 1000).toISOString(),
              // credit balance (number on success, null on transient D1 error — see 3a above).
              balance,
              // echo back the verified agent_id from the HMAC-signed handshake payload.
              agent_id,
              // tool_drift_mode: omit when 'LOG' (the default); SDK caches per-instance from response body.
              // NOT stored in KV session — sphyr_net reads it from the audit_sess response.
              ...(tool_drift_mode !== 'LOG' ? { tool_drift_mode } : {}),
            }),
          },
        ],
      };
    },
  );
}
