// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { cancelKey } from '../../lib/cancellation';
import { setGlobalPause } from '../../lib/db/config';
import { orchestrateKeyResume, verifyKeyNotCompromised } from '../../lib/admin';
import { enqueueNotificationEvent } from '../../lib/webhooks';
import log from '../../lib/log';
import { SphyrError } from '../../lib/server-error';
import type { Env } from '../../types';
import { parseSession } from '../../types';

// eslint-disable-next-line max-lines-per-function -- MCP server.tool() API requires schema and handler co-located; schema verbosity (4 fields: enum target, optional key_id, bounded reason, enum+default action) and the nested handler (justified at line 40) jointly drive the count
export function registerEmergencyStopTool(server: McpServer, env: Env, _ip: string): void {
  server.tool(
    'emergency_stop',
    '(Admin Only) Instantly pauses a specific KeyID or the entire global system. ' +
      'Use when a breach, exfiltration attempt, or anomalous behaviour is detected. ' +
      'A paused KeyID falls into DEGRADED MODE and can only reach the whitelist.',
    {
      target: z.enum(['key', 'global']).describe('"key" acts on a single KeyID; "global" acts on the entire system'),
      target_key_id: z
        .string()
        .max(256)
        .optional()
        .describe('The key_id to act on. Required when target="key". Max 256 characters.'),
      reason: z
        .string()
        .min(1)
        .max(1024)
        .describe('Human-readable reason (logged in D1 for audit trail). Max 1024 characters.'),
      action: z
        .enum(['pause', 'resume'])
        .default('pause')
        .describe('"pause" suspends traffic; "resume" reinstates a previously paused key/system'),
    },
    // eslint-disable-next-line max-lines-per-function -- Single-tool handler; global/key branching with pause+resume paths and full MCP response boilerplate is inherently verbose
    async ({ target, target_key_id, reason, action }) => {
      const timestamp = new Date().toISOString();

      // ── Global pause / resume ────────────────────────────────────────────────
      if (target === 'global') {
        const pausing = action !== 'resume';
        await setGlobalPause(env.DB, env.SESSIONS, pausing, 'emergency_stop');
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify({
                status: pausing ? 'GLOBAL_PAUSE_ACTIVATED' : 'GLOBAL_PAUSE_LIFTED',
                message: pausing
                  ? 'All traffic halted except whitelist: api.openai.com, api.anthropic.com'
                  : 'Global pause lifted. Traffic is flowing normally.',
                timestamp,
                reason,
              }),
            },
          ],
        };
      }

      // ── Per-key pause / resume ───────────────────────────────────────────────
      if (!target_key_id) {
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify({
                error: 'target_key_id is required when target="key".',
                code: 'INVALID_PARAMS',
              }),
            },
          ],
          isError: true,
        };
      }

      if (action === 'resume') {
        // Honeytoken guard — compromised keys require human clearance via /admin dashboard.
        try {
          await verifyKeyNotCompromised(env.DB, target_key_id);
        } catch {
          return {
            content: [
              {
                type: 'text' as const,
                text: JSON.stringify({
                  error: 'Key is flagged COMPROMISED (honeytoken). Human review required via /admin dashboard.',
                  code: 'COMPROMISED_KEY_BLOCKED',
                }),
              },
            ],
            isError: true,
          };
        }

        // D1-only resume
        const resumeResult = await orchestrateKeyResume(env, target_key_id);
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify({
                status: 'KEY_RESUMED',
                key_id: target_key_id,
                rl_keys_cleared: resumeResult.rl_keys_cleared,
                resumed_at: resumeResult.resumed_at,
                reason,
                message: 'Key re-enabled in D1. Agent can resume normal operation.',
              }),
            },
          ],
        };
      }

      // @security L2 — Resolve owner user_id before calling pauseKey so the
      // paused_keys record retains the ownership link for forensic audit.
      // Three-step cascade using only local resources:
      //   a. KV: fan-out scan key_sess:{keyId}:* → first session.user_id found
      //   b. D1: SELECT user_id FROM console_keys WHERE key_id = ? (request_logs.user_id is a hash, not reversible; console_keys retains raw FK)
      //   c. Null — SQLite allows NULL in FK columns; dormant keys have no resolvable owner
      let resolvedUserId: string | null = null;
      try {
        // Fan-out scan: enumerate all per-agent index keys and grab user_id from first session
        const prefix = `key_sess:${target_key_id}:`;
        let cursor: string | undefined;
        const indexKeys: string[] = [];
        do {
          const result = await env.SESSIONS.list({ prefix, ...(cursor ? { cursor } : {}) });
          indexKeys.push(...result.keys.map((k: { name: string }) => k.name));
          if (result.list_complete) break;
          cursor = result.cursor;
        } while (true);

        // Collect sess tokens, delete all sessions and index keys (SESSION-03: evict all agents)
        const deleteOps: Promise<void>[] = [];
        for (const indexKey of indexKeys) {
          const sessToken = await env.SESSIONS.get(indexKey);
          if (sessToken) {
            if (!resolvedUserId) {
              const rawSess = await env.SESSIONS.get(`sess:${sessToken}`);
              if (rawSess) {
                const sess = parseSession(rawSess);
                resolvedUserId = sess?.user_id ?? null;
              }
            }
            deleteOps.push(env.SESSIONS.delete(`sess:${sessToken}`));
          }
          deleteOps.push(env.SESSIONS.delete(indexKey));
        }
        await Promise.all(deleteOps);
      } catch {
        /* KV unavailable — fall through to D1 */
      }

      if (!resolvedUserId) {
        try {
          // request_logs.user_id is a HMAC hash (not reversible).
          // console_keys retains raw user_id as the canonical FK for each key_id.
          const row = await env.DB.prepare('SELECT user_id FROM console_keys WHERE key_id = ? LIMIT 1')
            .bind(target_key_id)
            .first<{ user_id: string }>();
          resolvedUserId = row?.user_id ?? null;
        } catch {
          /* D1 unavailable — fall through to sentinel */
        }
      }

      // null is safe for the FK column (SQLite skips FK checks on NULL).
      // resolvedUserId is non-null when a session or request log was found.
      const pauseUserId: string | null = resolvedUserId;

      // D1-only pause, then its signed cancellation record (null when none
      // could be signed; the pause stands either way).
      const cancellation = await cancelKey(env, {
        keyId: target_key_id,
        userId: pauseUserId,
        pausedBy: 'emergency_stop',
        reason,
        action: 'pause',
      });

      // Notify user webhook subscribers — synchronous because no ctx.waitUntil available in MCP tools.
      // Failure is swallowed so the tool response always reflects the pause outcome, not webhook delivery.
      if (pauseUserId) {
        try {
          // KEY_PAUSED is an admin action (not session-scoped) → sessionHash = null.
          // BLOCK_RATE_SPIKE and FIRST_BLOCK_OF_DAY are NOT enqueued here — phase 12 is the SINGLE hook point.
          await enqueueNotificationEvent(env, pauseUserId, 'KEY_PAUSED', target_key_id!, null, {
            key_id_prefix: target_key_id!.slice(0, 12),
            paused_by: 'emergency_stop',
            reason,
          });
        } catch (e) {
          log.warn('webhooks.emergency_stop_enqueue_failed', {
            error: e instanceof SphyrError ? e : new SphyrError('EMERGENCY_STOP_ENQUEUE_FAILED', { caught: true }),
          });
        }
      }

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              status: 'KEY_PAUSED',
              key_id: target_key_id,
              paused_at: timestamp,
              reason,
              message: 'Key disabled in D1. Agent falls into DEGRADED MODE.',
              cancellation,
            }),
          },
        ],
      };
    },
  );
}
