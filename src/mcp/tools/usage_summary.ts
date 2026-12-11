// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { verifyHmac, saltedHash, getHmacSecret, buildKeyring } from '../../lib/crypto';
import { makeErr, ERR } from '../utils/errors';
import { validateSession, checkIpBinding } from './shared';

import { getCreditBalance } from '../../lib/db/credits';
import { isKeyPaused } from '../../lib/db/keys';
import { TIMEOUTS } from '../../lib/constants';
import type { Env } from '../../types';

// ─── Discovery schema (source of truth for /mcp.json manifest) ───────────────
export { USAGE_SUMMARY_INPUT_SCHEMA } from '../schemas';

// ─── Tool registration ────────────────────────────────────────────────────────
// eslint-disable-next-line max-lines-per-function -- Security pipeline with 8 sequential gates (clock skew, HMAC, replay, IP binding, revocation, DB query, timing jitter); shared session context makes step extraction impractical
export function registerUsageSummaryTool(server: McpServer, env: Env, ip: string, request_id?: string): void {
  server.tool(
    'usage_summary',
    'Returns a usage summary for the authenticated session: total requests in the last 24 hours, ' +
      'counts by outcome (ALLOWED, BLOCKED, QUOTA_EXCEEDED, etc.), and current credit balance. ' +
      "All results are strictly scoped to the caller's own account via the validated session.",
    {
      sess_token: z.string().uuid().describe('Active session token obtained from audit_sess'),
      sig: z
        .string()
        .min(1)
        .max(128)
        .describe(
          'HMAC-SHA256 of "usage_summary:<sess_token>:<ts>" signed with your HMAC signing secret. ' +
            'Payload: the literal string "usage_summary:" followed by the sess_token UUID, ' +
            'a colon, and the Unix timestamp in seconds (matching the ts parameter).',
        ),
      ts: z
        .number()
        .int()
        .describe(
          `Unix timestamp in seconds at the moment of signing. Rejected if more than ±${TIMEOUTS.CLOCK_SKEW_WINDOW_SEC} seconds from server time.`,
        ),
    },
    // eslint-disable-next-line max-lines-per-function -- auth + replay + IP + D1 queries are tightly coupled and can't be cleanly split
    async ({ sess_token, sig, ts }) => {
      // ── 1. Validate session ─────────────────────────────────────────────────
      const sessResult = await validateSession(env, sess_token);
      if ('error' in sessResult) return sessResult.error;
      const { session } = sessResult;

      // ── 2. Clock skew check (same ±300s window as sphyr_net) ────────────────
      const serverTs = Math.floor(Date.now() / 1000);
      if (Math.abs(serverTs - ts) > TIMEOUTS.CLOCK_SKEW_WINDOW_SEC) {
        return makeErr(
          ERR.SIG_EXPIRED,
          `Timestamp out of allowed ±${TIMEOUTS.CLOCK_SKEW_WINDOW_SEC}s window. Re-sign with a fresh ts.`,
          {
            request_id,
            remediation: {
              action: 'RESIGN',
              description:
                'Clock skew exceeded. Ensure your system clock is NTP-synchronized and re-sign with the current timestamp.',
            },
          },
        );
      }

      // ── 3. HMAC verification (fail-closed — before any D1 I/O) ─────────────
      // Payload commits to the tool name, sess_token, and ts so a sig cannot be
      // replayed across different tools, sessions, or time windows.
      const payload = `usage_summary:${sess_token}:${ts}`;
      const hmacSecret = await getHmacSecret(session.key_id, env.DB, buildKeyring(env), request_id);
      const sigValid = await verifyHmac(payload, sig, hmacSecret);

      if (!sigValid) {
        return makeErr(ERR.SIG_INVALID, 'HMAC-SHA256 verification failed. Check your signing secret.', {
          request_id,
          remediation: {
            action: 'RESIGN',
            description: 'HMAC verification failed. Verify your signing secret and refer to the SDK documentation.',
          },
        });
      }

      // ── 4. Replay prevention (atomic DO claim — same pattern as sphyr_net phase 02) ──
      // Uses SESSION_GUARD Durable Object for atomic check-and-set, eliminating the
      // TOCTOU race of the prior KV read-then-write pattern. Sharded by key_id so each
      // key's replay state is isolated (consistent with phase 02's sharding strategy).
      const normalizedSig = sig.toLowerCase();
      const replayShardKey = session.key_id;
      const stub = env.SESSION_GUARD.get(env.SESSION_GUARD.idFromName(replayShardKey));
      let claimed: boolean;
      try {
        claimed = await stub.claim(normalizedSig, TIMEOUTS.CLOCK_SKEW_WINDOW_SEC);
      } catch {
        return makeErr(ERR.SIG_PROCESSING_ERROR, 'Replay cache unavailable. Please retry.', {
          request_id,
          remediation: {
            action: 'RESIGN',
            description:
              'An internal error occurred during replay detection. Wait 500ms and retry with a fresh signature.',
          },
        });
      }
      if (!claimed) {
        return makeErr(ERR.SIG_INVALID, 'This signature has already been used. Re-sign with a fresh ts.', {
          request_id,
          remediation: { action: 'RESIGN', description: 'Replay detected. Generate a new ts and re-sign.' },
        });
      }

      // ── 5. IP binding check ─────────────────────────────────────────────────
      const ipErr = checkIpBinding(session, ip);
      if (ipErr) return ipErr;

      // ── 6. Hard revocation gate ─────────────────────────────────────────────
      // D1 live check ensures suspended keys cannot read usage data even if
      // their KV session token has not yet expired.
      const keyPaused = await isKeyPaused(env.DB, session.key_id);
      if (keyPaused) {
        return makeErr(ERR.KEY_PAUSED, 'This API key is suspended. Contact support.', {
          request_id,
          remediation: { description: 'Contact support to reinstate your key.' },
        });
      }

      // ── 7. Query request_logs for last 24h ──────────────────────────────────
      // The WHERE clause binds session.user_id directly from the validated KV
      // session record — never from caller-supplied input. This ensures results
      // are always scoped to the authenticated user regardless of what the
      // caller passes. Raw URLs are never returned; only outcome counts.
      const since = Date.now() - 86_400_000; // 24 hours in milliseconds
      const userIdHash = await saltedHash(session.user_id, env.LOG_SALT, 'user_id');
      const queryResult = await env.DB.prepare(
        `SELECT outcome, COUNT(*) as cnt
           FROM request_logs
           WHERE user_id_hash = ? AND created_at > ?
           GROUP BY outcome`,
      )
        .bind(userIdHash, since)
        .all<{ outcome: string; cnt: number }>();

      const outcomes: Record<string, number> = {};
      let totalRequests = 0;
      let successCount = 0;
      let blockCount = 0;

      for (const row of queryResult.results ?? []) {
        const count = row.cnt;
        totalRequests += count;

        // Fixed: DRY_RUN_BLOCKED is absorbed into ALLOWED — the request was allowed
        // through at the network level. The distinct outcome label is never surfaced
        // to callers; full breakdown remains visible to operators on /admin.
        const canonicalOutcome = row.outcome === 'DRY_RUN_BLOCKED' ? 'ALLOWED' : row.outcome;
        outcomes[canonicalOutcome] = (outcomes[canonicalOutcome] ?? 0) + count;

        if (canonicalOutcome === 'ALLOWED') {
          successCount += count;
        } else {
          blockCount += count;
        }
      }

      // ── 8. Current credit balance ────────────────────────────────────────────
      // Queried from credit_balances using session.user_id (not caller input).
      const balance = await getCreditBalance(env.DB, session.user_id);

      // V4: Timing-attack mitigation — jitter response by 50–200ms using
      // cryptographically secure randomness.
      // Prevents adversarial agents from inferring D1 database state (contention,
      // row counts) through response-time differential analysis.
      const jitterArr = new Uint8Array(2);
      crypto.getRandomValues(jitterArr);
      // Uint8Array values are 0–255; (a << 8 | b) produces 0–65535.
      const jitter = 50 + Math.floor((((jitterArr[0]! << 8) | jitterArr[1]!) / 65535) * 150);
      await new Promise((resolve) => setTimeout(resolve, jitter));

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              period: 'last_24h',
              total_requests: totalRequests,
              success_count: successCount,
              block_count: blockCount,
              outcomes,
              credit_balance: balance,
              currency: 'USD',
            }),
          },
        ],
      };
    },
  );
}
