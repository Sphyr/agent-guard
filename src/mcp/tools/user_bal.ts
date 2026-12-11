// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { makeErr, ERR } from '../utils/errors';
import { getCreditBalance } from '../../lib/db/credits';
import { isKeyPaused } from '../../lib/db/keys';
import { isGloballyPaused } from '../../lib/db/config';
import { validateSession, checkIpBinding } from './shared';

import type { Env } from '../../types';

export function registerUserBalTool(server: McpServer, env: Env, ip: string, request_id?: string): void {
  server.tool(
    'user_bal',
    'Proactively checks your current credit balance. Call before starting long tasks to confirm ' +
      'you have sufficient credits and avoid mid-task failures.',
    {
      sess_token: z.string().uuid().describe('Active session token obtained from audit_sess'),
    },
    async ({ sess_token }) => {
      // ── 1. Validate session ─────────────────────────────────────────────────
      const result = await validateSession(env, sess_token);
      if ('error' in result) return result.error;
      const { session } = result;

      // ── 1b. Session IP binding ──────────────────────────────────────────────
      const ipErr = checkIpBinding(session, ip);
      if (ipErr) return ipErr;

      // ── 1c. Hard revocation gate ────────────────────────────────────────────
      // A valid KV session token survives for up to 30 minutes after a key is
      // paused or globally suspended.  Checking D1 here ensures that user_bal
      // is unreachable for any key that has been revoked — even mid-session.
      const [keyPaused, globalPaused] = await Promise.all([
        isKeyPaused(env.DB, session.key_id),
        isGloballyPaused(env.DB, env.SESSIONS),
      ]);

      if (keyPaused) {
        return makeErr(ERR.KEY_PAUSED, 'This API key is suspended.', {
          request_id,
          remediation: { description: 'Contact support to reinstate your key.' },
        });
      }

      if (globalPaused) {
        return makeErr(ERR.GLOBAL_PAUSE, 'System is globally paused.', {
          request_id,
          remediation: { description: 'Only whitelist traffic is permitted in degraded mode.' },
        });
      }

      const balance = await getCreditBalance(env.DB, session.user_id);

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              user_id: session.user_id,
              key_id: session.key_id,
              balance,
              currency: 'USD',
              low_balance_warning: balance < 1.0,
              low_balance_hint:
                balance < 1.0
                  ? 'Balance is below $1.00. Top up via the admin dashboard to avoid request failures.'
                  : null,
            }),
          },
        ],
      };
    },
  );
}
