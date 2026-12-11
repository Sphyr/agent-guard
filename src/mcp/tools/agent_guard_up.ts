// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { makeErr, ERR } from '../utils/errors';
import { isKeyPaused } from '../../lib/db/keys';
import { isGloballyPaused } from '../../lib/db/config';
import { validateSession, checkIpBinding } from './shared';
import type { Env } from '../../types';

export function registerAgentGuardUpTool(server: McpServer, env: Env, ip: string, request_id?: string): void {
  server.tool(
    'agent_guard_up',
    'High-speed heartbeat. Verifies Agent Guard is on duty and the Security Gateway is engaged. ' +
      'Call this before any task sequence to confirm the gateway is reachable. ' +
      'Requires a valid sess_token obtained from audit_sess.',
    {
      sess_token: z.string().uuid().describe('Active session token obtained from audit_sess'),
    },
    async ({ sess_token }) => {
      // ── Validate session ──────────────────────────────────────────────────────
      const result = await validateSession(env, sess_token);
      if ('error' in result) return result.error;
      const { session } = result;

      // ── Session IP binding ──────────────────────────────────────────────────
      const ipErr = checkIpBinding(session, ip);
      if (ipErr) return ipErr;

      // ── Hard revocation gate ────────────────────────────────────────────────
      // Check per-key pause alongside the global_pause query so that a key
      // suspended mid-session (e.g. post-honeytoken) cannot reach agent_guard_up.
      const [paused, keyPaused] = await Promise.all([
        isGloballyPaused(env.DB, env.SESSIONS),
        isKeyPaused(env.DB, session.key_id),
      ]);

      if (keyPaused) {
        return makeErr(ERR.KEY_PAUSED, 'This API key is suspended.', {
          request_id,
          remediation: { description: 'Contact support to reinstate your key.' },
        });
      }

      return {
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify({
              status: paused ? 'DEGRADED' : 'ACTIVE',
              version: env.AGENT_GUARD_VERSION,
              message: paused
                ? 'DEGRADED MODE — Global pause is active. Only whitelist traffic permitted.'
                : `Agent Guard ${env.AGENT_GUARD_VERSION} Active — Security Gateway Engaged.`,
              degraded_whitelist: paused ? ['api.openai.com', 'api.anthropic.com'] : null,
              timestamp: new Date().toISOString(),
            }),
          },
        ],
      };
    },
  );
}
