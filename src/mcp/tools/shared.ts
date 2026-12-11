// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { makeErr, ERR } from '../utils/errors';
import type { McpToolResult } from '../utils/errors';
import type { Env, SessionData } from '../../types';
import { parseSession } from '../../types';

/**
 * Validates a session token from KV and returns the parsed session.
 * Returns an error McpToolResult if the session is invalid or corrupted.
 */
export async function validateSession(
  env: Env,
  sess_token: string,
): Promise<{ session: SessionData } | { error: McpToolResult }> {
  const raw = await env.SESSIONS.get(`sess:${sess_token}`);
  if (!raw) {
    return {
      error: makeErr(ERR.SESS_INVALID, 'Invalid or expired session. Call audit_sess first.', {
        remediation: {
          action: 'REAUTHENTICATE',
          description: 'Session invalid or expired. Call audit_sess to re-authenticate.',
        },
      }),
    };
  }

  const session = parseSession(raw);
  if (!session) {
    return {
      error: makeErr(ERR.SESS_INVALID, 'Corrupted session data.', {
        remediation: {
          action: 'REAUTHENTICATE',
          description: 'Session data is corrupted. Call audit_sess to re-authenticate.',
        },
      }),
    };
  }

  return { session };
}

/**
 * Checks that the request IP matches the session's bound IP (if set).
 * Returns an error McpToolResult on mismatch, or null if OK.
 */
export function checkIpBinding(session: SessionData, ip: string): McpToolResult | null {
  if (session.bound_ip && session.bound_ip !== ip) {
    return makeErr(ERR.SESS_IP_MISMATCH, 'Session IP mismatch. Re-authenticate via audit_sess.', {
      remediation: {
        action: 'REAUTHENTICATE',
        description: 'Your IP has changed. Call the audit_sess tool to establish a new session.',
      },
    });
  }
  return null;
}
