// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import type { Env } from '../../../types';
import { parseSession } from '../../../types';
import type { SessionData } from '../../../types';
import log from '../../../lib/log';
import { SphyrError } from '../../../lib/server-error';

/**
 * Fan-out patch across ALL active agent sessions for a key (SESSION-02/03).
 *
 * Enumerates every key_sess:{keyId}:{agentId} index entry via cursor-paginated
 * list(), reads each session token, parses, applies mutate(), and re-puts with
 * the remaining TTL.
 *
 * FAIL-CLOSED: any list() error re-throws immediately — a partial bust
 * (where some agents are patched and others are not) is worse than no bust.
 *
 * CURSOR RE-PASS: prefix is passed on EVERY paginated call (not just the first).
 * Omitting it on continuation calls causes KV to restart from the beginning
 * (RESEARCH pitfall 2).
 *
 * @returns count of sessions successfully patched.
 */
export async function bustAllSessionsForKey(
  env: Pick<Env, 'SESSIONS' | 'SESSION_TTL_SEC'>,
  keyId: string,
  mutate: (session: SessionData) => void,
  warnEvent: string,
): Promise<number> {
  const prefix = `key_sess:${keyId}:`;
  let cursor: string | undefined;
  const allIndexKeys: string[] = [];

  // Fail-closed: any list() error re-throws — partial bust is worse than no bust.
  // MUST pass prefix on EVERY call (not just first) — RESEARCH pitfall 2.
  do {
    const result = await env.SESSIONS.list({ prefix, ...(cursor ? { cursor } : {}) });
    for (const key of result.keys) {
      allIndexKeys.push(key.name);
    }
    if (result.list_complete) break;
    cursor = result.cursor;
  } while (true);

  let patched = 0;
  for (const indexKey of allIndexKeys) {
    const sessToken = await env.SESSIONS.get(indexKey);
    if (!sessToken) continue;
    const rawSession = await env.SESSIONS.get(`sess:${sessToken}`);
    if (!rawSession) continue;
    try {
      const session = parseSession(rawSession);
      if (!session) throw new SphyrError('CORRUPTED_SESSION', { source: 'mcp/tools/admin/shared' });
      mutate(session);
      const fullTtl = parseInt(env.SESSION_TTL_SEC, 10);
      const elapsed = Math.floor((Date.now() - session.created_at) / 1000);
      const remainingSec = Math.max(1, fullTtl - elapsed);
      await env.SESSIONS.put(`sess:${sessToken}`, JSON.stringify(session), {
        expirationTtl: remainingSec,
      });
      patched++;
    } catch (bustErr) {
      log.warn(warnEvent, {
        key_id_prefix: keyId.slice(0, 12),
        error:
          bustErr instanceof SphyrError
            ? bustErr
            : new SphyrError('BUST_SESSION_FAILED', {
                caught: true,
                errName: (bustErr as Error)?.constructor?.name ?? 'UnknownError',
              }),
      });
    }
  }
  return patched;
}

/** Deletes every live session of a key (index and session entries). Throws if KV cannot be listed. */
export async function dropAllSessionsForKey(env: Pick<Env, 'SESSIONS'>, keyId: string): Promise<number> {
  const prefix = `key_sess:${keyId}:`;
  let cursor: string | undefined;
  let dropped = 0;
  do {
    const page = await env.SESSIONS.list({ prefix, ...(cursor ? { cursor } : {}) });
    for (const key of page.keys) {
      const token = await env.SESSIONS.get(key.name);
      if (token) await env.SESSIONS.delete(`sess:${token}`);
      await env.SESSIONS.delete(key.name);
      dropped++;
    }
    if (page.list_complete) break;
    cursor = page.cursor;
  } while (true);
  return dropped;
}
