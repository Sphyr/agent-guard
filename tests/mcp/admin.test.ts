// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Tests for bustAllSessionsForKey — per-agent KV fan-out helper (SESSION-02/03).
 *
 * Covers:
 *   - Two live agent sessions: both patched (count >= 2)
 *   - Pagination: >1-page fixture causes list() to be called at least twice,
 *     with correct prefix on EVERY page (RESEARCH pitfall 2)
 *   - Fail-closed: simulated list() error aborts the whole op (no partial bust)
 */

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';
import { bustAllSessionsForKey } from '../../src/mcp/tools/admin/shared';
import { TEST_USER_ID, TEST_KEY_ID, TEST_SESS_TOKEN } from '../helpers/fixtures';
import type { SessionData } from '../../src/types';

const TEST_SESS_TOKEN_2 = '00000000-0000-4000-a000-000000000002';
const TEST_AGENT_ID_1 = 'agent-001';
const TEST_AGENT_ID_2 = 'agent-002';

function makeSession(agentId: string): SessionData {
  return {
    key_id: TEST_KEY_ID,
    user_id: TEST_USER_ID,
    risk_score: 0,
    created_at: fixtureNowMs() - 60_000,
    nonce: '00000000-0000-4000-a000-000000000099',
    agent_id: agentId,
  };
}

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  await seedUser(TEST_USER_ID);
});

describe('bustAllSessionsForKey — two-agent bust [@security]', () => {
  it('patches both sessions when two agents are live, returns count >= 2', async () => {
    const sess1 = makeSession(TEST_AGENT_ID_1);
    const sess2 = makeSession(TEST_AGENT_ID_2);

    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, JSON.stringify(sess1), { expirationTtl: 1800 });
    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN_2}`, JSON.stringify(sess2), { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_2}`, TEST_SESS_TOKEN_2, { expirationTtl: 1800 });

    const count = await bustAllSessionsForKey(
      env as unknown as Parameters<typeof bustAllSessionsForKey>[0],
      TEST_KEY_ID,
      (session) => {
        session.dry_run = true;
      },
      'test.sess_bust_failed',
    );

    expect(count).toBeGreaterThanOrEqual(2);

    const raw1 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    const raw2 = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN_2}`);
    expect(JSON.parse(raw1!).dry_run).toBe(true);
    expect(JSON.parse(raw2!).dry_run).toBe(true);
  });

  it('returns 0 when no sessions exist for the key', async () => {
    const count = await bustAllSessionsForKey(
      env as unknown as Parameters<typeof bustAllSessionsForKey>[0],
      TEST_KEY_ID,
      (session) => {
        session.dry_run = true;
      },
      'test.sess_bust_failed',
    );
    expect(count).toBe(0);
  });
});

describe('bustAllSessionsForKey — pagination (RESEARCH pitfall 2) [@security]', () => {
  it('calls list() at least twice and passes prefix correctly on every page', async () => {
    const listSpy = vi.spyOn(env.SESSIONS, 'list');

    // Seed one session (real) so the KV read after pagination works
    const sess1 = makeSession(TEST_AGENT_ID_1);
    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, JSON.stringify(sess1), { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });

    let callCount = 0;
    listSpy.mockImplementation(async (opts?: KVNamespaceListOptions) => {
      callCount++;
      if (callCount === 1) {
        return {
          keys: [{ name: `key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, expiration: undefined, metadata: null }],
          list_complete: false,
          cursor: 'fake-cursor-page-2',
          cacheStatus: null,
        };
      }
      return {
        keys: [],
        list_complete: true,
        cursor: '',
        cacheStatus: null,
      };
    });

    await bustAllSessionsForKey(
      env as unknown as Parameters<typeof bustAllSessionsForKey>[0],
      TEST_KEY_ID,
      (session) => {
        session.dry_run = true;
      },
      'test.pagination_sess_bust_failed',
    );

    // Must have called list() at least twice
    expect(listSpy).toHaveBeenCalledTimes(2);

    // Prefix must be correct on EVERY call
    for (const call of listSpy.mock.calls) {
      const opts = call[0] as { prefix?: string };
      expect(opts.prefix).toBe(`key_sess:${TEST_KEY_ID}:`);
    }

    listSpy.mockRestore();
  });
});

describe('bustAllSessionsForKey — fail-closed on list() error [@security]', () => {
  it('re-throws when list() throws, patching nothing (fail-closed)', async () => {
    const listSpy = vi.spyOn(env.SESSIONS, 'list');
    listSpy.mockRejectedValue(new Error('KV list() simulated failure'));

    const sess1 = makeSession(TEST_AGENT_ID_1);
    await env.SESSIONS.put(`sess:${TEST_SESS_TOKEN}`, JSON.stringify(sess1), { expirationTtl: 1800 });
    await env.SESSIONS.put(`key_sess:${TEST_KEY_ID}:${TEST_AGENT_ID_1}`, TEST_SESS_TOKEN, { expirationTtl: 1800 });

    await expect(
      bustAllSessionsForKey(
        env as unknown as Parameters<typeof bustAllSessionsForKey>[0],
        TEST_KEY_ID,
        (session) => {
          session.dry_run = true;
        },
        'test.fail_closed_sess_bust',
      ),
    ).rejects.toThrow();

    // Session must NOT have been modified (fail-closed)
    const raw = await env.SESSIONS.get(`sess:${TEST_SESS_TOKEN}`);
    const parsed = JSON.parse(raw!);
    expect(parsed.dry_run).toBeFalsy();

    listSpy.mockRestore();
  });
});
