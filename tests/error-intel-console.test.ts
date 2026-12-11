// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Console error-intelligence read API tests.
 *
 * Covers the operator-only console routes in src/routes/console.ts:
 *   GET    /v1/console/issues                       — list (status + sort threaded to listErrorIssues)
 *   GET    /v1/console/issues/:fingerprint          — detail (200 / 404)
 *   PATCH  /v1/console/issues/:fingerprint/status   — triage mutation (CSRF + validation)
 *
 * Auth boundary: unauthenticated → 401. error_issues is platform-wide, so a signed-in
 * user who is not listed in CONSOLE_OPERATOR_GITHUB_IDS gets 404 on every route and
 * cannot change an issue's status; a listed operator gets 200.
 * CSRF boundary: PATCH runs isAllowedOrigin → 403 on disallowed origin.
 * Input validation: non-JSON → 400, invalid status → 400, unknown fp → 404.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import consoleRouter from '../src/routes/console';
import { applySchema, resetTestState } from './helpers/db';
import { fixtureNowMs } from './helpers/clock';

const TEST_USER_ID = 'ei_console_user_01';
const ALLOWED_ORIGIN = 'https://console.sphyr.io';
const OPERATOR_GITHUB_ID = 4242;
const NON_OPERATOR_GITHUB_ID = 5151;
/** Env with the test session's GitHub id listed as an operator. */
const operatorEnv = { ...env, CONSOLE_OPERATOR_GITHUB_IDS: ` 9999, ${OPERATOR_GITHUB_ID} ` };

// ─── Seed helpers ───────────────────────────────────────────────────────────

/** Write a KV console session and return the session cookie string. */
async function seedConsoleSession(
  sessionId: string,
  userId: string,
  githubId: number = OPERATOR_GITHUB_ID,
): Promise<string> {
  await env.SESSIONS.put(
    `console:session:${sessionId}`,
    JSON.stringify({
      user_id: userId,
      github_id: githubId,
      github_login: 'ei-tester',
      created_at: fixtureNowMs(),
      last_seen: fixtureNowMs(),
    }),
    { expirationTtl: 7 * 24 * 60 * 60 },
  );
  return `console_session=${sessionId}`;
}

/** Insert an error_issues row directly. */
async function seedIssue(opts: {
  fingerprint: string;
  error_code?: string;
  normalized_route?: string;
  worker?: 'api' | 'admin';
  count?: number;
  first_seen?: number;
  last_seen?: number;
  status?: 'open' | 'ignored' | 'resolved';
  sample_request_id?: string | null;
}): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT INTO error_issues
       (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
        status, sample_request_id, last_alerted_count, retain_until, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
  )
    .bind(
      opts.fingerprint,
      opts.error_code ?? 'UNHANDLED_ERROR',
      opts.normalized_route ?? '/v1/gateway',
      opts.worker ?? 'api',
      opts.count ?? 1,
      opts.first_seen ?? now - 3_600_000,
      opts.last_seen ?? now,
      opts.status ?? 'open',
      opts.sample_request_id ?? 'req_sample_01',
      now + 30 * 86_400_000,
      now,
    )
    .run();
}

/** Authenticated request to consoleRouter. */
async function authedFetch(
  sessionCookie: string,
  path: string,
  init: RequestInit = {},
  fetchEnv: Record<string, unknown> = operatorEnv,
): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  headers.set('Cookie', sessionCookie);
  return consoleRouter.fetch(new Request(`http://localhost${path}`, { ...init, headers }), fetchEnv as unknown as typeof env);
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

beforeAll(applySchema);

beforeEach(async () => {
  await resetTestState();
  const prefixes = ['console:session:'];
  for (const prefix of prefixes) {
    const result = await env.SESSIONS.list({ prefix });
    await Promise.all(result.keys.map((k: { name: string }) => env.SESSIONS.delete(k.name)));
  }
});

// ─── Test 1: auth boundary ────────────────────────────────────────────────────

describe('console issues — auth boundary', () => {
  it('unauthenticated GET /issues → 401', async () => {
    const res = await consoleRouter.fetch(new Request('http://localhost/issues'), env);
    expect(res.status).toBe(401);
  });

  it('operator GET /issues → 200 with { issues: [...] }', async () => {
    const cookie = await seedConsoleSession('ei-sess-200', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_a', error_code: 'INTERNAL_ERROR', count: 5 });
    const res = await authedFetch(cookie, '/issues');
    expect(res.status).toBe(200);
    const body = (await res.json()) as { issues: Array<{ fingerprint: string }> };
    expect(Array.isArray(body.issues)).toBe(true);
    expect(body.issues.map((i) => i.fingerprint)).toContain('fp_a');
  });
});

describe('console issues — operator gate', () => {
  it('signed-in non-operator: GET /issues → 404 and no issue data', async () => {
    const cookie = await seedConsoleSession('ei-sess-nonop-list', 'ei_nonop_user', NON_OPERATOR_GITHUB_ID);
    await seedIssue({ fingerprint: 'fp_hidden', error_code: 'INTERNAL_ERROR' });
    const res = await authedFetch(cookie, '/issues');
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain('fp_hidden');
  });

  it('signed-in non-operator: GET /issues/:fingerprint → 404', async () => {
    const cookie = await seedConsoleSession('ei-sess-nonop-detail', 'ei_nonop_user', NON_OPERATOR_GITHUB_ID);
    await seedIssue({ fingerprint: 'fp_hidden_detail' });
    const res = await authedFetch(cookie, '/issues/fp_hidden_detail');
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain('fp_hidden_detail');
  });

  it('signed-in non-operator: PATCH status → 404 and the status is unchanged', async () => {
    const cookie = await seedConsoleSession('ei-sess-nonop-patch', 'ei_nonop_user', NON_OPERATOR_GITHUB_ID);
    await seedIssue({ fingerprint: 'fp_nonop_patch', status: 'open' });
    const res = await authedFetch(cookie, '/issues/fp_nonop_patch/status', {
      method: 'PATCH',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    expect(res.status).toBe(404);
    const row = await env.DB.prepare('SELECT status FROM error_issues WHERE fingerprint = ?')
      .bind('fp_nonop_patch')
      .first<{ status: string }>();
    expect(row?.status).toBe('open');
  });

  it('operator list unset: even the operator account gets 404', async () => {
    const cookie = await seedConsoleSession('ei-sess-unset', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_unset' });
    const res = await authedFetch(cookie, '/issues', {}, { ...env, CONSOLE_OPERATOR_GITHUB_IDS: '' });
    expect(res.status).toBe(404);
  });

  it('GET /me reports is_operator for the listed account and not for others', async () => {
    const opCookie = await seedConsoleSession('ei-sess-me-op', TEST_USER_ID);
    const opRes = await authedFetch(opCookie, '/me');
    expect(opRes.status).toBe(200);
    expect(((await opRes.json()) as { is_operator: boolean }).is_operator).toBe(true);

    const userCookie = await seedConsoleSession('ei-sess-me-user', 'ei_nonop_user', NON_OPERATOR_GITHUB_ID);
    const userRes = await authedFetch(userCookie, '/me');
    expect(userRes.status).toBe(200);
    expect(((await userRes.json()) as { is_operator: boolean }).is_operator).toBe(false);
  });
});

// ─── Test 2: sort ordering + single status filter ─────────────────────────────

describe('console issues — sort + status thread to listErrorIssues', () => {
  it('?sort=frequency vs ?sort=recency yield different orderings', async () => {
    const cookie = await seedConsoleSession('ei-sess-sort', TEST_USER_ID);
    const now = fixtureNowMs();
    // High count, seen long ago.
    await seedIssue({ fingerprint: 'fp_hi_count', count: 100, last_seen: now - 7_200_000 });
    // Low count, seen most recently.
    await seedIssue({ fingerprint: 'fp_recent', count: 2, last_seen: now });

    const freqRes = await authedFetch(cookie, '/issues?sort=frequency');
    const freqBody = (await freqRes.json()) as { issues: Array<{ fingerprint: string }> };
    expect(freqBody.issues[0]?.fingerprint).toBe('fp_hi_count');

    const recRes = await authedFetch(cookie, '/issues?sort=recency');
    const recBody = (await recRes.json()) as { issues: Array<{ fingerprint: string }> };
    expect(recBody.issues[0]?.fingerprint).toBe('fp_recent');
  });

  it('a single ?status filters to exactly that status', async () => {
    const cookie = await seedConsoleSession('ei-sess-status', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_open', status: 'open' });
    await seedIssue({ fingerprint: 'fp_resolved', status: 'resolved' });

    const res = await authedFetch(cookie, '/issues?status=resolved');
    const body = (await res.json()) as { issues: Array<{ fingerprint: string; status: string }> };
    expect(body.issues.map((i) => i.fingerprint)).toEqual(['fp_resolved']);
    expect(body.issues.every((i) => i.status === 'resolved')).toBe(true);
  });

  // Regression (defect found during 145-05 human-verify): the "All" view must
  // show EVERY status (open + ignored + resolved), not just open. line
  // 386: "Selecting 'All' … no status filter / show all". The chip sends
  // ?status=all → route → listErrorIssues show-all branch (no WHERE status).
  it('?status=all returns every status (open + ignored + resolved)', async () => {
    const cookie = await seedConsoleSession('ei-sess-all', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_all_open', status: 'open' });
    await seedIssue({ fingerprint: 'fp_all_ignored', status: 'ignored' });
    await seedIssue({ fingerprint: 'fp_all_resolved', status: 'resolved' });

    const res = await authedFetch(cookie, '/issues?status=all');
    expect(res.status).toBe(200);
    const body = (await res.json()) as { issues: Array<{ fingerprint: string; status: string }> };
    const fps = body.issues.map((i) => i.fingerprint);
    expect(fps).toContain('fp_all_open');
    expect(fps).toContain('fp_all_ignored');
    expect(fps).toContain('fp_all_resolved');
    expect(new Set(body.issues.map((i) => i.status))).toEqual(new Set(['open', 'ignored', 'resolved']));
  });

  it('absent ?status still defaults to open only (Open default on load)', async () => {
    const cookie = await seedConsoleSession('ei-sess-default-open', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_def_open', status: 'open' });
    await seedIssue({ fingerprint: 'fp_def_ignored', status: 'ignored' });
    await seedIssue({ fingerprint: 'fp_def_resolved', status: 'resolved' });

    const res = await authedFetch(cookie, '/issues');
    const body = (await res.json()) as { issues: Array<{ fingerprint: string; status: string }> };
    expect(body.issues.map((i) => i.fingerprint)).toEqual(['fp_def_open']);
    expect(body.issues.every((i) => i.status === 'open')).toBe(true);
  });

  it('the All view threads the active sort (frequency vs recency)', async () => {
    const cookie = await seedConsoleSession('ei-sess-all-sort', TEST_USER_ID);
    const now = fixtureNowMs();
    // Mixed statuses so the All branch is exercised; high count seen long ago,
    // low count seen most recently — to disambiguate the two orderings.
    await seedIssue({ fingerprint: 'fp_all_hi', status: 'resolved', count: 100, last_seen: now - 7_200_000 });
    await seedIssue({ fingerprint: 'fp_all_recent', status: 'ignored', count: 2, last_seen: now });

    const freqRes = await authedFetch(cookie, '/issues?status=all&sort=frequency');
    const freqBody = (await freqRes.json()) as { issues: Array<{ fingerprint: string }> };
    expect(freqBody.issues[0]?.fingerprint).toBe('fp_all_hi');

    const recRes = await authedFetch(cookie, '/issues?status=all&sort=recency');
    const recBody = (await recRes.json()) as { issues: Array<{ fingerprint: string }> };
    expect(recBody.issues[0]?.fingerprint).toBe('fp_all_recent');
  });
});

// ─── Test 3: detail route ─────────────────────────────────────────────────────

describe('console issues — detail route', () => {
  it('GET /issues/:fingerprint → 200 with { issue }', async () => {
    const cookie = await seedConsoleSession('ei-sess-detail', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_detail', error_code: 'SSRF_BLOCKED' });
    const res = await authedFetch(cookie, '/issues/fp_detail');
    expect(res.status).toBe(200);
    const body = (await res.json()) as { issue: { fingerprint: string; error_code: string } };
    expect(body.issue.fingerprint).toBe('fp_detail');
    expect(body.issue.error_code).toBe('SSRF_BLOCKED');
  });

  it('GET /issues/:fingerprint → 404 for unknown fingerprint', async () => {
    const cookie = await seedConsoleSession('ei-sess-detail-404', TEST_USER_ID);
    const res = await authedFetch(cookie, '/issues/does_not_exist');
    expect(res.status).toBe(404);
  });
});

// ─── Test 4: status PATCH (CSRF + validation) ─────────────────────────────────

describe('console issues — status PATCH', () => {
  it('valid status with allowed Origin → 200 { ok: true }', async () => {
    const cookie = await seedConsoleSession('ei-sess-patch', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_patch', status: 'open' });
    const res = await authedFetch(cookie, '/issues/fp_patch/status', {
      method: 'PATCH',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean };
    expect(body.ok).toBe(true);
    const row = await env.DB.prepare('SELECT status FROM error_issues WHERE fingerprint = ?')
      .bind('fp_patch')
      .first<{ status: string }>();
    expect(row?.status).toBe('resolved');
  });

  it('disallowed Origin → 403', async () => {
    const cookie = await seedConsoleSession('ei-sess-csrf', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_csrf', status: 'open' });
    const res = await authedFetch(cookie, '/issues/fp_csrf/status', {
      method: 'PATCH',
      headers: { Origin: 'https://evil.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    expect(res.status).toBe(403);
  });

  it('non-JSON body → 400', async () => {
    const cookie = await seedConsoleSession('ei-sess-badjson', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_badjson', status: 'open' });
    const res = await authedFetch(cookie, '/issues/fp_badjson/status', {
      method: 'PATCH',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: 'not json{',
    });
    expect(res.status).toBe(400);
  });

  it('invalid status value → 400', async () => {
    const cookie = await seedConsoleSession('ei-sess-badstatus', TEST_USER_ID);
    await seedIssue({ fingerprint: 'fp_badstatus', status: 'open' });
    const res = await authedFetch(cookie, '/issues/fp_badstatus/status', {
      method: 'PATCH',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'banana' }),
    });
    expect(res.status).toBe(400);
  });

  it('unknown fingerprint → 404', async () => {
    const cookie = await seedConsoleSession('ei-sess-patch-404', TEST_USER_ID);
    const res = await authedFetch(cookie, '/issues/unknown_fp/status', {
      method: 'PATCH',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'resolved' }),
    });
    expect(res.status).toBe(404);
  });
});
