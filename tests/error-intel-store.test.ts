import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState } from './helpers/db';
import { fixtureNowMs } from './helpers/clock';
import { upsertErrorIssue, listErrorIssues, getErrorIssue, updateErrorIssueStatus } from '../src/lib/db/error-intel';

beforeAll(applySchema);

// ─── Wave 1 STORE: error_issues schema gate ──────────────────────────

describe('error_issues table schema', () => {
  it('lists the authoritative columns after applySchema', async () => {
    const result = await env.DB.prepare('PRAGMA table_info(error_issues)').all();
    const columns = (result.results as Array<{ name: string }>).map((r) => r.name);

    expect(columns).toContain('fingerprint');
    expect(columns).toContain('error_code');
    expect(columns).toContain('normalized_route');
    expect(columns).toContain('worker');
    expect(columns).toContain('count');
    expect(columns).toContain('first_seen');
    expect(columns).toContain('last_seen');
    expect(columns).toContain('status');
    // Authoritative column names (REQUIREMENTS.md EI-01 over ARCHITECTURE.md draft)
    expect(columns).toContain('sample_request_id');
    expect(columns).not.toContain('last_request_id');
    expect(columns).toContain('last_alerted_count');
    expect(columns).toContain('retain_until');
    expect(columns).toContain('created_at');
  });

  it('enforces the three-state status CHECK (open/ignored/resolved)', async () => {
    // 'ignored' is accepted (EI-10 three-state)
    await expect(
      env.DB.prepare(
        `INSERT INTO error_issues
           (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
            status, sample_request_id, last_alerted_count, retain_until, created_at)
         VALUES ('fp_ignored', 'UNHANDLED_ERROR', '/x', 'api', 1, 1, 1, 'ignored', NULL, 0, 1, 1)`,
      ).run(),
    ).resolves.toBeDefined();

    // A bogus status is rejected by the CHECK constraint
    await expect(
      env.DB.prepare(
        `INSERT INTO error_issues
           (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
            status, sample_request_id, last_alerted_count, retain_until, created_at)
         VALUES ('fp_bogus', 'UNHANDLED_ERROR', '/x', 'api', 1, 1, 1, 'nope', NULL, 0, 1, 1)`,
      ).run(),
    ).rejects.toThrow();
  });

  it('enforces the worker CHECK (api/admin only)', async () => {
    await expect(
      env.DB.prepare(
        `INSERT INTO error_issues
           (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
            status, sample_request_id, last_alerted_count, retain_until, created_at)
         VALUES ('fp_badworker', 'UNHANDLED_ERROR', '/x', 'gateway', 1, 1, 1, 'open', NULL, 0, 1, 1)`,
      ).run(),
    ).rejects.toThrow();
  });

  it('accepts the new read_error_issues admin_audit_log action_type', async () => {
    await expect(
      env.DB.prepare(
        `INSERT INTO admin_audit_log (id, action_type, target_id, actor, ip, payload, prev_hash, created_at)
         VALUES ('aud_ei_01', 'read_error_issues', 'error_issues', 'admin_mcp', NULL, '{}', NULL, 1)`,
      ).run(),
    ).resolves.toBeDefined();
  });
});

// ─── Wave 1 STORE: upsertErrorIssue concurrency gate ─────────────────

describe('upsertErrorIssue atomic first-sighting', () => {
  beforeEach(resetTestState);

  it('signals firstSighting exactly once under N concurrent same-fingerprint writes', async () => {
    const now = fixtureNowMs();
    const N = 20;
    const fp = {
      hash: 'fp_concurrency_gate_0000000000000000000000000000000000000000000000',
      code: 'UNHANDLED_ERROR',
      route: '/v1/concurrent',
      worker: 'api' as const,
      requestId: 'req_seed',
    };

    const results = await Promise.all(Array.from({ length: N }, () => upsertErrorIssue(env.DB, fp, now)));

    const firstSightings = results.filter((r) => r.firstSighting).length;
    expect(firstSightings).toBe(1);

    const row = await getErrorIssue(env.DB, fp.hash);
    expect(row?.count).toBe(N);
  });

  it('returns first_seen from the row (not the caller wall clock)', async () => {
    const firstNow = fixtureNowMs();
    const fp = {
      hash: 'fp_firstseen_000000000000000000000000000000000000000000000000000000',
      code: 'UNHANDLED_ERROR',
      route: '/v1/firstseen',
      worker: 'api' as const,
      requestId: null,
    };

    const r1 = await upsertErrorIssue(env.DB, fp, firstNow);
    expect(r1.firstSighting).toBe(true);
    expect(r1.first_seen).toBe(firstNow);

    // A later sighting carries the ORIGINAL first_seen, not the new `now`.
    const laterNow = firstNow + 60_000;
    const r2 = await upsertErrorIssue(env.DB, fp, laterNow);
    expect(r2.firstSighting).toBe(false);
    expect(r2.first_seen).toBe(firstNow);
    expect(r2.count).toBe(2);
  });
});

// ─── Wave 1 STORE: listErrorIssues sort + updateErrorIssueStatus ─────

describe('listErrorIssues sort ordering', () => {
  beforeEach(async () => {
    await resetTestState();
    const base = fixtureNowMs();
    // Row A: lower count, more recent last_seen.
    await env.DB.prepare(
      `INSERT INTO error_issues
         (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
          status, sample_request_id, last_alerted_count, retain_until, created_at)
       VALUES ('fp_A', 'UNHANDLED_ERROR', '/a', 'api', 3, ?, ?, 'open', NULL, 0, ?, ?)`,
    )
      .bind(base, base + 5_000, base + 1_000_000, base)
      .run();
    // Row B: higher count, older last_seen.
    await env.DB.prepare(
      `INSERT INTO error_issues
         (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
          status, sample_request_id, last_alerted_count, retain_until, created_at)
       VALUES ('fp_B', 'UNHANDLED_ERROR', '/b', 'api', 99, ?, ?, 'open', NULL, 0, ?, ?)`,
    )
      .bind(base, base + 1_000, base + 1_000_000, base)
      .run();
  });

  it('orders by count DESC for sort=frequency', async () => {
    const rows = await listErrorIssues(env.DB, { status: 'open', limit: 50, sort: 'frequency' });
    expect(rows.map((r) => r.fingerprint)).toEqual(['fp_B', 'fp_A']);
  });

  it('defaults to frequency ordering when sort is undefined', async () => {
    const rows = await listErrorIssues(env.DB, { status: 'open', limit: 50 });
    expect(rows.map((r) => r.fingerprint)).toEqual(['fp_B', 'fp_A']);
  });

  it('orders by last_seen DESC for sort=recency', async () => {
    const rows = await listErrorIssues(env.DB, { status: 'open', limit: 50, sort: 'recency' });
    expect(rows.map((r) => r.fingerprint)).toEqual(['fp_A', 'fp_B']);
  });

  it('updateErrorIssueStatus flips status and reports success/miss', async () => {
    const ok = await updateErrorIssueStatus(env.DB, 'fp_A', 'resolved');
    expect(ok.success).toBe(true);
    const open = await listErrorIssues(env.DB, { status: 'open', limit: 50 });
    expect(open.map((r) => r.fingerprint)).toEqual(['fp_B']);

    const miss = await updateErrorIssueStatus(env.DB, 'fp_nonexistent', 'ignored');
    expect(miss.success).toBe(false);
  });
});
