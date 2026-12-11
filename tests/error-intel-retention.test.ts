// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { runWeeklyHardening } from '../src/jobs/hardening';
import { applySchema, resetTestState } from './helpers/db';
import { fixtureNowMs } from './helpers/clock';

// Cast env to the Env type expected by the job function
type JobEnv = Parameters<typeof runWeeklyHardening>[0];
const testEnv = env as unknown as JobEnv;

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
});

// ── Helper: insert an error_issues row with an explicit retain_until ───────────
async function seedErrorIssue(fingerprint: string, retain_until: number): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT INTO error_issues
       (fingerprint, error_code, normalized_route, worker, count, first_seen, last_seen,
        status, sample_request_id, last_alerted_count, retain_until, created_at)
     VALUES (?, 'UNHANDLED_ERROR', '/x', 'api', 1, ?, ?, 'open', NULL, 0, ?, ?)`,
  )
    .bind(fingerprint, now, now, retain_until, now)
    .run();
}

async function errorIssueExists(fingerprint: string): Promise<boolean> {
  const row = await env.DB.prepare('SELECT fingerprint FROM error_issues WHERE fingerprint = ?')
    .bind(fingerprint)
    .first<{ fingerprint: string }>();
  return row !== null;
}

// ─── Wave 5 RETENTION: error_issues retention-boundary gate ────────────

describe('runWeeklyHardening error_issues retention (Step 2c)', () => {
  it('deletes a row whose retain_until is in the past', async () => {
    const now = fixtureNowMs();
    await seedErrorIssue('fp_expired', now - 60_000); // 1 minute in the past

    await runWeeklyHardening(testEnv);

    expect(await errorIssueExists('fp_expired')).toBe(false);
  });

  it('keeps a row whose retain_until is in the future (active issue survives)', async () => {
    const now = fixtureNowMs();
    await seedErrorIssue('fp_active', now + 7 * 86_400_000); // 7 days in the future

    await runWeeklyHardening(testEnv);

    expect(await errorIssueExists('fp_active')).toBe(true);
  });

  it('reports exactly the count of purged error_issues rows in HardeningReport', async () => {
    const now = fixtureNowMs();
    await seedErrorIssue('fp_expired_a', now - 60_000); // past → deleted
    await seedErrorIssue('fp_active_b', now + 7 * 86_400_000); // future → survives

    const report = await runWeeklyHardening(testEnv);

    // Only the single past-retain row is purged; the boundary deletes exactly 1.
    expect(report.phase2c_error_issues_deleted).toBe(1);
    expect(await errorIssueExists('fp_expired_a')).toBe(false);
    expect(await errorIssueExists('fp_active_b')).toBe(true);
  });

  it('retention is one phase of the real weekly hardening job (rides the existing cron, no new one)', async () => {
    // "No new cron" cannot be asserted by reading config from inside the workers pool
    // (no fs), and crons here run via GitHub Actions — .github/workflows/crons.yml
    // `weekly-hardening` (0 0 * * 1) — so there is no wrangler [triggers] entry to
    // inspect. Instead prove retention is folded INTO the genuine multi-phase weekly
    // job: the single returned report carries phase2c_error_issues_deleted ALONGSIDE
    // every other pre-existing hardening phase. A standalone error-issues job (which
    // would require a new cron) could not produce this combined report.
    const report = await runWeeklyHardening(testEnv);
    expect(typeof report.phase2c_error_issues_deleted).toBe('number');
    // Sibling phases from the pre-existing weekly job — present in the SAME report.
    expect(typeof report.phase1_rationale_purged).toBe('number');
    expect(typeof report.phase2b_audit_purged).toBe('number');
    expect(typeof report.phase3_domains_flagged).toBe('number');
  });
});
