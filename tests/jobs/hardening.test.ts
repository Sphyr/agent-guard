// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { env } from 'cloudflare:test';
import { runWeeklyHardening, runShadowTokenScan } from '../../src/jobs/hardening';
import { applySchema, cleanData, seedConfig, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import { scrubDestColumnsForUser } from '../../src/lib/db/keys';
import { fetchMock } from '../helpers/fetch-mock';
import { fixtureNowMs } from '../helpers/clock';

// Valid 64-char lowercase hex hashes for use in suggested_bans (required by CHECK constraint)
const HASH_EVIL = 'e'.repeat(64);
const HASH_BLOCKED = 'b'.repeat(64);
const HASH_MANAGED = 'a'.repeat(64);
const HASH_HONEYTOKEN = 'c'.repeat(64);
const HASH_OLD_PENDING = 'd'.repeat(64);
const HASH_RECENT_PENDING = 'f'.repeat(64);

// Cast env to the Env type expected by job functions
type JobEnv = Parameters<typeof runWeeklyHardening>[0];
const testEnv = env as unknown as JobEnv;

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  // cleanData (not resetTestState) — hardening tests don't use KV/DO state
  await cleanData();
  // Seed a low ban_threshold so step 3 triggers easily in tests
  await seedConfig('ban_threshold', '3');
});

// ── Helper: insert a request_log row with explicit purge/retention timestamps ──
async function insertLog(opts: {
  id: string;
  outcome?: string;
  domain_hash?: string;
  rationale?: string | null;
  raw_purge_at: number;
  retain_until: number;
  created_at?: number;
  key_id?: string;
  risk_score?: number;
  entropy_param?: string | null;
  entropy_field?: string | null;
  entropy_bits?: number | null;
  dest_host?: string | null;
  dest_path?: string | null;
}): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT INTO request_logs
       (id, key_id, user_id_hash, url_hash, method, category, outcome,
        risk_score, credits_used, rationale, domain_hash, trace_id,
        sess_token_hash, product, raw_purge_at, retain_until, created_at,
        entropy_param, entropy_field, entropy_bits, dest_host, dest_path)
     VALUES (?, ?, 'user_hash_test', 'url_hash_test', 'GET', 'test',
             ?, ?, 0, ?, ?, 'trace-test', NULL, 'gateway', ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      opts.id,
      opts.key_id ?? 'key_test',
      opts.outcome ?? 'ALLOWED',
      opts.risk_score ?? 0,
      opts.rationale === undefined ? 'some rationale' : opts.rationale,
      opts.domain_hash ?? 'domain_hash_test',
      opts.raw_purge_at,
      opts.retain_until,
      opts.created_at ?? now,
      opts.entropy_param ?? null,
      opts.entropy_field ?? null,
      opts.entropy_bits ?? null,
      opts.dest_host ?? null,
      opts.dest_path ?? null,
    )
    .run();
}

// ── Helper: insert an admin_audit_log row with an explicit created_at ────────
async function insertAuditRow(id: string, createdAt: number): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO admin_audit_log (id, action_type, target_id, actor, ip, payload, prev_hash, created_at)
     VALUES (?, 'grant_credits', 'user_test', 'actor_test', NULL, NULL, NULL, ?)`,
  )
    .bind(id, createdAt)
    .run();
}

// ─────────────────────────────────────────────────────────────────────────────
// Step 1 — PII purge
// ─────────────────────────────────────────────────────────────────────────────
describe('PII purge', () => {
  it('NULLs rationale for rows past their raw_purge_at', async () => {
    const now = fixtureNowMs();
    const pastPurge = now - 1000; // 1 second ago → already due for purge

    await insertLog({ id: 'log-purge-1', raw_purge_at: pastPurge, retain_until: now + 15_552_000_000 });
    await insertLog({ id: 'log-purge-2', raw_purge_at: pastPurge, retain_until: now + 15_552_000_000 });

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase1_rationale_purged).toBe(2);

    const rows = await env.DB.prepare(
      `SELECT id, rationale FROM request_logs WHERE id IN ('log-purge-1', 'log-purge-2')`,
    ).all<{ id: string; rationale: string | null }>();

    for (const row of rows.results ?? []) {
      expect(row.rationale).toBeNull();
    }
  });

  it('leaves rationale intact for rows within their purge window', async () => {
    const now = fixtureNowMs();
    const futurePurge = now + 2_592_000_000; // 30 days from now

    await insertLog({
      id: 'log-safe-1',
      rationale: 'keep me',
      raw_purge_at: futurePurge,
      retain_until: now + 15_552_000_000,
    });

    await runWeeklyHardening(testEnv);

    const row = await env.DB.prepare(`SELECT rationale FROM request_logs WHERE id = 'log-safe-1'`).first<{
      rationale: string | null;
    }>();

    expect(row?.rationale).toBe('keep me');
  });

  it('does not touch rows that already have NULL rationale', async () => {
    const now = fixtureNowMs();
    const pastPurge = now - 1000;

    await insertLog({
      id: 'log-already-null',
      rationale: null,
      raw_purge_at: pastPurge,
      retain_until: now + 15_552_000_000,
    });

    const report = await runWeeklyHardening(testEnv);

    // The row had rationale = NULL before the job ran, so it should NOT be
    // counted as a newly purged row (the WHERE clause requires rationale IS NOT NULL)
    const row = await env.DB.prepare(`SELECT rationale FROM request_logs WHERE id = 'log-already-null'`).first<{
      rationale: string | null;
    }>();
    // Row may be deleted by step 2 if retain_until is also past — but it was set
    // far into the future so it survives. Either way, rationale was already NULL.
    if (row !== null) {
      expect(row.rationale).toBeNull();
    }
    // Step 1 count must NOT include the already-null row
    expect(report.phase1_rationale_purged).toBe(0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Step 2 — Log retention DELETE
// ─────────────────────────────────────────────────────────────────────────────
describe('Log retention DELETE', () => {
  it('deletes rows past their retain_until timestamp', async () => {
    const now = fixtureNowMs();
    const pastRetention = now - 1000; // already expired

    await insertLog({
      id: 'log-old-1',
      raw_purge_at: pastRetention, // also past purge, but that's fine
      retain_until: pastRetention,
    });
    await insertLog({
      id: 'log-old-2',
      raw_purge_at: pastRetention,
      retain_until: pastRetention,
    });

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase2_logs_deleted).toBe(2);

    const rows = await env.DB.prepare(`SELECT id FROM request_logs WHERE id IN ('log-old-1', 'log-old-2')`).all<{
      id: string;
    }>();

    expect(rows.results).toHaveLength(0);
  });

  it('does not delete rows within their retention window', async () => {
    const now = fixtureNowMs();
    const futureRetain = now + 15_552_000_000; // 180 days from now

    await insertLog({
      id: 'log-fresh-1',
      raw_purge_at: now + 2_592_000_000,
      retain_until: futureRetain,
    });

    await runWeeklyHardening(testEnv);

    const row = await env.DB.prepare(`SELECT id FROM request_logs WHERE id = 'log-fresh-1'`).first<{ id: string }>();
    expect(row).not.toBeNull();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Step 2b — Admin audit retention (7-year purge, Privacy Policy §3)
// ─────────────────────────────────────────────────────────────────────────────
describe('Admin audit retention (step 2b)', () => {
  const SEVEN_YEARS_MS = 2557 * 86_400_000; // DEFAULTS.AUDIT_LOG_RETAIN_DAYS

  it('deletes audit rows older than 7 years and keeps recent ones', async () => {
    const now = fixtureNowMs();
    // getSystemConfig caches negatives in KV (60s TTL) — clear so D1 is consulted
    await env.SESSIONS.delete('config:audit_legal_hold');
    await env.DB.prepare("DELETE FROM system_config WHERE key = 'audit_legal_hold'").run();

    await insertAuditRow('audit_old', now - SEVEN_YEARS_MS - 86_400_000);
    await insertAuditRow('audit_recent', now - 86_400_000);

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase2b_audit_purged).toBe(1);
    const rows = await env.DB.prepare('SELECT id FROM admin_audit_log').all<{ id: string }>();
    expect((rows.results ?? []).map((r) => r.id)).toEqual(['audit_recent']);
  });

  it('skips the purge entirely while audit_legal_hold is true', async () => {
    const now = fixtureNowMs();
    await seedConfig('audit_legal_hold', 'true');
    // Overwrite any cached negative lookup from a prior test
    await env.SESSIONS.put('config:audit_legal_hold', 'true');

    await insertAuditRow('audit_old_held', now - SEVEN_YEARS_MS - 86_400_000);

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase2b_audit_purged).toBe(0);
    const row = await env.DB.prepare("SELECT id FROM admin_audit_log WHERE id = 'audit_old_held'").first<{
      id: string;
    }>();
    expect(row).not.toBeNull();

    // Release the hold so later tests are unaffected by the 300s KV cache
    await env.SESSIONS.delete('config:audit_legal_hold');
    await env.DB.prepare("DELETE FROM system_config WHERE key = 'audit_legal_hold'").run();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Proof-of-erasure receipt (B3-1 / W-G10)
// ─────────────────────────────────────────────────────────────────────────────
describe('Proof-of-erasure receipt', () => {
  const SEVEN_YEARS_MS = 2557 * 86_400_000; // DEFAULTS.AUDIT_LOG_RETAIN_DAYS

  it('writes a retention_purge receipt summing all retention deletes', async () => {
    const now = fixtureNowMs();
    await env.SESSIONS.delete('config:audit_legal_hold');
    await env.DB.prepare("DELETE FROM system_config WHERE key = 'audit_legal_hold'").run();

    // One request_log past retention (DELETE) + one admin_audit_log past 7y (DELETE).
    await insertLog({ id: 'log-ret-1', raw_purge_at: now - 1000, retain_until: now - 1000 });
    await insertAuditRow('audit_old_receipt', now - SEVEN_YEARS_MS - 86_400_000);

    const report = await runWeeklyHardening(testEnv);

    const receipt = await env.DB.prepare(
      "SELECT trigger_type, rows_affected, payload, actor, user_id_hash, ip_hash FROM erasure_audit WHERE trigger_type = 'retention_purge' ORDER BY created_at DESC LIMIT 1",
    ).first<{
      trigger_type: string;
      rows_affected: number;
      payload: string;
      actor: string;
      user_id_hash: string | null;
      ip_hash: string | null;
    }>();
    expect(receipt).not.toBeNull();
    expect(receipt!.actor).toBe('cron');
    expect(receipt!.user_id_hash).toBeNull(); // bulk purge — no single subject
    expect(receipt!.ip_hash).toBeNull();

    const payload = JSON.parse(receipt!.payload) as Record<string, number>;
    expect(payload.admin_audit_log).toBe(1);
    expect(payload.request_logs).toBe(report.phase2_logs_deleted);
    expect(payload.tool_call_logs).toBe(report.phase2_tool_logs_deleted);
    expect(payload.console_audit_log).toBe(report.phase2b_console_audit_purged);
    // rows_affected sums the four delete counts captured in the report.
    expect(receipt!.rows_affected).toBe(
      report.phase2_logs_deleted +
        report.phase2_tool_logs_deleted +
        report.phase2b_audit_purged +
        report.phase2b_console_audit_purged,
    );
  });

  it('never deletes erasure_audit itself, even for very old receipts', async () => {
    const now = fixtureNowMs();
    await env.SESSIONS.delete('config:audit_legal_hold');
    await env.DB.prepare("DELETE FROM system_config WHERE key = 'audit_legal_hold'").run();

    // A receipt far older than any retention window must survive a hardening run.
    await env.DB.prepare(
      `INSERT INTO erasure_audit (id, user_id_hash, trigger_type, rows_affected, payload, actor, ip_hash, created_at)
       VALUES ('erasure_ancient', 'uhash', 'gdpr_erasure', 3, '{}', 'admin_mcp', NULL, ?)`,
    )
      .bind(now - SEVEN_YEARS_MS * 3)
      .run();

    await runWeeklyHardening(testEnv);

    const survivor = await env.DB.prepare("SELECT id FROM erasure_audit WHERE id = 'erasure_ancient'").first<{
      id: string;
    }>();
    expect(survivor).not.toBeNull();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Step 3 — Domain ban aggregation INSERT
// ─────────────────────────────────────────────────────────────────────────────
describe('Domain ban aggregation INSERT', () => {
  it('inserts a suggested_ban row when a domain crosses the ban threshold', async () => {
    const now = fixtureNowMs();
    // created_at within last 7 days so step 3 picks them up
    const recentCreatedAt = now - 86_400_000; // 1 day ago

    // ban_threshold is seeded as '3' in beforeEach; insert 4 ERR_BLOCK rows
    for (let i = 0; i < 4; i++) {
      await insertLog({
        id: `log-ban-${i}`,
        outcome: 'ERR_BLOCK',
        domain_hash: HASH_EVIL,
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: recentCreatedAt,
      });
    }

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase3_domains_flagged).toBe(1);
    expect(report.ban_threshold).toBe(3);

    const ban = await env.DB.prepare(`SELECT domain, block_count, status FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_EVIL)
      .first<{ domain: string; block_count: number; status: string }>();

    expect(ban).not.toBeNull();
    expect(ban!.domain).toBe(HASH_EVIL);
    expect(ban!.block_count).toBe(4);
    expect(ban!.status).toBe('pending');
  });

  it('does not insert a suggested_ban for a domain below the threshold', async () => {
    const now = fixtureNowMs();
    const recentCreatedAt = now - 86_400_000;

    // Only 2 ERR_BLOCK rows — below the threshold of 3
    for (let i = 0; i < 2; i++) {
      await insertLog({
        id: `log-below-${i}`,
        outcome: 'ERR_BLOCK',
        domain_hash: 'quiet_domain_hash',
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: recentCreatedAt,
      });
    }

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase3_domains_flagged).toBe(0);

    const ban = await env.DB.prepare(`SELECT domain FROM suggested_bans WHERE domain = ?`)
      .bind('quiet_domain_hash')
      .first();

    expect(ban).toBeNull();
  });

  it('counts BLOCKED outcome rows toward the ban threshold', async () => {
    const now = fixtureNowMs();
    const recentCreatedAt = now - 86_400_000;

    for (let i = 0; i < 4; i++) {
      await insertLog({
        id: `log-blocked-${i}`,
        outcome: 'BLOCKED',
        domain_hash: HASH_BLOCKED,
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: recentCreatedAt,
      });
    }

    await runWeeklyHardening(testEnv);

    const ban = await env.DB.prepare(`SELECT domain, block_count FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_BLOCKED)
      .first<{ domain: string; block_count: number }>();

    expect(ban).not.toBeNull();
    expect(ban!.block_count).toBe(4);
  });

  it('does not count blocks older than 7 days toward the threshold', async () => {
    const now = fixtureNowMs();
    // created_at older than 7 days — step 3 uses `created_at >= weekAgo`
    const oldCreatedAt = now - 8 * 86_400_000; // 8 days ago

    for (let i = 0; i < 5; i++) {
      await insertLog({
        id: `log-stale-${i}`,
        outcome: 'ERR_BLOCK',
        domain_hash: 'stale_domain_hash',
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: oldCreatedAt,
      });
    }

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase3_domains_flagged).toBe(0);

    const ban = await env.DB.prepare(`SELECT domain FROM suggested_bans WHERE domain = ?`)
      .bind('stale_domain_hash')
      .first();
    expect(ban).toBeNull();
  });

  it('preserves existing admin decisions on conflict (does not reset status)', async () => {
    const now = fixtureNowMs();
    const recentCreatedAt = now - 86_400_000;

    // Pre-seed a 'banned' entry for the domain
    await env.DB.prepare(
      `INSERT INTO suggested_bans (domain, block_count, last_blocked, status, created_at)
       VALUES (?, 1, ?, 'banned', ?)`,
    )
      .bind(HASH_MANAGED, now - 1000, now - 1000)
      .run();

    // Now add enough new ERR_BLOCK rows to cross the threshold
    for (let i = 0; i < 4; i++) {
      await insertLog({
        id: `log-conflict-${i}`,
        outcome: 'ERR_BLOCK',
        domain_hash: HASH_MANAGED,
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: recentCreatedAt,
      });
    }

    await runWeeklyHardening(testEnv);

    const ban = await env.DB.prepare(`SELECT domain, block_count, status FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_MANAGED)
      .first<{ domain: string; block_count: number; status: string }>();

    expect(ban).not.toBeNull();
    // Status must NOT have been reset to 'pending' — admin decision preserved
    expect(ban!.status).toBe('banned');
    // block_count is incremented (1 existing + 4 new)
    expect(ban!.block_count).toBe(5);
  });

  it('counts HONEYTOKEN outcome rows toward the ban threshold', async () => {
    const now = fixtureNowMs();
    const recentCreatedAt = now - 86_400_000;

    // ban_threshold is '3' from beforeEach; insert 4 HONEYTOKEN rows to exceed it
    for (let i = 0; i < 4; i++) {
      await insertLog({
        id: `log-honeytoken-${i}`,
        outcome: 'HONEYTOKEN',
        domain_hash: HASH_HONEYTOKEN,
        raw_purge_at: now + 2_592_000_000,
        retain_until: now + 15_552_000_000,
        created_at: recentCreatedAt,
      });
    }

    const report = await runWeeklyHardening(testEnv);

    expect(report.phase3_domains_flagged).toBe(1);

    const ban = await env.DB.prepare(`SELECT domain, block_count, status FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_HONEYTOKEN)
      .first<{ domain: string; block_count: number; status: string }>();

    expect(ban).not.toBeNull();
    expect(ban!.domain).toBe(HASH_HONEYTOKEN);
    expect(ban!.block_count).toBe(4);
    expect(ban!.status).toBe('pending');
  });

  it('auto-expires pending bans older than 30 days and leaves recent ones intact', async () => {
    const now = fixtureNowMs();
    const thirtyOneDaysAgo = now - 31 * 86_400_000; // older than the 30-day threshold
    const oneDayAgo = now - 86_400_000; // within 30 days

    // Seed an old pending ban (last_blocked > 30 days ago → should be dismissed)
    await env.DB.prepare(
      `INSERT INTO suggested_bans (domain, block_count, last_blocked, status, created_at)
       VALUES (?, 5, ?, 'pending', ?)`,
    )
      .bind(HASH_OLD_PENDING, thirtyOneDaysAgo, thirtyOneDaysAgo)
      .run();

    // Seed a recent pending ban (last_blocked within 30 days → must stay pending)
    await env.DB.prepare(
      `INSERT INTO suggested_bans (domain, block_count, last_blocked, status, created_at)
       VALUES (?, 5, ?, 'pending', ?)`,
    )
      .bind(HASH_RECENT_PENDING, oneDayAgo, oneDayAgo)
      .run();

    await runWeeklyHardening(testEnv);

    const oldBan = await env.DB.prepare(`SELECT status FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_OLD_PENDING)
      .first<{ status: string }>();
    expect(oldBan).not.toBeNull();
    expect(oldBan!.status).toBe('dismissed');

    const recentBan = await env.DB.prepare(`SELECT status FROM suggested_bans WHERE domain = ?`)
      .bind(HASH_RECENT_PENDING)
      .first<{ status: string }>();
    expect(recentBan).not.toBeNull();
    expect(recentBan!.status).toBe('pending');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// runShadowTokenScan lookback window
// ─────────────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────────────
// Step 5 — Hash-blind entropy FP clustering (context-keyed, migration 0038)
// ─────────────────────────────────────────────────────────────────────────────

const HASH_CDN = '1'.repeat(64);
const ENTROPY_RATIONALE = 'entropy_violation:field=url,bits=4.92,prefix=aB3dE6gH9jK2mN5p,param=sig';

async function insertEntropyEvent(opts: {
  id: string;
  outcome: 'BLOCKED' | 'DRY_RUN_BLOCKED';
  key_id: string;
  domain_hash?: string;
  rationale?: string;
  created_at?: number;
  entropy_param?: string | null; // default 'sig'; pass null for non-query (body/header) hits
  entropy_field?: string | null; // default 'url'
  entropy_bits?: number | null; // default 4.92
}): Promise<void> {
  const now = fixtureNowMs();
  await insertLog({
    id: opts.id,
    outcome: opts.outcome,
    key_id: opts.key_id,
    domain_hash: opts.domain_hash ?? HASH_CDN,
    rationale: opts.rationale ?? ENTROPY_RATIONALE,
    risk_score: 90,
    raw_purge_at: now + 86_400_000,
    retain_until: now + 86_400_000,
    created_at: opts.created_at ?? now,
    entropy_param: opts.entropy_param === undefined ? 'sig' : opts.entropy_param,
    entropy_field: opts.entropy_field === undefined ? 'url' : opts.entropy_field,
    entropy_bits: opts.entropy_bits === undefined ? 4.92 : opts.entropy_bits,
  });
}

describe('Entropy FP clustering (step 5, context-keyed)', () => {
  it('clusters BLOCKED + DRY_RUN_BLOCKED by (domain_hash, param) and suggests at 5+ hits across 2+ keys', async () => {
    const now = fixtureNowMs();
    const dayAgo = now - 86_400_000;
    // 3 production BLOCKED from key_a + 2 DRY_RUN_BLOCKED from key_b — same context.
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({ id: `ent_a_${i}`, outcome: 'BLOCKED', key_id: 'key_a', created_at: dayAgo + i });
    }
    for (let i = 0; i < 2; i++) {
      await insertEntropyEvent({ id: `ent_b_${i}`, outcome: 'DRY_RUN_BLOCKED', key_id: 'key_b', created_at: now - i });
    }
    // One ALLOWED request to the same domain — block_rate denominator is all traffic.
    await insertLog({
      id: 'ent_allowed',
      outcome: 'ALLOWED',
      domain_hash: HASH_CDN,
      raw_purge_at: now + 86_400_000,
      retain_until: now + 86_400_000,
    });

    const report = await runWeeklyHardening(testEnv);
    expect(report.phase5_allows_suggested).toBe(1);

    const row = await env.DB.prepare(
      'SELECT * FROM suggested_allows WHERE domain_hash = ? AND field = ? AND param_name = ?',
    )
      .bind(HASH_CDN, 'query', 'sig')
      .first<{
        hit_count: number;
        distinct_keys: number;
        block_rate: number;
        risk_avg: number;
        sample_bits: number;
        first_seen: number;
        last_seen: number;
        status: string;
      }>();
    expect(row).not.toBeNull();
    expect(row!.hit_count).toBe(5);
    expect(row!.distinct_keys).toBe(2);
    expect(row!.status).toBe('pending');
    expect(row!.block_rate).toBeCloseTo(5 / 6, 5);
    expect(row!.risk_avg).toBeCloseTo(90, 5);
    expect(row!.sample_bits).toBeCloseTo(4.92, 5);
    expect(row!.first_seen).toBeLessThanOrEqual(row!.last_seen);
    expect(row!.first_seen).toBeLessThan(now - 1000); // the day-old BLOCKED event
  });

  it('does not suggest below the thresholds (fewer than 5 hits or fewer than 2 keys)', async () => {
    const now = fixtureNowMs();
    // 6 hits but all from ONE key.
    for (let i = 0; i < 6; i++) {
      await insertEntropyEvent({ id: `ent_one_${i}`, outcome: 'BLOCKED', key_id: 'key_solo', created_at: now - i });
    }
    await runWeeklyHardening(testEnv);
    const row = await env.DB.prepare('SELECT 1 FROM suggested_allows WHERE domain_hash = ?').bind(HASH_CDN).first();
    expect(row).toBeNull();
  });

  it('ignores entropy events without a param context (body/header hits are not rule-addressable)', async () => {
    const now = fixtureNowMs();
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_np_a_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_a',
        entropy_param: null,
        entropy_field: 'body',
        created_at: now - i,
      });
    }
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_np_b_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_b',
        entropy_param: null,
        entropy_field: 'body',
        created_at: now - i,
      });
    }
    await runWeeklyHardening(testEnv);
    const row = await env.DB.prepare('SELECT 1 FROM suggested_allows WHERE domain_hash = ?').bind(HASH_CDN).first();
    expect(row).toBeNull();
  });

  it('preserves an admin decision on re-aggregation (status not reset)', async () => {
    const now = fixtureNowMs();
    await env.DB.prepare(
      `INSERT INTO suggested_allows (domain_hash, field, param_name, hit_count, distinct_keys, last_seen, status, created_at, reviewed_at, reviewed_by)
       VALUES (?, 'query', 'sig', 1, 1, ?, 'dismissed', ?, ?, 'admin')`,
    )
      .bind(HASH_CDN, now, now, now)
      .run();
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({ id: `ent_pd_a_${i}`, outcome: 'BLOCKED', key_id: 'key_a', created_at: now - i });
    }
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({ id: `ent_pd_b_${i}`, outcome: 'BLOCKED', key_id: 'key_b', created_at: now - i });
    }
    await runWeeklyHardening(testEnv);
    const row = await env.DB.prepare(
      'SELECT status, hit_count FROM suggested_allows WHERE domain_hash = ? AND param_name = ?',
    )
      .bind(HASH_CDN, 'sig')
      .first<{ status: string; hit_count: number }>();
    expect(row!.status).toBe('dismissed'); // admin decision preserved
    expect(row!.hit_count).toBe(6); // counts still refreshed for visibility
  });

  it('clusters a param name containing a space without truncation (review #5)', async () => {
    const now = fixtureNowMs();
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_sp_a_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_a',
        entropy_param: 'access token',
        created_at: now - i,
      });
    }
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_sp_b_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_b',
        entropy_param: 'access token',
        created_at: now - i,
      });
    }
    await runWeeklyHardening(testEnv);
    const row = await env.DB.prepare(
      'SELECT param_name, hit_count FROM suggested_allows WHERE domain_hash = ? AND param_name = ?',
    )
      .bind(HASH_CDN, 'access token')
      .first<{ param_name: string; hit_count: number }>();
    expect(row).not.toBeNull();
    expect(row!.param_name).toBe('access token');
    expect(row!.hit_count).toBe(6);
  });

  it('does not merge two distinct params that share a leading word', async () => {
    const now = fixtureNowMs();
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_k1_a_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_a',
        entropy_param: 'access token',
        created_at: now - i,
      });
      await insertEntropyEvent({
        id: `ent_k2_a_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_a',
        entropy_param: 'access key',
        created_at: now - i,
      });
    }
    for (let i = 0; i < 3; i++) {
      await insertEntropyEvent({
        id: `ent_k1_b_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_b',
        entropy_param: 'access token',
        created_at: now - i,
      });
      await insertEntropyEvent({
        id: `ent_k2_b_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_b',
        entropy_param: 'access key',
        created_at: now - i,
      });
    }
    await runWeeklyHardening(testEnv);
    const rows = await env.DB.prepare(
      'SELECT param_name FROM suggested_allows WHERE domain_hash = ? ORDER BY param_name',
    )
      .bind(HASH_CDN)
      .all<{ param_name: string }>();
    expect((rows.results ?? []).map((r) => r.param_name)).toEqual(['access key', 'access token']);
  });

  it('records sample_bits from the highest-entropy hit in the cluster (frozen-first-row regression)', async () => {
    const now = fixtureNowMs();
    await insertEntropyEvent({
      id: 'ent_b0_a',
      outcome: 'BLOCKED',
      key_id: 'key_a',
      entropy_bits: 0,
      created_at: now - 1000,
    });
    for (let i = 0; i < 2; i++) {
      await insertEntropyEvent({
        id: `ent_b1_a_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_a',
        entropy_bits: 5.1,
        created_at: now - 100 + i,
      });
    }
    for (let i = 0; i < 2; i++) {
      await insertEntropyEvent({
        id: `ent_b1_b_${i}`,
        outcome: 'BLOCKED',
        key_id: 'key_b',
        entropy_bits: 5.1,
        created_at: now - 50 + i,
      });
    }
    await runWeeklyHardening(testEnv);
    const row = await env.DB.prepare(
      'SELECT sample_bits FROM suggested_allows WHERE domain_hash = ? AND param_name = ?',
    )
      .bind(HASH_CDN, 'sig')
      .first<{ sample_bits: number }>();
    expect(row!.sample_bits).toBeCloseTo(5.1, 5);
  });
});

describe('Domain ban clustering metadata (step 3, migration 0038)', () => {
  it('records distinct_keys, risk_avg, and first_seen on suggested_bans', async () => {
    const now = fixtureNowMs();
    const dayAgo = now - 86_400_000;
    await insertLog({
      id: 'ban_m_1',
      outcome: 'BLOCKED',
      key_id: 'key_a',
      risk_score: 80,
      domain_hash: HASH_EVIL,
      raw_purge_at: now + 1,
      retain_until: now + 86_400_000,
      created_at: dayAgo,
    });
    await insertLog({
      id: 'ban_m_2',
      outcome: 'BLOCKED',
      key_id: 'key_b',
      risk_score: 90,
      domain_hash: HASH_EVIL,
      raw_purge_at: now + 1,
      retain_until: now + 86_400_000,
      created_at: now - 5,
    });
    await insertLog({
      id: 'ban_m_3',
      outcome: 'ERR_BLOCK',
      key_id: 'key_b',
      risk_score: 100,
      domain_hash: HASH_EVIL,
      raw_purge_at: now + 1,
      retain_until: now + 86_400_000,
      created_at: now - 1,
    });

    await runWeeklyHardening(testEnv);

    const row = await env.DB.prepare(
      'SELECT distinct_keys, risk_avg, first_seen, last_blocked FROM suggested_bans WHERE domain = ?',
    )
      .bind(HASH_EVIL)
      .first<{ distinct_keys: number; risk_avg: number; first_seen: number; last_blocked: number }>();
    expect(row).not.toBeNull();
    expect(row!.distinct_keys).toBe(2);
    expect(row!.risk_avg).toBeCloseTo(90, 5);
    expect(row!.first_seen).toBeLessThanOrEqual(row!.last_blocked);
  });
});

describe('runShadowTokenScan lookback window', () => {
  // ALERT_WEBHOOK_URL is set to 'https://hooks.example.com/test-alerts' in the
  // vitest config. When shadow tokens are detected, runShadowTokenScan calls
  // dispatchSecurityAlert which hits that URL. We must intercept it to avoid
  // a network error under fetchMock.disableNetConnect().
  beforeEach(() => {
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.deactivate();
  });

  it('detects shadow sessions for a key with 2 different tokens within the 130-minute window', async () => {
    const now = fixtureNowMs();
    // 60 minutes ago — well within the 130-minute lookback window
    const withinWindow = now - 60 * 60_000;
    const futureRetain = now + 15_552_000_000;

    // Register the alert webhook intercept BEFORE calling runShadowTokenScan
    fetchMock.get('https://hooks.example.com').intercept({ path: '/test-alerts', method: 'POST' }).reply(200, '');

    await env.DB.prepare(
      `INSERT INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used,
          domain_hash, sess_token_hash, product, raw_purge_at, retain_until, created_at)
       VALUES
         (?, 'shadow_key_01', 'user_hash', 'url_hash', 'POST', 'test', 'ALLOWED', 0, 0, ?,
          'sess_hash_alpha', 'gateway', ?, ?, ?)`,
    )
      .bind('shadow_log_01', 'd'.repeat(64), futureRetain, futureRetain, withinWindow)
      .run();

    await env.DB.prepare(
      `INSERT INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used,
          domain_hash, sess_token_hash, product, raw_purge_at, retain_until, created_at)
       VALUES
         (?, 'shadow_key_01', 'user_hash', 'url_hash', 'POST', 'test', 'ALLOWED', 0, 0, ?,
          'sess_hash_beta', 'gateway', ?, ?, ?)`,
    )
      .bind('shadow_log_02', 'd'.repeat(64), futureRetain, futureRetain, withinWindow)
      .run();

    const result = await runShadowTokenScan(testEnv);

    // 1 key ('shadow_key_01') has 2 distinct sess_token_hash values → detected
    expect(result.shadow_tokens_detected).toBe(1);
  });

  it('does NOT detect sessions whose request logs are older than the 130-minute window', async () => {
    const now = fixtureNowMs();
    // 200 minutes ago — outside the 130-minute lookback window
    const outsideWindow = now - 200 * 60_000;
    const futureRetain = now + 15_552_000_000;

    // No alert intercept needed: detected = 0 → no dispatchSecurityAlert call

    await env.DB.prepare(
      `INSERT INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used,
          domain_hash, sess_token_hash, product, raw_purge_at, retain_until, created_at)
       VALUES
         (?, 'shadow_key_02', 'user_hash', 'url_hash', 'POST', 'test', 'ALLOWED', 0, 0, ?,
          'sess_hash_gamma', 'gateway', ?, ?, ?)`,
    )
      .bind('shadow_log_03', 'd'.repeat(64), futureRetain, futureRetain, outsideWindow)
      .run();

    await env.DB.prepare(
      `INSERT INTO request_logs
         (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used,
          domain_hash, sess_token_hash, product, raw_purge_at, retain_until, created_at)
       VALUES
         (?, 'shadow_key_02', 'user_hash', 'url_hash', 'POST', 'test', 'ALLOWED', 0, 0, ?,
          'sess_hash_delta', 'gateway', ?, ?, ?)`,
    )
      .bind('shadow_log_04', 'd'.repeat(64), futureRetain, futureRetain, outsideWindow)
      .run();

    const result = await runShadowTokenScan(testEnv);

    // Both logs are older than 130 min → outside window → not detected
    expect(result.shadow_tokens_detected).toBe(0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Step 1 — dest column purge
// ─────────────────────────────────────────────────────────────────────────────
describe('PII purge — dest_host/dest_path NULLed past raw_purge_at', () => {
  it('NULLs dest_host and dest_path for rows past raw_purge_at', async () => {
    const now = fixtureNowMs();
    const pastPurge = now - 1000; // already due for purge

    await insertLog({
      id: 'dest-purge-1',
      raw_purge_at: pastPurge,
      retain_until: now + 15_552_000_000,
      dest_host: 'api.openai.com',
      dest_path: '/v1/chat',
    });

    await runWeeklyHardening(testEnv);

    const row = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('dest-purge-1')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(row!.dest_host).toBeNull();
    expect(row!.dest_path).toBeNull();
  });

  it('keeps dest_host and dest_path for rows within their purge window', async () => {
    const now = fixtureNowMs();
    const futurePurge = now + 2_592_000_000; // 30 days from now

    await insertLog({
      id: 'dest-safe-1',
      raw_purge_at: futurePurge,
      retain_until: now + 15_552_000_000,
      dest_host: 'api.anthropic.com',
      dest_path: '/v1/messages',
    });

    await runWeeklyHardening(testEnv);

    const row = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('dest-safe-1')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(row!.dest_host).toBe('api.anthropic.com');
    expect(row!.dest_path).toBe('/v1/messages');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// scrubDestColumnsForUser
// ─────────────────────────────────────────────────────────────────────────────
describe('scrubDestColumnsForUser', () => {
  it('NULLs dest_host and dest_path for the target user while leaving other users intact', async () => {
    const now = fixtureNowMs();
    const future = now + 2_592_000_000;
    const farFuture = now + 15_552_000_000;

    await seedUser('user-A');
    await seedConsoleKeyWithHmac('key-A', 'user-A', 'a'.repeat(64));
    await seedUser('user-B');
    await seedConsoleKeyWithHmac('key-B', 'user-B', 'b'.repeat(64));

    // Two rows for user-A's key with non-null dest columns
    await insertLog({
      id: 'scrub-a-1',
      key_id: 'key-A',
      raw_purge_at: future,
      retain_until: farFuture,
      dest_host: 'api.openai.com',
      dest_path: '/v1/chat',
    });
    await insertLog({
      id: 'scrub-a-2',
      key_id: 'key-A',
      raw_purge_at: future,
      retain_until: farFuture,
      dest_host: 'api.anthropic.com',
      dest_path: '/v1/messages',
    });

    // One row for user-B's key — should be untouched
    await insertLog({
      id: 'scrub-b-1',
      key_id: 'key-B',
      raw_purge_at: future,
      retain_until: farFuture,
      dest_host: 'api.example.com',
      dest_path: '/data',
    });

    await scrubDestColumnsForUser(env.DB, 'user-A');

    // user-A rows should have dest columns NULLed
    const rowA1 = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('scrub-a-1')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(rowA1!.dest_host).toBeNull();
    expect(rowA1!.dest_path).toBeNull();

    const rowA2 = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('scrub-a-2')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(rowA2!.dest_host).toBeNull();
    expect(rowA2!.dest_path).toBeNull();

    // user-B row should be unchanged
    const rowB1 = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('scrub-b-1')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(rowB1!.dest_host).toBe('api.example.com');
    expect(rowB1!.dest_path).toBe('/data');
  });

  it('is a no-op when the user has no request_logs rows (resolves without throwing)', async () => {
    await seedUser('user-no-rows');
    // No console key and no request_logs rows — just calling scrub should not throw
    await expect(scrubDestColumnsForUser(env.DB, 'user-no-rows')).resolves.toBeUndefined();
  });
});
