// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { runIdempotencyPrune } from '../../src/jobs/idempotency-prune';
import { applySchema, resetTestState } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

type JobEnv = Parameters<typeof runIdempotencyPrune>[0];
const testEnv = env as unknown as JobEnv;

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  // resetTestState (cleanData + KV/DO reset) does not cover idempotency_keys — wipe it explicitly
  await resetTestState();
  await env.DB.prepare('DELETE FROM idempotency_keys').run();
});

// ── Helper: insert an idempotency_keys row ──────────────────────────────────
async function insertKey(opts: { key_hash: string; expires_at: number }): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT INTO idempotency_keys
       (key_hash, body_hash, response_json, status_code, created_at, expires_at)
     VALUES (?, 'body_hash_test', '{"ok":true}', 200, ?, ?)`,
  )
    .bind(opts.key_hash, now, opts.expires_at)
    .run();
}

// ── Helper: count rows remaining in idempotency_keys ──────────────────────
async function rowCount(): Promise<number> {
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM idempotency_keys').first<{ n: number }>();
  return row?.n ?? 0;
}

// ─────────────────────────────────────────────────────────────────────────────
describe('runIdempotencyPrune', () => {
  it('deletes rows whose expires_at is in the past', async () => {
    const past = fixtureNowMs() - 60_000; // expired 1 minute ago

    await insertKey({ key_hash: 'expired-key-1', expires_at: past });
    await insertKey({ key_hash: 'expired-key-2', expires_at: past });

    const result = await runIdempotencyPrune(testEnv);

    expect(result.deleted).toBe(2);
    expect(await rowCount()).toBe(0);
  });

  it('retains rows whose expires_at is in the future', async () => {
    const future = fixtureNowMs() + 3_600_000; // expires 1 hour from now

    await insertKey({ key_hash: 'live-key-1', expires_at: future });
    await insertKey({ key_hash: 'live-key-2', expires_at: future });

    const result = await runIdempotencyPrune(testEnv);

    expect(result.deleted).toBe(0);
    expect(await rowCount()).toBe(2);
  });

  it('is a no-op on an empty table — no error thrown', async () => {
    // Table is already empty from beforeEach
    await expect(runIdempotencyPrune(testEnv)).resolves.not.toThrow();

    const result = await runIdempotencyPrune(testEnv);
    expect(result.deleted).toBe(0);
  });

  it('returns the correct deletion count when both expired and live rows are present', async () => {
    const past = fixtureNowMs() - 1_000; // 1 second ago — expired
    const future = fixtureNowMs() + 3_600_000; // 1 hour from now — live

    await insertKey({ key_hash: 'mixed-expired-1', expires_at: past });
    await insertKey({ key_hash: 'mixed-expired-2', expires_at: past });
    await insertKey({ key_hash: 'mixed-expired-3', expires_at: past });
    await insertKey({ key_hash: 'mixed-live-1', expires_at: future });
    await insertKey({ key_hash: 'mixed-live-2', expires_at: future });

    const result = await runIdempotencyPrune(testEnv);

    // Only the 3 expired rows should be deleted
    expect(result.deleted).toBe(3);
    // The 2 live rows should remain
    expect(await rowCount()).toBe(2);
  });
});
