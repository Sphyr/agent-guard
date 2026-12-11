// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Tests for runPrivacyScrub (b).
 *
 * Covers:
 *  - runPrivacyScrub NULLs dest_host/dest_path for privacy_mode=1 accounts and returns { scrubbed }
 *  - runPrivacyScrub leaves privacy_mode=0 accounts' dest columns intact
 *
 * Intentionally NOT in tests/mcp/sphyr_net.test.ts — cross-AI review MEDIUM Cursor:
 * job-dispatch tests belong in their own file to reduce merge-conflict surface and cold-start cost.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { runPrivacyScrub } from '../../src/jobs/privacy-scrub';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { fixtureNowMs } from '../helpers/clock';

// Cast env to the Env type expected by job functions
type JobEnv = Parameters<typeof runPrivacyScrub>[0];
const testEnv = env as unknown as JobEnv;

const PRIV_USER_ID = 'priv_scrub_user_01';
const OPEN_USER_ID = 'priv_scrub_user_02';
const PRIV_KEY_ID = 'priv_scrub_key_01';
const OPEN_KEY_ID = 'priv_scrub_key_02';

beforeAll(async () => {
  await applySchema();
});

beforeEach(async () => {
  await resetTestState();
  const now = fixtureNowMs();
  // Seed privacy_mode=1 user + key
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, status, tier, privacy_mode, created_at, updated_at)
       VALUES (?, 'active', 'free', 1, ?, ?)`,
    ).bind(PRIV_USER_ID, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      PRIV_USER_ID,
      now,
    ),
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'priv-key', 'enc:placeholder', ?)`,
    ).bind(PRIV_KEY_ID, PRIV_USER_ID, now),
    // Seed privacy_mode=0 user + key
    env.DB.prepare(
      `INSERT OR REPLACE INTO users (id, status, tier, privacy_mode, created_at, updated_at)
       VALUES (?, 'active', 'free', 0, ?, ?)`,
    ).bind(OPEN_USER_ID, now, now),
    env.DB.prepare(`INSERT OR REPLACE INTO credit_balances (user_id, balance, updated_at) VALUES (?, 0, ?)`).bind(
      OPEN_USER_ID,
      now,
    ),
    env.DB.prepare(
      `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
       VALUES (?, ?, 'open-key', 'enc:placeholder', ?)`,
    ).bind(OPEN_KEY_ID, OPEN_USER_ID, now),
  ]);
});

async function insertLog(id: string, keyId: string, destHost: string | null, destPath: string | null): Promise<void> {
  const now = fixtureNowMs();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO request_logs
     (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used, raw_purge_at, retain_until, created_at, sess_token_hash, dest_host, dest_path)
     VALUES (?, ?, 'hash', 'uhash', 'POST', 'api-call', 'ALLOWED', 10, 0, ?, ?, ?, 'sess_priv_scrub', ?, ?)`,
  )
    .bind(id, keyId, now + 30 * 86_400_000, now + 180 * 86_400_000, now - 1000, destHost, destPath)
    .run();
}

describe('runPrivacyScrub —b cron batch scrub', () => {
  it('NULLs dest_host and dest_path for privacy_mode=1 accounts and returns { scrubbed } count', async () => {
    await insertLog('priv_log_1', PRIV_KEY_ID, 'api.openai.com', '/v1/chat');
    await insertLog('priv_log_2', PRIV_KEY_ID, 'api.stripe.com', '/v1/charges');
    await insertLog('priv_log_3', PRIV_KEY_ID, null, null); // already NULL — should not count

    const result = await runPrivacyScrub(testEnv);

    expect(typeof result.scrubbed).toBe('number');
    expect(result.scrubbed).toBe(2); // only the 2 rows with non-NULL dest columns

    const log1 = await env.DB.prepare('SELECT dest_host, dest_path FROM request_logs WHERE id = ?')
      .bind('priv_log_1')
      .first<{ dest_host: string | null; dest_path: string | null }>();
    expect(log1!.dest_host).toBeNull();
    expect(log1!.dest_path).toBeNull();

    const log2 = await env.DB.prepare('SELECT dest_host FROM request_logs WHERE id = ?')
      .bind('priv_log_2')
      .first<{ dest_host: string | null }>();
    expect(log2!.dest_host).toBeNull();
  });

  it('leaves privacy_mode=0 accounts dest columns intact', async () => {
    await insertLog('open_log_1', OPEN_KEY_ID, 'api.github.com', '/repos/acme/app');
    await insertLog('priv_log_x', PRIV_KEY_ID, 'api.openai.com', '/v1/chat');

    const result = await runPrivacyScrub(testEnv);

    // Only the privacy_mode=1 row is scrubbed
    expect(result.scrubbed).toBe(1);

    const openLog = await env.DB.prepare('SELECT dest_host FROM request_logs WHERE id = ?')
      .bind('open_log_1')
      .first<{ dest_host: string | null }>();
    expect(openLog!.dest_host).toBe('api.github.com');
  });
});
