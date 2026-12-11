import { env } from 'cloudflare:test';
import schemaSQL from '../../schema.sql?raw';
import { CREDIT_SCALE } from '../../src/lib/constants';
import { TEST_KEY_ID, clearKvForKey } from './fixtures';
import { encryptHmacSecret, type HmacKeyring } from '../../src/lib/crypto';

// H-03: test-only AES-256-GCM key — must match vitest.config.mts HMAC_ENCRYPTION_KEY binding
const TEST_ENC_KEY = 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM=';

/**
 * Builds a minimal single-version HmacKeyring for use in test fixtures.
 *
 * No arg: returns keyring { 1: TEST_ENC_KEY } current=1.
 *   Matches the HMAC_ENCRYPTION_KEY binding in vitest.config.mts — all suites
 *   that seed via seedConsoleKeyWithHmac (audit_sess, sphyr_net, usage_summary,
 *   tool-log, hardening, denial-proof-self-contained, etc.) are green with no
 *   per-file change.
 *
 * overrideKey: returns keyring { 1: overrideKey } current=1.
 *   Use for wrong-key / decrypt-failure tests — the keyring contains a valid
 *   key structure but the wrong key material for the stored ciphertext, causing
 *   decryptHmacSecret to throw via the keyring lookup path (not AES-GCM tag failure).
 */
export function buildTestKeyring(overrideKey?: string): HmacKeyring {
  return {
    keys: new Map([[1, overrideKey ?? TEST_ENC_KEY]]),
    currentVersion: 1,
    current() {
      return this.keys.get(1)!;
    },
  };
}

/** Apply schema.sql once per test file (idempotent — IF NOT EXISTS throughout). */
export async function applySchema(): Promise<void> {
  // Miniflare's D1 exec() does not support multi-line statements.
  // Strategy:
  //   1. Strip comment-only lines first — some comments contain `;` which
  //      would corrupt the subsequent semicolon-split (e.g. "-- ...scrub; status...").
  //   2. Split the comment-free SQL by `;` to get individual statements.
  //   3. Batch-run each statement via prepare().
  const commentFree = schemaSQL
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');

  const statements = commentFree
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  // D1 batch has a max of 100 statements — schema is ~23 so this is fine.
  await env.DB.batch(statements.map((s) => env.DB.prepare(s)));
}

/** Seed a user row + credit_balances row. Safe to call repeatedly (INSERT OR IGNORE).
 *  @param balance Float credits (converted to integer microcents for D1 storage).
 */
export async function seedUser(userId: string, balance = 1.0): Promise<void> {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR IGNORE INTO users (id, stripe_id, status, tier, created_at, updated_at)
       VALUES (?, NULL, 'active', 'free', ?, ?)`,
    ).bind(userId, now, now),
    env.DB.prepare(
      `INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at)
       VALUES (?, ?, ?)`,
    ).bind(userId, Math.round(balance * CREDIT_SCALE), now),
  ]);
}

/** Full column set for key_flags table (derived from schema.sql). */
export interface KeyFlagsRecord {
  key_id: string;
  dry_run: number; // 0 | 1 (INTEGER)
  spend_limit_credits: number | null; // microcents, NULL = unlimited
  spend_used_credits: number; // microcents
  hourly_limit_credits: number | null; // microcents, NULL = unlimited
  hourly_used_credits: number; // microcents
  current_hour_bucket: number; // Unix hour index
  inbound_safety_mode: 'REPORT' | 'BLOCK' | 'QUARANTINE';
  tool_drift_mode: 'LOG' | 'BLOCK';
  max_response_bytes: number | null; // NULL = use DEFAULT_BODY_LIMIT
  products_enabled: string; // comma-separated, e.g. 'gateway,trace'
  updated_at: number; // Unix ms
  updated_by: string;
}

/**
 * Seed a key_flags row with predictable defaults. Uses INSERT OR REPLACE
 * so callers can update an existing row by calling seedKey() again with overrides.
 *
 * Defaults: key_id=TEST_KEY_ID, dry_run=0, inbound_safety_mode='BLOCK',
 * products_enabled='gateway,trace', all spend/credit limit fields NULL (unlimited).
 */
export async function seedKey(overrides: Partial<KeyFlagsRecord> = {}): Promise<void> {
  const now = Date.now();
  const row: KeyFlagsRecord = {
    key_id: TEST_KEY_ID,
    dry_run: 0,
    spend_limit_credits: null,
    spend_used_credits: 0,
    hourly_limit_credits: null,
    hourly_used_credits: 0,
    current_hour_bucket: 0,
    inbound_safety_mode: 'BLOCK',
    tool_drift_mode: 'LOG',
    max_response_bytes: null,
    products_enabled: 'gateway,trace',
    updated_at: now,
    updated_by: 'test',
    ...overrides,
  };
  await env.DB.prepare(
    `INSERT OR REPLACE INTO key_flags
       (key_id, dry_run, spend_limit_credits, spend_used_credits,
        hourly_limit_credits, hourly_used_credits, current_hour_bucket,
        inbound_safety_mode, tool_drift_mode, max_response_bytes, products_enabled,
        updated_at, updated_by)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      row.key_id,
      row.dry_run,
      row.spend_limit_credits,
      row.spend_used_credits,
      row.hourly_limit_credits,
      row.hourly_used_credits,
      row.current_hour_bucket,
      row.inbound_safety_mode,
      row.tool_drift_mode,
      row.max_response_bytes,
      row.products_enabled,
      row.updated_at,
      row.updated_by,
    )
    .run();
}

/**
 * Delete all mutable test data but preserve system_config seeds.
 *
 * D1 Table Audit (schema.sql — 15 tables total):
 *
 * CLEARED (DELETE FROM):
 *   - request_logs           mutable request records
 *   - credit_ledger          append-only ledger entries
 *   - paused_keys            per-key pause state
 *   - compromised_keys       honeytoken detections
 *   - stripe_events          idempotency records
 *   - suggested_bans         cron-populated ban candidates
 *   - suggested_allows       entropy auto-learn candidates
 *   - key_flags              per-key feature toggles (INFRA-04 confirmed present)
 *   - credit_purchases       FIFO purchase tranches
 *   - reconciler_runs        daily reconciler idempotency guards
 *   - credit_balances        materialized balances
 *   - admin_grants           admin credit grants
 *   - admin_audit_log        admin write audit trail
 *   - console_keys           per-user API keys with hmac_secret (FK -> users.id; must delete before users)
 *   - users                  customer identity rows
 *
 * PARTIALLY RESET (not deleted — updated to safe test values):
 *   - system_config          global_pause -> 'false'; admin_allowed_ips -> '';
 *                            honeytoken_domain -> 'sphyr-decoy.test';
 *                            max_grant_credits -> '1000'
 *                            (other keys preserved between tests)
 *
 * NOT IN D1 (Durable Object — cleared by clearKvForKey()):
 *   - RateLimiterDO          call clearKvForKey() separately in beforeEach
 *                            do NOT call clearKvForKey() from here
 */
export async function cleanData(): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM request_logs').bind(),
    env.DB.prepare('DELETE FROM credit_ledger').bind(),
    env.DB.prepare('DELETE FROM paused_keys').bind(),
    env.DB.prepare('DELETE FROM compromised_keys').bind(),
    env.DB.prepare('DELETE FROM stripe_events').bind(),
    env.DB.prepare('DELETE FROM suggested_bans').bind(),
    env.DB.prepare('DELETE FROM suggested_allows').bind(),
    env.DB.prepare('DELETE FROM key_flags').bind(),
    env.DB.prepare('DELETE FROM registered_secrets').bind(),
    env.DB.prepare('DELETE FROM key_cancellations').bind(),
    env.DB.prepare('DELETE FROM credit_purchases').bind(),
    env.DB.prepare('DELETE FROM reconciler_runs').bind(),
    env.DB.prepare('DELETE FROM credit_balances').bind(),
    env.DB.prepare('DELETE FROM admin_grants').bind(),
    env.DB.prepare('DELETE FROM admin_audit_log').bind(),
    env.DB.prepare('DELETE FROM console_webhook_deliveries').bind(),
    env.DB.prepare('DELETE FROM console_webhooks').bind(),
    env.DB.prepare('DELETE FROM console_keys').bind(),
    env.DB.prepare('DELETE FROM console_audit_log').bind(),
    // erasure_audit is never-purged in production; cleared here only for
    // test hermeticity so receipts don't leak across test files.
    env.DB.prepare('DELETE FROM erasure_audit').bind(),
    env.DB.prepare('DELETE FROM error_issues').bind(),
    env.DB.prepare('DELETE FROM users').bind(),
    env.DB.prepare("UPDATE system_config SET value = 'false' WHERE key = 'global_pause'").bind(),
    env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '', 'test', unixepoch() * 1000)",
    ).bind(),
    // Seed honeytoken domain for tests (no longer hardcoded in schema.sql)
    env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('honeytoken_domain', 'sphyr-decoy.test', 'test', unixepoch() * 1000)",
    ).bind(),
    // Seed max_grant_credits cap for deterministic per-grant cap tests
    env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('max_grant_credits', '1000', 'test', unixepoch() * 1000)",
    ).bind(),
  ]);
}

/**
 * Atomic test-state reset: clears D1 (cleanData) AND KV/SessionGuardDO
 * (clearKvForKey) for the default test key.
 *
 * Replaces the deprecated pattern of calling cleanData() alone, which leaves
 * stale KV/DO state across tests (TEST-STRATEGY.md L212 Pitfall #1; audit F-025).
 *
 * Use in beforeEach for any test that interacts with rate-limit state,
 * sessions, audit_sess fragments, or any KV-cached production behavior.
 *
 * For non-default test keys, call cleanData() then a scoped KV clear
 * separately — clearKvForKey deliberately rejects non-default keyIds
 * (see fixtures.ts:85-93 safety guard).
 */
export async function resetTestState(): Promise<void> {
  await cleanData();
  await clearKvForKey();
}

/**
 * Seed a credit_purchases row for a user.
 * @param userId - User ID (must exist via seedUser first)
 * @param amountCredits - Float credits (converted to microcents)
 * @param options - Optional overrides for source, expires_at, stripe_payment_intent_id
 */
export async function seedCreditPurchase(
  userId: string,
  amountCredits: number,
  options: {
    source?: string;
    expiresAt?: number;
    purchasedAt?: number; // Unix ms — controls LIFO sort order in reconciler tests
    stripePaymentIntentId?: string | null;
    balanceRemaining?: number; // Float credits — if omitted, equals amountCredits
  } = {},
): Promise<string> {
  const now = Date.now();
  const id = crypto.randomUUID();
  const micro = Math.round(amountCredits * CREDIT_SCALE);
  const remainingMicro =
    options.balanceRemaining !== undefined ? Math.round(options.balanceRemaining * CREDIT_SCALE) : micro;
  const expiresAt = options.expiresAt ?? now + 365 * 24 * 60 * 60 * 1000;
  const purchasedAt = options.purchasedAt ?? now;

  await env.DB.prepare(
    `INSERT INTO credit_purchases
       (id, user_id, source, amount_microcents, balance_remaining_microcents,
        purchased_at, expires_at, stripe_payment_intent_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      userId,
      options.source ?? 'stripe_topup',
      micro,
      remainingMicro,
      purchasedAt,
      expiresAt,
      options.stripePaymentIntentId ?? null,
      now,
    )
    .run();

  return id;
}

/**
 * Seed a reconciler_runs row for idempotency tests.
 * @param runDate - Calendar date string e.g. '2026-04-09'
 * @param completedAt - Unix ms timestamp (null = crashed/incomplete run)
 */
export async function seedReconcilerRun(
  runDate: string,
  completedAt: number | null = Date.now(),
  startedAt: number = Date.now(),
): Promise<string> {
  const id = crypto.randomUUID();
  await env.DB.prepare(`INSERT INTO reconciler_runs (id, run_date, started_at, completed_at) VALUES (?, ?, ?, ?)`)
    .bind(id, runDate, startedAt, completedAt)
    .run();
  return id;
}

export async function seedSuggestedAllow(
  domainHash: string,
  paramName: string,
  hitCount: number,
  status = 'pending',
  distinctKeys = 1,
): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO suggested_allows (domain_hash, field, param_name, hit_count, distinct_keys, sample_bits, first_seen, last_seen, status, created_at)
     VALUES (?, 'query', ?, ?, ?, 0.0, ?, ?, ?, ?)`,
  )
    .bind(domainHash, paramName, hitCount, distinctKeys, now, now, status, now)
    .run();
}

export async function seedConfig(key: string, value: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare('INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)')
    .bind(key, value, 'test', now)
    .run();
}

export async function seedSuggestedBan(domainHash: string, blockCount: number, status = 'pending'): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO suggested_bans (domain, block_count, last_blocked, status, created_at) VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(domainHash, blockCount, now, status, now)
    .run();
}

export async function seedRequestLog(
  overrides: Partial<{
    id: string;
    key_id: string;
    user_id_hash: string | null;
    outcome: string;
    category: string;
    rationale: string;
    trace_id: string;
    sess_token_hash: string;
    created_at: number;
    dest_host: string | null;
    dest_path: string | null;
  }> = {},
): Promise<void> {
  const now = Date.now();
  const id = overrides.id ?? crypto.randomUUID();
  // Accept explicit null for the pre-cutover row shape
  const user_id_hash = overrides.user_id_hash === undefined ? 'user_test_hash' : overrides.user_id_hash;
  await env.DB.prepare(
    `INSERT INTO request_logs (id, key_id, user_id_hash, url_hash, method, category, outcome, risk_score, credits_used, rationale, domain_hash, trace_id, sess_token_hash, product, raw_purge_at, retain_until, created_at, dest_host, dest_path)
     VALUES (?, ?, ?, 'hash_test', 'GET', ?, ?, 0, 0, ?, 'domain_hash_test', ?, ?, 'gateway', ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      overrides.key_id ?? 'key_test',
      user_id_hash,
      overrides.category ?? 'test',
      overrides.outcome ?? 'ALLOWED',
      overrides.rationale ?? 'test rationale',
      overrides.trace_id ?? 'trace-001',
      overrides.sess_token_hash ?? null,
      now + 2_592_000_000,
      now + 15_552_000_000,
      overrides.created_at ?? now,
      overrides.dest_host ?? null,
      overrides.dest_path ?? null,
    )
    .run();
}

/** Reset a user's credit balance directly, bypassing the ledger.
 *  @param balance Float credits (converted to integer microcents for D1 storage).
 */
export async function setBalance(userId: string, balance: number): Promise<void> {
  await env.DB.prepare('UPDATE credit_balances SET balance = ?, updated_at = ? WHERE user_id = ?')
    .bind(Math.round(balance * CREDIT_SCALE), Date.now(), userId)
    .run();
}

/**
 * Seed a console_keys row WITH hmac_secret for per-key HMAC tests.
 *
 * Required in tests/mcp/sphyr_net.test.ts, tests/mcp/chaos_replay.test.ts, and
 * tests/mcp/sphyr_net_hardening.test.ts beforeEach blocks AFTER lands —
 * phaseHmac then reads hmac_secret from D1 instead of env.HMAC_SECRET.
 *
 * Uses INSERT OR REPLACE so calling repeatedly with a new secret updates the
 * existing row (analogous to seedKey above for key_flags).
 *
 * Note: console_keys.user_id has a foreign-key reference to users(id). Callers
 * that pass a userId not yet inserted via seedUser() will hit a FK constraint
 * error — keep seedUser() before seedConsoleKeyWithHmac() in beforeEach order.
 */
export async function seedConsoleKeyWithHmac(
  keyId: string,
  userId: string,
  hmacSecret: string,
  name = 'test-key',
): Promise<void> {
  const now = Date.now();
  // H-03: encrypt the HMAC secret before inserting so phaseHmac can decrypt it.
  // Uses buildTestKeyring() so the keyring signature matches the versioned encryptHmacSecret.
  // The V1 key in buildTestKeyring() matches the HMAC_ENCRYPTION_KEY binding in vitest.config.mts.
  const encryptedSecret = await encryptHmacSecret(hmacSecret, buildTestKeyring());
  await env.DB.prepare(
    `INSERT OR REPLACE INTO console_keys (key_id, user_id, name, hmac_secret, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(keyId, userId, name, encryptedSecret, now)
    .run();
}

export async function seedCompromisedKey(
  keyId: string,
  status: 'flagged' | 'revoked' | 'cleared' | 'dismissed' = 'flagged',
  userId: string = 'user_seed_default',
): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO compromised_keys (key_id, user_id, trigger_url_hash, status, detected_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(keyId, userId, 'placeholder_hash_64chars_00000000000000000000000000000000', status, now)
    .run();
}

export async function seedPausedKey(
  keyId: string,
  status: 'active' | 'cleared' | 'revoked' = 'active',
  userId: string = 'user_seed_default',
): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO paused_keys (key_id, user_id, reason, paused_by, paused_at, status)
     VALUES (?, ?, ?, 'system', ?, ?)`,
  )
    .bind(keyId, userId, 'high activity ratio', now, status)
    .run();
}
