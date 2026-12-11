-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr Agent Guard Contributors

-- =============================================================================
-- sphyr_db — Schema v1.0.0
-- Cloudflare D1 (SQLite-compatible)
--
-- Apply with:
--   wrangler d1 execute sphyr_db --file=schema.sql --remote
--
-- D1 ROLE: Data Store / Aggregation
-- NOTE: Unkey serves as the absolute source of truth for Identity and Authentication.
-- D1 acts solely as an aggregation store for telemetry, bans, configuration,
-- and financial ledger state.
-- =============================================================================

-- =============================================================================
-- USERS
-- Stores customer identity. github_name/github_email added via migration 0028 for Stripe receipts.
-- Stripe ID is unlinked on scrub; status tracks lifecycle for billing audit.
-- =============================================================================
CREATE TABLE IF NOT EXISTS users (
  id              TEXT    PRIMARY KEY,          -- Unkey customer_id
  stripe_id       TEXT    UNIQUE,               -- Stripe Customer ID
  status          TEXT    NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'paused', 'banned', 'scrubbed')),
                                                -- active | paused | banned | scrubbed
  tier            TEXT    NOT NULL DEFAULT 'free'
                          CHECK (tier IN ('free', 'pro')),
                                                -- free | pro (retained - removal deferred to cleanup phase)
  created_at      INTEGER NOT NULL,             -- Unix ms
  updated_at      INTEGER NOT NULL,
  -- migration 0009: GitHub identity for console sign-in
  github_id       INTEGER,
  github_login    TEXT,
  -- migration 0028: GitHub profile snapshot captured at device-flow login
  github_name     TEXT,
  github_email    TEXT,
  -- migration 0040: 0 = off (default), 1 = on: dest columns written NULL + retroactive scrub
  privacy_mode    INTEGER NOT NULL DEFAULT 0 CHECK (privacy_mode IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_users_stripe ON users(stripe_id);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_github_id ON users(github_id);

-- =============================================================================
-- CREDIT BALANCES
-- Materialized current balance per user. Updated atomically alongside ledger.
-- Hot path uses single-row atomic decrement (O(1) invariant).
-- auto_topup columns added in migration 0007.
-- =============================================================================
CREATE TABLE IF NOT EXISTS credit_balances (
  user_id                      TEXT    PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  balance                      INTEGER NOT NULL DEFAULT 0,   -- microcents (1 credit = 200 microcents = $0.0002)
  updated_at                   INTEGER NOT NULL,
  auto_topup_threshold_microcents INTEGER,                   -- NULL = disabled
  auto_topup_amount_microcents    INTEGER,                   -- NULL = disabled
  topup_in_progress               INTEGER NOT NULL DEFAULT 0, -- thundering-herd lock (0|1)
  last_topup_attempt              INTEGER,                   -- Unix ms (NULL = never attempted)
  -- migration 0045: consecutive auto-topup failure counter; auto-disable after 3 failures
  auto_topup_consecutive_failures INTEGER NOT NULL DEFAULT 0
);

-- =============================================================================
-- CREDIT LEDGER (append-only)
-- Every credit or debit is a row. Never update, only insert.
-- Enables full financial audit trail and chargeback defence.
-- =============================================================================
CREATE TABLE IF NOT EXISTS credit_ledger (
  id              TEXT    PRIMARY KEY,          -- UUID v4
  user_id         TEXT    NOT NULL REFERENCES users(id),
  delta           INTEGER NOT NULL,             -- microcents, positive = credit, negative = debit
  balance_after   INTEGER NOT NULL,            -- microcents
  reason          TEXT    NOT NULL,
                                                -- stripe_topup | request_debit
                                                -- refund | admin_adjustment
  stripe_event_id TEXT,                         -- FK to stripe_events.event_id
  created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_user         ON credit_ledger(user_id);
CREATE INDEX IF NOT EXISTS idx_ledger_stripe_event ON credit_ledger(stripe_event_id);
CREATE INDEX IF NOT EXISTS idx_ledger_created      ON credit_ledger(created_at);
CREATE INDEX IF NOT EXISTS idx_ledger_user_created ON credit_ledger(user_id, created_at DESC);

-- =============================================================================
-- STRIPE EVENTS (idempotency guard)
-- Stores processed Stripe event IDs to prevent double-crediting.
-- The event_id IS the idempotency key — insert fails silently if duplicate.
-- =============================================================================
CREATE TABLE IF NOT EXISTS stripe_events (
  event_id        TEXT    PRIMARY KEY,          -- Stripe event.id  e.g. evt_xxx
  event_type      TEXT    NOT NULL,             -- e.g. checkout.session.completed
  user_id         TEXT    REFERENCES users(id),
  amount_cents    INTEGER,                      -- amount in smallest currency unit
  status          TEXT    NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'credited', 'failed', 'processed')),
                                                -- pending | credited | failed | processed
  processed_at    INTEGER NOT NULL
);

-- =============================================================================
-- REQUEST LOGS
-- Privacy design: raw rationale purged at raw_purge_at (30 days).
-- Salted url_hash + outcome + hashed caller_ip retained until retain_until
-- (180 days) for chargeback defence against the standard 120-day dispute window.
-- No plaintext IPs stored — caller_ip is SHA-256(ip + LOG_SALT).
-- =============================================================================
-- ─────────────────────────────────────────────────────────────────────────────
-- request_logs: migration 0015 applied — user_id column dropped.
--
-- Pseudonymization is now exclusive: user_id_hash (HMAC-SHA256 pseudonym
-- via saltedHash(env.LOG_SALT, 'user_id')) is the sole identifier.
-- GDPR Article 17 (right to erasure) compliant. No raw user identifiers stored.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS request_logs (
  id              TEXT    PRIMARY KEY,          -- UUID v4
  key_id          TEXT    NOT NULL,             -- Unkey key_id
  user_id_hash    TEXT    NOT NULL,             -- HMAC-SHA256 pseudonym of user_id (migrations 0014/0019). GDPR Art 17.
  url_hash        TEXT    NOT NULL,             -- SHA-256(url + LOG_SALT)
  method          TEXT    NOT NULL,             -- HTTP method
  category        TEXT,                         -- agent-provided category (cat)
  outcome         TEXT    NOT NULL,             -- ALLOWED | BLOCKED | ERR_BLOCK | HONEYTOKEN
                                                -- | QUOTA_EXCEEDED | FORMAT_ERROR | DRY_RUN_BLOCKED
  risk_score      INTEGER NOT NULL DEFAULT 0,   -- 0–100
  credits_used    INTEGER NOT NULL DEFAULT 0,   -- microcents
  rationale       TEXT,                         -- PII-scrubbed sig rationale
                                                -- NULLed at raw_purge_at
  domain_hash     TEXT    NOT NULL DEFAULT '',  -- SHA-256(hostname + LOG_SALT)
                                                -- Enables weekly SQL domain aggregation
                                                -- without reversing the full url_hash
  caller_ip       TEXT,                         -- SHA-256(CF-Connecting-IP + LOG_SALT)
                                                -- Hashed fingerprint for IP-attribution
                                                -- forensics (sess_ip_mismatch, HONEYTOKEN)
  trace_id        TEXT,                         -- Operator-supplied correlation token (Finding #5)
                                                -- Links guard_net log entries to upstream agent
                                                -- planning logs. NOT hashed — opaque pass-through.
                                                -- Validated: /^[a-zA-Z0-9\-_:.]+$/, max 128 chars.
  sess_token_hash TEXT,                         -- PR 3 Shadow session detector
  product         TEXT    NOT NULL DEFAULT 'gateway',
                                                -- Product that generated this log entry
                                                -- (gateway | trace | box | state). Enables
                                                -- unified telemetry across future products.
  raw_purge_at    INTEGER NOT NULL,             -- Unix ms — null rationale after 30d (LOG_RAW_TTL_DAYS)
  retain_until    INTEGER NOT NULL,             -- Unix ms — delete row after 180d
  created_at      INTEGER NOT NULL,
  denial_proof_payload TEXT,                    -- migration 0032: Base64url Ed25519 payload for BLOCKED rows (NULL on historical rows)
  denial_proof_sig     TEXT,                    -- migration 0032: Base64url Ed25519 signature (NULL on historical rows)
  rule_id              TEXT,                    -- migration 0034: gateway rule identifier (NULL on historical rows)
  agent_id             TEXT,                    -- migration 0035: per-agent UUID from session handshake (NULL on historical rows)
  entropy_param        TEXT,                    -- migration 0039: query-param NAME that tripped the entropy gate (structural, not PII, NULL on non-entropy rows). Machine channel for the weekly learning job -- replaces parsing the rationale string.
  entropy_field        TEXT,                    -- migration 0039: entropy hit field class (e.g. 'url', 'url.query'), NULL on non-entropy rows
  entropy_bits         REAL,                    -- migration 0039: Shannon entropy bits of the flagged token, NULL on non-entropy rows
  dest_host            TEXT,                    -- migration 0040: plaintext destination hostname. NULL on pre-0040 rows, privacy_mode=1 accounts, and rows past raw_purge_at. Never exposed to admin surfaces.
  dest_path            TEXT                     -- migration 0040: plaintext destination path (query strings always stripped). NULL semantics match dest_host. Never exposed to admin surfaces.
);

CREATE INDEX IF NOT EXISTS idx_logs_key_id  ON request_logs(key_id);
CREATE INDEX IF NOT EXISTS idx_logs_user_id_hash ON request_logs(user_id_hash);
CREATE INDEX IF NOT EXISTS idx_logs_outcome ON request_logs(outcome, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_domain  ON request_logs(domain_hash, outcome); -- Step 6 cron
CREATE INDEX IF NOT EXISTS idx_logs_purge   ON request_logs(raw_purge_at);
CREATE INDEX IF NOT EXISTS idx_logs_retain  ON request_logs(retain_until);
CREATE INDEX IF NOT EXISTS idx_logs_sess_hash ON request_logs(key_id, sess_token_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_key_trace ON request_logs(key_id, product, sess_token_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_rule_id ON request_logs(key_id, rule_id, created_at); -- migration 0034: triage workbench rule drill-down
CREATE INDEX IF NOT EXISTS idx_request_logs_user_created ON request_logs(user_id_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_request_logs_user_outcome_created ON request_logs(user_id_hash, outcome, created_at);

-- =============================================================================
-- SUGGESTED BANS
-- Populated by the weekly cron (Step 6). Any domain with >10 ERR_BLOCK
-- outcomes is promoted here for admin review before being hard-banned.
-- =============================================================================
CREATE TABLE IF NOT EXISTS suggested_bans (
  domain          TEXT    PRIMARY KEY
                          CHECK(length(domain) = 64),
                                                    -- saltedHash(hostname) only — 64-char hex; raw hostnames rejected at DB + code level
  block_count     INTEGER NOT NULL DEFAULT 0,
  last_blocked    INTEGER NOT NULL,             -- Unix ms
  status          TEXT    NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'banned', 'dismissed')),
                                                -- pending | banned | dismissed
  created_at      INTEGER NOT NULL,
  reviewed_at     INTEGER,                      -- NULL until admin acts
  reviewed_by     TEXT,                         -- admin session UUID or 'bearer'
  distinct_keys   INTEGER,                      -- clustering metadata (migration 0038)
  risk_avg        REAL,                         -- AVG(risk_score) over the cluster
  first_seen      INTEGER                       -- Unix ms
);

CREATE INDEX IF NOT EXISTS idx_bans_status ON suggested_bans(status);

-- =============================================================================
-- SUGGESTED ALLOWS (entropy auto-learn pipeline, context-keyed — migration 0038)
-- Populated by the weekly cron from BLOCKED + DRY_RUN_BLOCKED entropy events,
-- clustered by stable context (domain_hash, field, param name) — never by the
-- random token value. HASH-BLIND: domain_hash is saltedHash(hostname); no
-- cleartext destination is ever stored. Suggestions are advisory only — the
-- operator authors the actual per-key allow rule themselves.
-- =============================================================================
CREATE TABLE IF NOT EXISTS suggested_allows (
  domain_hash   TEXT    NOT NULL CHECK(length(domain_hash) = 64),
                                                -- saltedHash(hostname) — 64-char hex only
  field         TEXT    NOT NULL DEFAULT 'query',
                                                -- request field class (query-only today)
  param_name    TEXT    NOT NULL,               -- the param whose value tripped the gate
  hit_count     INTEGER NOT NULL DEFAULT 0,
  distinct_keys INTEGER NOT NULL DEFAULT 0,
  block_rate    REAL,                           -- entropy blocks / all requests to this domain (7d)
  risk_avg      REAL,                           -- AVG(risk_score) over the cluster
  sample_bits   REAL,                           -- entropy bits from one sample hit
  first_seen    INTEGER,                        -- Unix ms
  last_seen     INTEGER NOT NULL,               -- Unix ms
  status        TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'dismissed')),
                                                -- pending | approved (handled) | dismissed
  created_at    INTEGER NOT NULL,
  reviewed_at   INTEGER,                        -- NULL until admin acts
  reviewed_by   TEXT,                           -- admin session UUID or 'bearer'
  PRIMARY KEY (domain_hash, field, param_name)
);

CREATE INDEX IF NOT EXISTS idx_allows_status ON suggested_allows(status);

-- =============================================================================
-- COMPROMISED KEYS (honeytoken detections)
-- Any request to the configured honeytoken domain triggers an automatic COMPROMISED flag.
-- =============================================================================
CREATE TABLE IF NOT EXISTS compromised_keys (
  key_id          TEXT    PRIMARY KEY,          -- Unkey key_id
  user_id         TEXT    REFERENCES users(id),
  trigger_url_hash TEXT   NOT NULL,             -- SHA-256(url + LOG_SALT)
  detected_at     INTEGER NOT NULL,
  status          TEXT    NOT NULL DEFAULT 'flagged'
                          CHECK (status IN ('flagged', 'revoked', 'cleared', 'dismissed')),
                                                -- flagged | revoked | cleared | dismissed
  reviewed_at     INTEGER,                      -- NULL until admin acts
  reviewed_by     TEXT                          -- admin session UUID or 'bearer'
);

-- =============================================================================
-- SYSTEM CONFIG
-- Runtime feature switches and global pause state.
-- Admin can update values via the /admin UI or emergency_stop tool.
-- =============================================================================
CREATE TABLE IF NOT EXISTS system_config (
  key             TEXT    PRIMARY KEY,
  value           TEXT    NOT NULL,
  updated_by      TEXT,                         -- admin key_id or 'system'
  updated_at      INTEGER NOT NULL
);

-- Seed defaults — INSERT OR IGNORE is safe to re-run
INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at) VALUES
  ('global_pause',               'false', 'system', unixepoch() * 1000),
  ('version',                    '1.0.0', 'system', unixepoch() * 1000),
  ('quota_rps',                  '10',    'system', unixepoch() * 1000),
  ('ban_threshold',              '10',    'system', unixepoch() * 1000),
  ('auto_pause_shadow_sessions', 'false', 'system', unixepoch() * 1000),
  ('admin_allowed_ips',          '',      'system', unixepoch() * 1000),
  ('entropy_allowlist',          '["integrity=sha","X-Amz-Signature=","X-Amz-Credential="]', 'system', unixepoch() * 1000);

-- IMPORTANT: You MUST configure your honeytoken domain after initial deployment:
--   INSERT INTO system_config (key, value, updated_by, updated_at)
--   VALUES ('honeytoken_domain', '<your-unique-decoy-domain>', 'admin', unixepoch() * 1000);
-- Without this, guard_net returns CONFIG_MISSING and blocks all traffic.

-- =============================================================================
-- PAUSED KEYS
-- Per-KeyID pause state (more granular than customer-level pause).
-- emergency_stop writes here. Checked in the parallel validation Promise.all.
-- =============================================================================
CREATE TABLE IF NOT EXISTS paused_keys (
  key_id          TEXT    PRIMARY KEY,          -- Unkey key_id
  user_id         TEXT    REFERENCES users(id),
  paused_by       TEXT    NOT NULL,             -- admin key_id
  reason          TEXT,
  paused_at       INTEGER NOT NULL,
  expires_at      INTEGER,                      -- NULL = indefinite
  status          TEXT    NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'cleared', 'revoked')),
                                                -- active | cleared | revoked
  cleared_at      INTEGER,                      -- Unix ms — set on admin soft-clear
  revoked_at      INTEGER,                      -- Unix ms — set on admin revoke
  cancellation_id TEXT                          -- key_cancellations id of this pause (0054), NULL = none
);

-- =============================================================================
-- KEY FLAGS
-- Per-key feature toggles. dry_run=1 puts a key into audit mode: heuristic
-- security checks log DRY_RUN_BLOCKED but allow the request through.
-- Financial and auth checks (credits, rate limits, SSRF, honeytoken) are
-- never bypassed. Flag is read once at audit_sess and cached in the KV session
-- for its lifetime — changes take effect at the next session renewal.
--
-- Per-key spend cap (Finding #2 — Confused Deputy):
--   spend_limit_credits  NULL = unlimited; non-NULL = hard ceiling per key
--   spend_used_credits   running total of credits charged to this key
-- Prevents a low-privilege or looping key from exhausting the owner's shared
-- credit pool. checkAndDeductKeySpend() in db.ts enforces this atomically.
-- =============================================================================
CREATE TABLE IF NOT EXISTS key_flags (
  key_id               TEXT    PRIMARY KEY,          -- Unkey key_id
  dry_run              INTEGER NOT NULL DEFAULT 0,   -- 1 = audit mode
  spend_limit_credits  INTEGER,                      -- microcents, NULL = unlimited per-key cap
  spend_used_credits   INTEGER NOT NULL DEFAULT 0,   -- microcents, running total charged to this key
  hourly_limit_credits INTEGER,                      -- microcents, NULL = unlimited per-key hourly cap
  hourly_used_credits  INTEGER NOT NULL DEFAULT 0,   -- microcents, running total charged this hour
  current_hour_bucket  INTEGER NOT NULL DEFAULT 0,   -- Unix hour index
  inbound_safety_mode  TEXT    NOT NULL DEFAULT 'BLOCK', -- REPORT | BLOCK | QUARANTINE
  tool_drift_mode      TEXT    NOT NULL DEFAULT 'LOG',  -- LOG | BLOCK (MCP tool schema drift)
  max_response_bytes   INTEGER,                         -- NULL = use DEFAULT_BODY_LIMIT (64 KB)
  products_enabled     TEXT    NOT NULL DEFAULT 'gateway,trace',
                                                         -- Comma-separated product entitlements
                                                         -- (e.g. "gateway,trace"). Gates access
                                                         -- to future product MCP tools per key.
  entropy_allow_rules  TEXT,                             -- JSON array of operator-authored
                                                         -- signed-URL allow rules (entropy gate).
                                                         -- NULL = none. See lib/allow-rules.ts.
  entropy_builtin_rules_enabled INTEGER NOT NULL DEFAULT 1, -- 0 disables built-in signed-URL
                                                         -- allow rules for this key (max strictness).
  updated_at           INTEGER NOT NULL,
  updated_by           TEXT    NOT NULL DEFAULT 'system',
  destination_allowlist TEXT,                            -- JSON array of allowed host patterns
                                                         -- (exact host or "*.suffix"). NULL = no
                                                         -- allowlist. See lib/destination-allowlist.ts.
  destination_allowlist_mode TEXT NOT NULL DEFAULT 'ENFORCE', -- ENFORCE | MONITOR. No CHECK: added by
                                                         -- ALTER in migration 0050, validated in code.
  parent_key_id        TEXT,                             -- Key this key was issued under (0051).
                                                         -- NULL = root key. See lib/key-lineage.ts.
  card_fingerprint     TEXT,                             -- Opaque card id copied into records (0051).
  owner                TEXT,                             -- Responsible person or team (0051). A key
                                                         -- without one inherits its nearest ancestor's.
  skill                TEXT,                             -- Skill the key is issued for (0055). Child
                                                         -- keys only. See lib/skill-label.ts.
  CHECK (inbound_safety_mode IN ('REPORT', 'BLOCK', 'QUARANTINE')),
  CHECK (tool_drift_mode IN ('LOG', 'BLOCK')),
  CHECK (max_response_bytes IS NULL OR (max_response_bytes >= 4096 AND max_response_bytes <= 524288))
);

-- =============================================================================
-- ADMIN AUDIT LOG
-- Append-only log of all admin write actions. Each admin write endpoint
-- inserts an audit row in the same D1 batch as the primary action for atomicity.
-- action_type: grant_credits | revoke_key | resume_key | clear_compromised |
--              ban_domain | dismiss_ban | kill_switch | update_system_config
-- =============================================================================
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id            TEXT    PRIMARY KEY,          -- UUID v4
  action_type   TEXT    NOT NULL             -- ban_domain | dismiss_ban | kill_switch_pause | kill_switch_resume | grant_credits | mark_compromised | update_system_config | update_flags | triage_resume | triage_revoke | triage_clear | resume_key | revoke_key | clear_compromised | product_toggle | rekey_hmac | retire_hmac | read_error_issues
                        CHECK (action_type IN (
                          'ban_domain', 'dismiss_ban',
                          'kill_switch_pause', 'kill_switch_resume',
                          'grant_credits', 'mark_compromised',
                          'update_system_config', 'update_flags',
                          'triage_resume', 'triage_revoke', 'triage_clear',
                          'resume_key', 'revoke_key', 'clear_compromised',
                          'product_toggle', 'rekey_hmac', 'retire_hmac',
                          'read_error_issues'
                        )),
  target_id     TEXT    NOT NULL,             -- domain_hash, key_id, user_id, or 'global'
  actor         TEXT    NOT NULL,             -- admin session UUID
  ip            TEXT,                         -- caller IP from CF-Connecting-IP (NULL in dev/tests)
  payload       TEXT,                         -- JSON summary of action params
  prev_hash     TEXT,                         -- SHA-256 of previous row's canonical JSON (NULL for first row)
  created_at    INTEGER NOT NULL              -- Unix ms
);

CREATE INDEX IF NOT EXISTS idx_audit_action ON admin_audit_log(action_type, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_log(created_at);

-- =============================================================================
-- ERASURE AUDIT  (B3-1 / W-G10 — proof-of-erasure)
-- Append-only, NEVER-PURGED receipt that a data-erasure operation ran. Every
-- GDPR scrub (scrubUser) and every weekly retention purge (runWeeklyHardening)
-- writes one row here so a deletion is provable after the fact. This table must
-- NOT appear in any retention/purge DELETE — it is the record that survives them.
-- Privacy: stores user_id_hash / ip_hash (salted), never raw identity; actor is
-- a role label ('admin_mcp' | 'cron'), never a raw admin key.
-- =============================================================================
CREATE TABLE IF NOT EXISTS erasure_audit (
  id            TEXT    PRIMARY KEY,           -- UUID v4
  user_id_hash  TEXT,                          -- saltedHash(user_id) for gdpr_erasure, NULL for bulk retention_purge
  trigger_type  TEXT    NOT NULL               -- gdpr_erasure | retention_purge
                        CHECK (trigger_type IN ('gdpr_erasure', 'retention_purge')),
  rows_affected INTEGER NOT NULL,              -- total rows deleted + nulled across all tables
  payload       TEXT    NOT NULL DEFAULT '{}', -- per-table counts JSON
  actor         TEXT,                          -- role label admin_mcp or cron (never a raw key)
  ip_hash       TEXT,                          -- saltedHash(ip) for gdpr_erasure, NULL for cron
  created_at    INTEGER NOT NULL               -- Unix ms
);

CREATE INDEX IF NOT EXISTS idx_erasure_created ON erasure_audit(created_at);
CREATE INDEX IF NOT EXISTS idx_erasure_user_created ON erasure_audit(user_id_hash, created_at);

-- =============================================================================
-- MIGRATIONS — run once against existing databases (safe to skip on fresh deploy
-- because the CREATE TABLE statements above already include these columns).
-- Apply with: wrangler d1 execute sphyr_db --command="<statement>" --remote
-- =============================================================================
-- ALTER TABLE suggested_bans   ADD COLUMN reviewed_by TEXT;
-- ALTER TABLE compromised_keys ADD COLUMN reviewed_at INTEGER;
-- ALTER TABLE compromised_keys ADD COLUMN reviewed_by TEXT;
-- ALTER TABLE request_logs     ADD COLUMN caller_ip TEXT;  -- R-1: IP attribution forensics (v1.1.0)
-- ALTER TABLE paused_keys      ADD COLUMN status TEXT NOT NULL DEFAULT 'active';  -- T-2: soft-clear (v1.2.0)
-- ALTER TABLE paused_keys      ADD COLUMN cleared_at INTEGER;                     -- T-2: soft-clear timestamp (v1.2.0)
-- ALTER TABLE request_logs     ADD COLUMN trace_id TEXT;                          -- v2.1.0: operator trace correlation (Finding #5)
-- ALTER TABLE key_flags        ADD COLUMN spend_limit_credits INTEGER;             -- v2.1.0: per-key spend cap (Finding #2) [microcents since v0.8.0]
-- ALTER TABLE key_flags        ADD COLUMN spend_used_credits INTEGER NOT NULL DEFAULT 0; -- v2.1.0: per-key spend counter [microcents since v0.8.0]
-- ALTER TABLE key_flags        ADD COLUMN hourly_limit_credits INTEGER;            -- v2.4.0: hourly spend cap [microcents since v0.8.0]
-- ALTER TABLE key_flags        ADD COLUMN hourly_used_credits INTEGER NOT NULL DEFAULT 0; -- v2.4.0: hourly spend counter [microcents since v0.8.0]
-- ALTER TABLE key_flags        ADD COLUMN current_hour_bucket INTEGER NOT NULL DEFAULT 0; -- v2.4.0: hourly bucket
-- ALTER TABLE key_flags        ADD COLUMN inbound_safety_mode TEXT NOT NULL DEFAULT 'BLOCK'; -- v2.4.0: safety mode
-- ALTER TABLE stripe_events    ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'; -- v2.5.0: credit lifecycle tracking
-- ALTER TABLE key_flags        ADD COLUMN max_response_bytes INTEGER;             -- v3.0.0: per-key response body limit
-- ALTER TABLE request_logs     ADD COLUMN product TEXT NOT NULL DEFAULT 'gateway'; -- v3.1.0: multi-product telemetry
-- ALTER TABLE key_flags        ADD COLUMN products_enabled TEXT NOT NULL DEFAULT 'gateway,trace'; -- v3.1.0: per-key product entitlements
-- ALTER TABLE key_flags        ADD COLUMN tool_drift_mode TEXT NOT NULL DEFAULT 'LOG'; -- v0.24.0: tool schema drift mode
-- Migration 0007: dropped metered overage column from users; dropped overage queue table; added FIFO purchase ledger tables.
-- Migration 0008: dropped stripe_subscription_id from users table (legacy subscription cleanup).

-- v2.0.0-MINIMAL-LIABILITY: Privacy hardening
-- Dropped email_hash (hashed lookup column). Migration 0028 later added github_name/github_email
-- as plaintext for Stripe receipt personalization — see 0028_users_github_profile.sql.

-- =============================================================================
-- CREDIT PURCHASES (FIFO purchase ledger)
-- Tracks individual credit tranches for accounting, expiration, and breakage.
-- Distinct from credit_ledger (immutable audit trail). Written by webhook fulfillment,
-- createUser() signup bonus, and admin grant. Read/updated by background reconciler only.
-- =============================================================================
CREATE TABLE IF NOT EXISTS credit_purchases (
  id                           TEXT    PRIMARY KEY,       -- UUID v4
  user_id                      TEXT    NOT NULL REFERENCES users(id),
  source                       TEXT    NOT NULL           -- stripe_topup | signup_bonus | admin_grant
                               CHECK (source IN ('stripe_topup', 'signup_bonus', 'admin_grant')),
  amount_microcents            INTEGER NOT NULL,          -- initial volume
  balance_remaining_microcents INTEGER NOT NULL,          -- decremented only by reconciler
  purchased_at                 INTEGER NOT NULL,          -- Unix ms
  expires_at                   INTEGER NOT NULL,          -- Unix ms (purchased_at + 12 months)
  warning_sent_at              INTEGER,                   -- nullable (set on first expiry warning)
  stripe_payment_intent_id     TEXT,                      -- nullable (maps to Stripe pi_xxx for refund attribution)
  created_at                   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purchases_user    ON credit_purchases(user_id);
CREATE INDEX IF NOT EXISTS idx_purchases_expires ON credit_purchases(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_pi ON credit_purchases(stripe_payment_intent_id) WHERE stripe_payment_intent_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_signup_bonus_per_user ON credit_purchases(user_id) WHERE source = 'signup_bonus';

-- =============================================================================
-- RECONCILER RUNS (idempotency guard for daily cron)
-- Enforces at-most-once execution per calendar day for FIFO reconciliation.
-- =============================================================================
CREATE TABLE IF NOT EXISTS reconciler_runs (
  id                        TEXT    PRIMARY KEY,       -- UUID v4
  run_date                  TEXT    NOT NULL UNIQUE,   -- calendar date e.g. '2026-04-09'
  started_at                INTEGER NOT NULL,          -- Unix ms
  completed_at              INTEGER,                   -- nullable (null = crashed)
  customers_processed       INTEGER NOT NULL DEFAULT 0,
  breakage_total_microcents INTEGER NOT NULL DEFAULT 0,
  drift_violations          INTEGER NOT NULL DEFAULT 0,
  lifo_restored_microcents  INTEGER NOT NULL DEFAULT 0  -- monitor for timing race explosion
);

-- =============================================================================
-- REFUND TRACKING (per-charge cumulative refund applied)
-- charge.amount_refunded is cumulative and one charge.refunded event fires per
-- refund; this records the cumulative already deducted so the handler decrements
-- only the delta. Added by migrations/0044_refund_tracking.sql [SEC-2026-06-20]
-- =============================================================================
CREATE TABLE IF NOT EXISTS refund_tracking (
  charge_id                      TEXT    PRIMARY KEY,
  cumulative_refunded_microcents INTEGER NOT NULL,
  updated_at                     INTEGER NOT NULL
);

-- =============================================================================
-- ADMIN GRANTS (idempotency-protected credit grants)
-- Each row represents a single admin credit grant. The idempotency_key PK
-- prevents duplicate grants from network retries.
-- Added by migrations/0005_admin_grants.sql
-- =============================================================================
CREATE TABLE IF NOT EXISTS admin_grants (
  idempotency_key  TEXT    PRIMARY KEY,
  user_id          TEXT    NOT NULL REFERENCES users(id),
  amount_credits   INTEGER NOT NULL,      -- in credits (not microcents)
  reason           TEXT    NOT NULL,
  granted_at       INTEGER NOT NULL,      -- Unix ms
  admin_id         TEXT    NOT NULL       -- admin session token
);

-- =============================================================================
-- IDEMPOTENCY KEYS
-- 24-hour TTL cache for write-path idempotency on named admin mutations
-- Pruned by inline single-row delete on read when expired plus hourly GHA bulk job
-- key_hash = SHA-256(Idempotency-Key header value + ":" + route)
-- body_hash = SHA-256(request body)
-- response_json is the cached response body verbatim
-- status_code is the cached HTTP status
-- created_at and expires_at are Unix ms  expires_at = created_at + 86400000
-- Added by migrations/0011_idempotency_keys.sql
-- =============================================================================
CREATE TABLE IF NOT EXISTS idempotency_keys (
  key_hash        TEXT    PRIMARY KEY,
  body_hash       TEXT    NOT NULL,
  response_json   TEXT    NOT NULL,
  status_code     INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);

-- =============================================================================
-- CONSOLE KEYS (console.sphyr.io key tracking)
-- Local source of truth for keys created via the console; avoids Unkey list API.
-- hmac_secret stores the per-key HMAC signing secret used by
-- src/mcp/gateway/phases/02-hmac.ts and src/mcp/tools/usage_summary.ts.
-- Empty string ('') in hmac_secret indicates a legacy row (pre-per-key HMAC).
-- Added by migrations/0009_console.sql + migrations/0012_per_key_hmac_secret.sql
-- NOTE (SEC-2026-0630-01): the all-zeros DEFAULT below is NOT a security control.
-- Any non-'enc:' value (incl. this zero-default and '') routes through getHmacSecret(),
-- which substitutes a per-isolate RANDOM unguessable dummy and fails verification
-- closed. The DEFAULT is retained only for historical/migration compatibility; it is
-- NOT relied upon to "make HMAC always fail" (the former, incorrect rationale — a
-- constant zero-key is forgeable; the random dummy is what actually fails closed).
-- =============================================================================
CREATE TABLE IF NOT EXISTS console_keys (
  key_id        TEXT    PRIMARY KEY,
  user_id       TEXT    NOT NULL REFERENCES users(id),
  name          TEXT    NOT NULL,
  hmac_secret   TEXT    NOT NULL
                        DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
                        CHECK (
                          hmac_secret = ''
                          OR hmac_secret LIKE 'enc:%'
                          OR LENGTH(hmac_secret) >= 64
                        ),
  created_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  revoked_by    TEXT
);

CREATE INDEX IF NOT EXISTS idx_console_keys_user ON console_keys(user_id, created_at);

-- =============================================================================
-- CONSOLE WEBHOOKS
-- Operator-registered webhook endpoints for real-time event delivery.
-- =============================================================================
CREATE TABLE IF NOT EXISTS console_webhooks (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id),
  url             TEXT NOT NULL,
  events          TEXT NOT NULL DEFAULT '[]',  -- JSON array: ["HONEYTOKEN","KEY_PAUSED",...]
  secret          TEXT NOT NULL,               -- HMAC-SHA256 signing secret for delivery
  status          TEXT NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'failing', 'disabled')), -- active|failing|disabled
  last_delivery_at     INTEGER,
  last_delivery_status INTEGER,                -- HTTP status of last attempt
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  -- migration 0030: polymorphic channel type + human-readable label
  kind TEXT NOT NULL DEFAULT 'webhook' CHECK (kind IN ('webhook', 'slack')),
  label TEXT                           -- optional 60-char display name (length cap enforced at app layer)
);

CREATE TABLE IF NOT EXISTS console_webhook_deliveries (
  id          TEXT PRIMARY KEY,
  webhook_id  TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  event       TEXT NOT NULL,
  status_code INTEGER,
  delivered_at INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_console_webhooks_user_id ON console_webhooks(user_id);
CREATE INDEX IF NOT EXISTS idx_console_webhook_deliveries_webhook_id
  ON console_webhook_deliveries(webhook_id, delivered_at DESC);

-- =============================================================================
-- NOTIFICATION RULES (migration 0031)
-- Per-user rules binding a trigger_type to a notification channel.
-- FK ON DELETE CASCADE auto-removes rules when the parent channel is deleted.
-- trigger_type CHECK constraint values match SUBSCRIBABLE_EVENTS const exactly —
-- the schema-parity test (tests/lib/notification-schema.test.ts) asserts this
-- at CI time.
-- =============================================================================
CREATE TABLE IF NOT EXISTS notification_rules (
  id                   TEXT    PRIMARY KEY,
  user_id              TEXT    NOT NULL REFERENCES users(id),
  channel_id           TEXT    NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  trigger_type         TEXT    NOT NULL CHECK (trigger_type IN (
                                  'HONEYTOKEN',
                                  'ENTROPY_BLOCKED',
                                  'KEY_PAUSED',
                                  'LOW_BALANCE',
                                  'KEY_BUDGET_EXCEEDED',
                                  'BLOCK_RATE_SPIKE',
                                  'FIRST_BLOCK_OF_DAY',
                                  'CREDIT_EXPIRY_WARNING'
                                )),
  key_id               TEXT,
  threshold_value      INTEGER,
  window_seconds       INTEGER,
  dedup_window_seconds INTEGER NOT NULL DEFAULT 300,
  last_fired_at        INTEGER,
  created_at           INTEGER NOT NULL,
  active               INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_notif_rules_user_active
  ON notification_rules(user_id, active);

CREATE INDEX IF NOT EXISTS idx_notif_rules_key_trigger
  ON notification_rules(key_id, trigger_type, active);

-- ── Console audit log (migration 0033) ────────────────────────────

CREATE TABLE IF NOT EXISTS console_audit_log (
  id           TEXT    PRIMARY KEY,
  user_id      TEXT    NOT NULL REFERENCES users(id),
  action_type  TEXT    NOT NULL CHECK (action_type IN (
                          'key.created',
                          'key.revoked',
                          'key.flags_patched',
                          'channel.created',
                          'channel.deleted',
                          'channel.secret_rotated',
                          'rule.created',
                          'rule.patched',
                          'rule.deleted',
                          'trace.sessions_listed',
                          'trace.session_viewed',
                          'account.privacy_mode_enabled',
                          'account.privacy_mode_disabled',
                          -- migration 0046: auto-topup self-serve action types
                          'auto_topup.enabled',
                          'auto_topup.updated',
                          'auto_topup.disabled',
                          'auto_topup.auto_disabled',
                          'payment_method.added'
                        )),
  target_type  TEXT    NOT NULL CHECK (target_type IN (
                          'key', 'channel', 'rule', 'account', 'session', 'trace'
                        )),
  target_id    TEXT,
  target_label TEXT,
  ip           TEXT,
  payload      TEXT    NOT NULL DEFAULT '{}',
  created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cal_user_created
  ON console_audit_log(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_user_target
  ON console_audit_log(user_id, target_type, target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_action_created
  ON console_audit_log(action_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_user_target_id_created
  ON console_audit_log(user_id, target_id, created_at DESC);

-- =============================================================================
-- TOOL CALL LOGS (migration 0036 — closes / audit C-1, 2026-06-09)
-- Server-side ingest for sphyr-guard tool-call audit events POSTed to
-- /v1/tool-log. Dedicated table (NOT request_logs) so tool-call telemetry
-- cannot inflate request analytics, billing aggregations, or threat triage.
-- user_id_hash / sess_token_hash use the same saltedHash domains as
-- request_logs, so Trace can correlate across both tables.
-- =============================================================================

CREATE TABLE IF NOT EXISTS tool_call_logs (
  id              TEXT    PRIMARY KEY,          -- UUID v4 (server-generated)
  key_id          TEXT    NOT NULL,             -- console_keys.key_id from the session
  user_id_hash    TEXT    NOT NULL,             -- saltedHash(user_id, LOG_SALT, 'user_id') — GDPR pseudonym
  agent_id        TEXT,                         -- per-agent UUID from the session (NULL on legacy sessions)
  event           TEXT    NOT NULL
    CHECK (event IN ('call', 'result', 'tool_poisoning_detected', 'tool_arg_entropy_detected', 'tool_not_allowed')),
  tool_name       TEXT    NOT NULL,             -- serverName__toolName format, max 256 (AR-124-02 cap)
  server_name     TEXT    NOT NULL,             -- downstream MCP server name, max 256
  payload_hash    TEXT,                         -- args_hash (call) / result_hash (result) — NULL on security events
  detail          TEXT,                         -- JSON detail for security events ({patterns,mode} / {field,entropy,mode} / {reason,allowlist_hash,mode})
  mode            TEXT
    CHECK (mode IN ('BLOCK', 'LOG') OR mode IS NULL),
  trace_id        TEXT    NOT NULL,             -- client-generated UUID per event (replay dedupe key)
  sess_token_hash TEXT,                         -- saltedHash(sess_token, LOG_SALT, 'sess_token') — joins request_logs
  client_ts       INTEGER NOT NULL,             -- client-reported unix seconds (±300s validated)
  created_at      INTEGER NOT NULL,             -- server receive time, unix ms
  retain_until    INTEGER NOT NULL              -- unix ms — purged by the hardening cron after LOG_RETAIN_DAYS
);

-- Replay dedupe: an identical (key, trace_id, event) replay is INSERT OR IGNOREd.
-- Scoped per key so one tenant cannot pre-claim another tenant's trace_ids.
CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_logs_key_trace_event
  ON tool_call_logs(key_id, trace_id, event);
CREATE INDEX IF NOT EXISTS idx_tool_logs_key_created ON tool_call_logs(key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_logs_retain ON tool_call_logs(retain_until);

-- =============================================================================
-- ERROR ISSUES (EI-01 / Error Intelligence)
-- Fingerprint-grouped record of unhandled exceptions captured by both Workers'
-- onError handlers. Platform-scoped (NOT per-user). Privacy by construction:
-- there is NO message/stack/free-text column — the fingerprint groups on the
-- ERR enum code, the normalized (matched) route pattern, and the worker only,
-- so no credentials or PII can ever land here (EI-06 scrub enforced in Wave 2).
-- fingerprint = sha256(error_code|normalized_route|worker) — low cardinality.
-- =============================================================================
CREATE TABLE IF NOT EXISTS error_issues (
  fingerprint        TEXT    PRIMARY KEY,        -- sha256 hex of error_code|normalized_route|worker
  error_code         TEXT    NOT NULL,           -- ERR enum value or 'UNHANDLED_ERROR'
  normalized_route   TEXT    NOT NULL,           -- matched Hono route pattern (no raw URL, no credentials)
  worker             TEXT    NOT NULL CHECK (worker IN ('api','admin')),
  count              INTEGER NOT NULL DEFAULT 1, -- total sightings (atomically incremented on conflict)
  first_seen         INTEGER NOT NULL,           -- unix ms of first sighting (never updated)
  last_seen          INTEGER NOT NULL,           -- unix ms of most recent sighting
  status             TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open','ignored','resolved')),
  sample_request_id  TEXT,                       -- server-minted UUID of a representative request (not PII)
  last_alerted_count INTEGER NOT NULL DEFAULT 0, -- count value at last threshold alert (EI-08 dedupe)
  retain_until       INTEGER NOT NULL,           -- unix ms — purged by the hardening cron after LOG_RETAIN_DAYS
  created_at         INTEGER NOT NULL            -- unix ms row insert time
);

CREATE INDEX IF NOT EXISTS idx_error_issues_status ON error_issues(status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_error_issues_count  ON error_issues(count DESC);
CREATE INDEX IF NOT EXISTS idx_error_issues_retain ON error_issues(retain_until);

-- =============================================================================
-- REGISTERED SECRETS  (migration 0052, lib/registered-secrets.ts)
-- Exact values a key, and every key issued under it, must never send out. The
-- value is never stored: match_data holds keyed, salted fingerprints of its
-- encoded forms. At most 16 rows per key (admin route).
-- =============================================================================
CREATE TABLE IF NOT EXISTS registered_secrets (
  id          TEXT    PRIMARY KEY,                -- "rs_" and 20 random letters
  key_id      TEXT    NOT NULL,                   -- key the value is registered on
  label       TEXT    NOT NULL,                   -- operator text, never the value
  match_data  TEXT    NOT NULL,                   -- JSON fingerprints, see lib/registered-secrets.ts
  created_at  INTEGER NOT NULL                    -- unix ms
);

CREATE INDEX IF NOT EXISTS idx_registered_secrets_key ON registered_secrets(key_id);

-- =============================================================================
-- KEY CANCELLATIONS  (migration 0054, lib/cancellation.ts)
-- One signed record per pause or revoke: the key, the keys issued under it at
-- that moment, the time. Never updated or deleted by the gateway. The id is the
-- SHA-256 of the signed payload; paused_keys.cancellation_id points at the
-- current one, and later refusals carry it in their signed record.
-- =============================================================================
CREATE TABLE IF NOT EXISTS key_cancellations (
  cancellation_id TEXT    PRIMARY KEY,          -- "sha256:" + hex of the canonical payload
  key_id          TEXT    NOT NULL,             -- the key paused or revoked
  action          TEXT    NOT NULL CHECK (action IN ('pause', 'revoke')),
  payload         TEXT    NOT NULL,             -- canonical JSON that was signed
  sig             TEXT    NOT NULL,             -- Ed25519, base64url
  created_at      INTEGER NOT NULL              -- unix ms
);

CREATE INDEX IF NOT EXISTS idx_key_cancellations_key ON key_cancellations(key_id, created_at);
