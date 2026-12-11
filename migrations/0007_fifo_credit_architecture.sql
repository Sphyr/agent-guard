-- Migration 0007: FIFO Credit Architecture
-- Threat T-14-01: Table rebuild uses explicit column list in INSERT INTO ... SELECT
--                 (no SELECT *) to prevent column mismatch.

-- =============================================================================
-- 1. DROP pending_overage table and its index
-- =============================================================================
DROP TABLE IF EXISTS pending_overage;
DROP INDEX IF EXISTS idx_pending_overage_unreported;
DROP INDEX IF EXISTS idx_pending_overage_user;

-- =============================================================================
-- 2. DROP stripe_metered_item_id from users (table rebuild — SQLite cannot
--    reliably ALTER TABLE DROP COLUMN in all D1 versions)
-- =============================================================================
CREATE TABLE users_new (
  id              TEXT    PRIMARY KEY,
  stripe_id       TEXT    UNIQUE,
  status          TEXT    NOT NULL DEFAULT 'active',
  tier            TEXT    NOT NULL DEFAULT 'free',
  stripe_subscription_id TEXT,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
INSERT INTO users_new SELECT id, stripe_id, status, tier, stripe_subscription_id, created_at, updated_at FROM users;
DROP TABLE users;
ALTER TABLE users_new RENAME TO users;
CREATE INDEX IF NOT EXISTS idx_users_stripe ON users(stripe_id);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

-- =============================================================================
-- 3. CREATE credit_purchases — FIFO purchase ledger
-- =============================================================================
CREATE TABLE IF NOT EXISTS credit_purchases (
  id                           TEXT    PRIMARY KEY,
  user_id                      TEXT    NOT NULL REFERENCES users(id),
  source                       TEXT    NOT NULL,
  amount_microcents            INTEGER NOT NULL,
  balance_remaining_microcents INTEGER NOT NULL,
  purchased_at                 INTEGER NOT NULL,
  expires_at                   INTEGER NOT NULL,
  warning_sent_at              INTEGER,
  stripe_payment_intent_id     TEXT,
  created_at                   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purchases_user    ON credit_purchases(user_id);
CREATE INDEX IF NOT EXISTS idx_purchases_expires ON credit_purchases(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_pi ON credit_purchases(stripe_payment_intent_id);

-- =============================================================================
-- 4. CREATE reconciler_runs — idempotency guard for daily cron
-- =============================================================================
CREATE TABLE IF NOT EXISTS reconciler_runs (
  id                        TEXT    PRIMARY KEY,
  run_date                  TEXT    NOT NULL UNIQUE,
  started_at                INTEGER NOT NULL,
  completed_at              INTEGER,
  customers_processed       INTEGER NOT NULL DEFAULT 0,
  breakage_total_microcents INTEGER NOT NULL DEFAULT 0,
  drift_violations          INTEGER NOT NULL DEFAULT 0,
  lifo_restored_microcents  INTEGER NOT NULL DEFAULT 0
);

-- =============================================================================
-- 5. ADD auto_topup and lock columns to credit_balances
-- =============================================================================
ALTER TABLE credit_balances ADD COLUMN auto_topup_threshold_microcents INTEGER;
ALTER TABLE credit_balances ADD COLUMN auto_topup_amount_microcents     INTEGER;
ALTER TABLE credit_balances ADD COLUMN topup_in_progress                INTEGER NOT NULL DEFAULT 0;
ALTER TABLE credit_balances ADD COLUMN last_topup_attempt               INTEGER;
