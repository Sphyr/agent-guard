-- M-07: Add CHECK constraints on enum/status columns.
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern: rename → recreate with CHECK → copy → drop old → recreate indexes.
-- Apply to staging first. Verify row counts match before production.
--
-- IMPORTANT: For large tables (admin_audit_log), run statements individually:
--   wrangler d1 execute agent_guard_db --command="..." --remote
-- to avoid the 30-second D1 query timeout.

PRAGMA foreign_keys = OFF;
BEGIN;

-- ── users (status + tier) ─────────────────────────────────────────────────────
ALTER TABLE users RENAME TO users_old;
CREATE TABLE users (
  id          TEXT    PRIMARY KEY,
  stripe_id   TEXT    UNIQUE,
  status      TEXT    NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'paused', 'banned', 'scrubbed')),
  tier        TEXT    NOT NULL DEFAULT 'free'
                      CHECK (tier IN ('free', 'pro')),
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
INSERT INTO users SELECT * FROM users_old;
DROP TABLE users_old;
CREATE INDEX IF NOT EXISTS idx_users_stripe ON users(stripe_id);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

-- ── stripe_events (status) ────────────────────────────────────────────────────
ALTER TABLE stripe_events RENAME TO stripe_events_old;
CREATE TABLE stripe_events (
  event_id     TEXT    PRIMARY KEY,
  event_type   TEXT    NOT NULL,
  user_id      TEXT    REFERENCES users(id),
  amount_cents INTEGER,
  status       TEXT    NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'credited', 'failed')),
  processed_at INTEGER NOT NULL
);
INSERT INTO stripe_events SELECT * FROM stripe_events_old;
DROP TABLE stripe_events_old;

-- ── suggested_bans (status) ───────────────────────────────────────────────────
ALTER TABLE suggested_bans RENAME TO suggested_bans_old;
CREATE TABLE suggested_bans (
  domain       TEXT    PRIMARY KEY,
  block_count  INTEGER NOT NULL DEFAULT 0,
  last_blocked INTEGER NOT NULL,
  status       TEXT    NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'banned', 'dismissed')),
  created_at   INTEGER NOT NULL,
  reviewed_at  INTEGER,
  reviewed_by  TEXT
);
INSERT INTO suggested_bans SELECT * FROM suggested_bans_old;
DROP TABLE suggested_bans_old;
CREATE INDEX IF NOT EXISTS idx_bans_status ON suggested_bans(status);

-- ── compromised_keys (status) ─────────────────────────────────────────────────
ALTER TABLE compromised_keys RENAME TO compromised_keys_old;
CREATE TABLE compromised_keys (
  key_id           TEXT    PRIMARY KEY,
  user_id          TEXT    REFERENCES users(id),
  trigger_url_hash TEXT    NOT NULL,
  detected_at      INTEGER NOT NULL,
  status           TEXT    NOT NULL DEFAULT 'flagged'
                           CHECK (status IN ('flagged', 'revoked', 'cleared')),
  reviewed_at      INTEGER,
  reviewed_by      TEXT
);
INSERT INTO compromised_keys SELECT * FROM compromised_keys_old;
DROP TABLE compromised_keys_old;

-- ── paused_keys (status) ─────────────────────────────────────────────────────
ALTER TABLE paused_keys RENAME TO paused_keys_old;
CREATE TABLE paused_keys (
  key_id     TEXT    PRIMARY KEY,
  user_id    TEXT    REFERENCES users(id),
  paused_by  TEXT    NOT NULL,
  reason     TEXT,
  paused_at  INTEGER NOT NULL,
  expires_at INTEGER,
  status     TEXT    NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'cleared')),
  cleared_at INTEGER
);
INSERT INTO paused_keys SELECT * FROM paused_keys_old;
DROP TABLE paused_keys_old;

-- ── credit_purchases (source) ─────────────────────────────────────────────────
ALTER TABLE credit_purchases RENAME TO credit_purchases_old;
CREATE TABLE credit_purchases (
  id                              TEXT    PRIMARY KEY,
  user_id                         TEXT    NOT NULL REFERENCES users(id),
  source                          TEXT    NOT NULL
                                          CHECK (source IN ('stripe_topup', 'signup_bonus', 'admin_grant')),
  amount_microcents               INTEGER NOT NULL,
  balance_remaining_microcents    INTEGER NOT NULL,
  purchased_at                    INTEGER NOT NULL,
  expires_at                      INTEGER NOT NULL,
  warning_sent_at                 INTEGER,
  stripe_payment_intent_id        TEXT,
  created_at                      INTEGER NOT NULL
);
INSERT INTO credit_purchases SELECT * FROM credit_purchases_old;
DROP TABLE credit_purchases_old;
CREATE INDEX IF NOT EXISTS idx_purchases_user    ON credit_purchases(user_id);
CREATE INDEX IF NOT EXISTS idx_purchases_expires ON credit_purchases(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_pi
  ON credit_purchases(stripe_payment_intent_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_signup_bonus_per_user
  ON credit_purchases(user_id) WHERE source = 'signup_bonus';

-- ── admin_audit_log (action_type) ─────────────────────────────────────────────
ALTER TABLE admin_audit_log RENAME TO admin_audit_log_old;
CREATE TABLE admin_audit_log (
  id          TEXT    PRIMARY KEY,
  action_type TEXT    NOT NULL
                      CHECK (action_type IN (
                        'ban_domain', 'dismiss_ban',
                        'kill_switch_pause', 'kill_switch_resume',
                        'grant_credits', 'mark_compromised',
                        'update_system_config', 'update_flags',
                        'triage_resume', 'triage_revoke', 'triage_clear',
                        'resume_key', 'revoke_key', 'clear_compromised'
                      )),
  target_id   TEXT    NOT NULL,
  actor       TEXT    NOT NULL,
  ip          TEXT,
  payload     TEXT,
  prev_hash   TEXT,
  created_at  INTEGER NOT NULL
);
INSERT INTO admin_audit_log SELECT * FROM admin_audit_log_old;
DROP TABLE admin_audit_log_old;
CREATE INDEX IF NOT EXISTS idx_audit_action  ON admin_audit_log(action_type, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_log(created_at);

COMMIT;
PRAGMA foreign_keys = ON;
