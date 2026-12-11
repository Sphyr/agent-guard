-- 0021: Extend status CHECK constraints for triage terminal states.
-- Fixes production bugs: triage.ts wrote 'dismissed' to compromised_keys and
-- 'revoked' to paused_keys, both rejected by the old CHECK constraints.
-- Also adds CHECK constraints to two previously convention-only enum columns.
-- Uses rename→recreate→copy→drop pattern (SQLite has no ALTER TABLE ADD CONSTRAINT).
-- MUST run before deploying code that writes the new status values.

PRAGMA foreign_keys = OFF;
BEGIN;

-- ── compromised_keys: add 'dismissed' to status CHECK ─────────────────────────
ALTER TABLE compromised_keys RENAME TO compromised_keys_old;
CREATE TABLE compromised_keys (
  key_id           TEXT    PRIMARY KEY,
  user_id          TEXT    REFERENCES users(id),
  trigger_url_hash TEXT    NOT NULL,
  detected_at      INTEGER NOT NULL,
  status           TEXT    NOT NULL DEFAULT 'flagged'
                           CHECK (status IN ('flagged', 'revoked', 'cleared', 'dismissed')),
  reviewed_at      INTEGER,
  reviewed_by      TEXT
);
INSERT INTO compromised_keys SELECT * FROM compromised_keys_old;
DROP TABLE compromised_keys_old;

-- ── paused_keys: add 'revoked' to status CHECK + new revoked_at column ────────
ALTER TABLE paused_keys RENAME TO paused_keys_old;
CREATE TABLE paused_keys (
  key_id     TEXT    PRIMARY KEY,
  user_id    TEXT    REFERENCES users(id),
  paused_by  TEXT    NOT NULL,
  reason     TEXT,
  paused_at  INTEGER NOT NULL,
  expires_at INTEGER,
  status     TEXT    NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'cleared', 'revoked')),
  cleared_at INTEGER,
  revoked_at INTEGER
);
INSERT INTO paused_keys (key_id, user_id, paused_by, reason, paused_at, expires_at, status, cleared_at)
  SELECT key_id, user_id, paused_by, reason, paused_at, expires_at, status, cleared_at
  FROM paused_keys_old;
DROP TABLE paused_keys_old;

-- ── suggested_allows: add CHECK constraint (previously convention-only) ────────
ALTER TABLE suggested_allows RENAME TO suggested_allows_old;
CREATE TABLE suggested_allows (
  prefix        TEXT    PRIMARY KEY,
  hit_count     INTEGER NOT NULL DEFAULT 0,
  distinct_keys INTEGER NOT NULL DEFAULT 0,
  sample_field  TEXT,
  sample_bits   REAL,
  last_seen     INTEGER NOT NULL,
  status        TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'dismissed')),
  created_at    INTEGER NOT NULL,
  reviewed_at   INTEGER,
  reviewed_by   TEXT
);
INSERT INTO suggested_allows SELECT * FROM suggested_allows_old;
DROP TABLE suggested_allows_old;
CREATE INDEX IF NOT EXISTS idx_allows_status ON suggested_allows(status);

-- ── console_webhooks: add CHECK constraint (previously convention-only) ────────
-- Note: console_webhook_deliveries has FK console_webhooks(id) ON DELETE CASCADE.
-- PRAGMA foreign_keys = OFF disables cascade enforcement during rename-recreate.
-- The INSERT preserves all id values so the FK reference remains valid after ON.
-- console_webhook_deliveries must also be rebuilt: SQLite rewrites its stored DDL
-- to reference "console_webhooks_old" when console_webhooks is renamed, leaving a
-- stale FK name in sqlite_master even after DROP TABLE console_webhooks_old.
ALTER TABLE console_webhook_deliveries RENAME TO console_webhook_deliveries_old;
ALTER TABLE console_webhooks RENAME TO console_webhooks_old;
CREATE TABLE console_webhooks (
  id                   TEXT    PRIMARY KEY,
  user_id              TEXT    NOT NULL REFERENCES users(id),
  url                  TEXT    NOT NULL,
  events               TEXT    NOT NULL DEFAULT '[]',
  secret               TEXT    NOT NULL,
  status               TEXT    NOT NULL DEFAULT 'active'
                               CHECK (status IN ('active', 'failing', 'disabled')),
  last_delivery_at     INTEGER,
  last_delivery_status INTEGER,
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL
);
CREATE TABLE console_webhook_deliveries (
  id           TEXT    PRIMARY KEY,
  webhook_id   TEXT    NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  event        TEXT    NOT NULL,
  status_code  INTEGER,
  delivered_at INTEGER NOT NULL,
  created_at   INTEGER NOT NULL
);
INSERT INTO console_webhooks SELECT * FROM console_webhooks_old;
INSERT INTO console_webhook_deliveries SELECT * FROM console_webhook_deliveries_old;
DROP TABLE console_webhook_deliveries_old;
DROP TABLE console_webhooks_old;
CREATE INDEX IF NOT EXISTS idx_console_webhooks_user_id ON console_webhooks(user_id);
CREATE INDEX IF NOT EXISTS idx_console_webhook_deliveries_webhook_id
  ON console_webhook_deliveries(webhook_id, delivered_at DESC);

COMMIT;
PRAGMA foreign_keys = ON;
