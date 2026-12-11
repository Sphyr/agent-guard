-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0042: Add 'account.privacy_mode_enabled' and 'account.privacy_mode_disabled'
-- to console_audit_log.action_type CHECK constraint.
--
-- (142-01) added these two action types to schema.sql and to
-- CONSOLE_ACTION_TYPES in src/lib/db/console-audit.ts so the privacy-mode toggle
-- (POST /console/privacy) can emit audit rows. Without this migration a DB built
-- from migrations rejects those INSERTs (CHECK violation), and check:schema fails
-- on the schema.sql-vs-migrations drift. Production was schema.sql-bootstrapped and
-- already has the new enum; this migration brings migration-built DBs to parity.
--
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern (per migration 0023): rename → recreate with updated CHECK → copy → drop old → recreate indexes.

PRAGMA foreign_keys = OFF;
BEGIN;

ALTER TABLE console_audit_log RENAME TO console_audit_log_old;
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
                          'account.privacy_mode_disabled'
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
INSERT INTO console_audit_log SELECT * FROM console_audit_log_old;
DROP TABLE console_audit_log_old;

CREATE INDEX IF NOT EXISTS idx_cal_user_created
  ON console_audit_log(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_user_target
  ON console_audit_log(user_id, target_type, target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_action_created
  ON console_audit_log(action_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cal_user_target_id_created
  ON console_audit_log(user_id, target_id, created_at DESC);

COMMIT;
PRAGMA foreign_keys = ON;
