-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0046: Add auto-topup and payment-method action types to console_audit_log.action_type CHECK.
--
-- adds 5 new action types for the auto-topup self-serve feature:
--   auto_topup.enabled, auto_topup.updated, auto_topup.disabled,
--   auto_topup.auto_disabled, payment_method.added
--
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern (per migration 0042): rename → recreate with updated CHECK → copy → drop old → recreate indexes.
-- target_type CHECK is unchanged — 'account' covers all new auto-topup actions (RESEARCH A2).
--
-- D1 NOTE: Cloudflare D1 rejects SQL `BEGIN`/`COMMIT` and runtime `PRAGMA foreign_keys`
-- (use of explicit transactions errors: "please use state.storage.transaction()...").
-- `wrangler d1 execute --file` already applies the batch atomically, so no explicit
-- transaction wrapper is used here. console_audit_log is a leaf table (its only FK is
-- console_audit_log → users); recreating it and re-inserting rows with valid user_ids
-- keeps referential integrity without toggling foreign_keys.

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
                          'account.privacy_mode_disabled',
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
