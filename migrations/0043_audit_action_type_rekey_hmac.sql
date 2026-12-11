-- Migration 0043: Add 'rekey_hmac' to admin_audit_log.action_type CHECK constraint.
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern: rename → recreate with updated CHECK → copy → drop old → recreate indexes.
-- Apply-at-deploy.

PRAGMA foreign_keys = OFF;
BEGIN;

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
                        'resume_key', 'revoke_key', 'clear_compromised',
                        'product_toggle', 'rekey_hmac'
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
