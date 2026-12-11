-- Migration 0006: Admin audit log for tracking all admin write actions
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id            TEXT    PRIMARY KEY,
  action_type   TEXT    NOT NULL,
  target_id     TEXT    NOT NULL,
  actor         TEXT    NOT NULL,
  payload       TEXT,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_action ON admin_audit_log(action_type, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_log(created_at);
