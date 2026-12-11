-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0049: Error Intelligence foundation.
--
-- 1. Create the platform-scoped error_issues table + indexes. Fingerprint-grouped
--    record of unhandled exceptions. Privacy by construction: NO message/stack/
--    free-text column. fingerprint groups on error_code|normalized_route|worker.
-- 2. Extend admin_audit_log.action_type CHECK to add 'read_error_issues' for the
--    Wave 4 audit-on-read MCP tools.
--
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern (per migration 0048): rename -> recreate with updated CHECK -> copy ->
-- drop old -> recreate indexes.
--
-- D1 NOTE: Cloudflare D1 rejects explicit SQL transaction wrappers and runtime
-- foreign-key toggling statements. wrangler d1 execute --file applies the batch
-- atomically, so no transaction wrapper is used. admin_audit_log is a leaf table
-- (no inbound FKs), so recreate + re-insert preserves the hash chain.
--
-- CHAIN NOTE: the INSERT uses an explicit column list and ORDER BY created_at ASC,
-- rowid ASC so prev_hash is copied verbatim and row order is deterministic.

-- ── error_issues table ──
CREATE TABLE IF NOT EXISTS error_issues (
  fingerprint        TEXT    PRIMARY KEY,
  error_code         TEXT    NOT NULL,
  normalized_route   TEXT    NOT NULL,
  worker             TEXT    NOT NULL CHECK (worker IN ('api','admin')),
  count              INTEGER NOT NULL DEFAULT 1,
  first_seen         INTEGER NOT NULL,
  last_seen          INTEGER NOT NULL,
  status             TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open','ignored','resolved')),
  sample_request_id  TEXT,
  last_alerted_count INTEGER NOT NULL DEFAULT 0,
  retain_until       INTEGER NOT NULL,
  created_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_error_issues_status ON error_issues(status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_error_issues_count  ON error_issues(count DESC);
CREATE INDEX IF NOT EXISTS idx_error_issues_retain ON error_issues(retain_until);

-- ── admin_audit_log CHECK extension: add 'read_error_issues' ──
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
                        'product_toggle', 'rekey_hmac', 'retire_hmac',
                        'read_error_issues'
                      )),
  target_id   TEXT    NOT NULL,
  actor       TEXT    NOT NULL,
  ip          TEXT,
  payload     TEXT,
  prev_hash   TEXT,
  created_at  INTEGER NOT NULL
);
INSERT INTO admin_audit_log
  (id, action_type, target_id, actor, ip, payload, prev_hash, created_at)
SELECT id, action_type, target_id, actor, ip, payload, prev_hash, created_at
FROM admin_audit_log_old
ORDER BY created_at ASC, rowid ASC;
DROP TABLE admin_audit_log_old;
CREATE INDEX IF NOT EXISTS idx_audit_action  ON admin_audit_log(action_type, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_log(created_at);
