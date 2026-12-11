-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0048: Add 'retire_hmac' to admin_audit_log.action_type CHECK constraint.
--
-- HMAC key-version retirement previously wrote under action_type 'rekey_hmac'
-- (disambiguated only by payload.action), so audit queries keyed on the retirement
-- action returned nothing (security-matrix B2-4 / W-D01). Give retirement its own
-- queryable action_type.
--
-- SQLite does not support ALTER TABLE ADD CONSTRAINT.
-- Pattern (per migration 0043): rename → recreate with updated CHECK → copy → drop old → recreate indexes.
--
-- D1 NOTE: Cloudflare D1 rejects SQL `BEGIN`/`COMMIT` and runtime `PRAGMA foreign_keys`
-- (explicit transactions error: "please use state.storage.transaction()..."). `wrangler
-- d1 execute --file` already applies the batch atomically, so no transaction wrapper is
-- used. admin_audit_log is a leaf table (no inbound FKs); recreate + re-insert preserves
-- the hash chain without toggling foreign_keys.
--
-- CHAIN NOTE: the INSERT uses an explicit column list and ORDER BY created_at ASC, rowid ASC
-- so prev_hash is copied verbatim and row order is deterministic — the appended-next audit
-- row links to the correct previous row regardless of the rebuild.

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
                        'product_toggle', 'rekey_hmac', 'retire_hmac'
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
