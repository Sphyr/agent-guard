-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0033: Create console_audit_log table.
--
-- persistent, tenant-scoped audit log capturing all
-- console mutations (key lifecycle, webhook channel lifecycle, notification rule
-- lifecycle) and trace read events for compliance and blameless post-mortems.
--
-- Columns:
--   id           — crypto.randomUUID() primary key via generateId()
--   user_id      — FK to users(id) (declarative only — D1 does not enforce FKs)
--   action_type  — CHECK enforced enum (11 values); see CONSOLE_ACTION_TYPES in
--                  src/lib/db/console-audit.ts (that tuple is the canonical source)
--   target_type  — CHECK enforced enum (6 values)
--   target_id    — nullable: the specific resource affected (key_id, webhook id, etc.)
--   target_label — nullable: snapshot of label/name at time of action (immutable history)
--   ip           — nullable: client IP from getClientIp(c) at emit time
--   payload — JSON TEXT blob; secrets MUST NOT appear here
--   created_at   — Unix ms at emit time
--
-- NOTE: action_type 'channel.secret_rotated' was added during planning revision per
-- REVIEWS HIGH concern (Cursor) — POST /webhooks/:webhookId/rotate is a high-value
-- audit event analogous to the secret_rotated sentinel .
--
-- D1 DDL restrictions: no transactions; CREATE TABLE auto-committed.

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
                          'trace.session_viewed'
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
