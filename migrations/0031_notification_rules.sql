-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0031: Create notification_rules table.
--
-- per-user rules that bind a trigger_type to a notification
-- channel (console_webhooks row). FK ON DELETE CASCADE ensures rules are
-- cleaned up automatically when the parent channel is deleted.
--
-- trigger_type CHECK constraint values EXACTLY match the 8 SUBSCRIBABLE_EVENTS
-- entries in src/lib/db/console-webhooks.ts — the schema-parity test in
-- tests/lib/notification-schema.test.ts enforces this alignment at CI time
-- (REVIEWS Gemini LOW 9 drift detection).
--
-- Columns:
--   id                   — 'nr_' + generateId() primary key
--   user_id              — FK to users(id)
--   channel_id           — FK to console_webhooks(id) ON DELETE CASCADE
--   trigger_type         — one of the 8 SUBSCRIBABLE_EVENTS values (CHECK enforced)
--   key_id               — optional: scope rule to a specific API key (NULL = all keys)
--   threshold_value      — optional: numeric threshold (BLOCK_RATE_SPIKE, LOW_BALANCE etc.)
--   window_seconds       — optional: look-back window for rate-spike counting
--   dedup_window_seconds — minimum re-fire interval in seconds (default 300 = 5 min)
--   last_fired_at        — Unix ms of most recent dispatch (NULL = never fired)
--   created_at           — Unix ms of rule creation
--   active               — soft-delete flag (0|1, default 1)
--
-- D1 DDL restrictions: no transactions; CREATE TABLE auto-committed.

CREATE TABLE IF NOT EXISTS notification_rules (
  id                   TEXT    PRIMARY KEY,
  user_id              TEXT    NOT NULL REFERENCES users(id),
  channel_id           TEXT    NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  trigger_type         TEXT    NOT NULL CHECK (trigger_type IN (
                                  'HONEYTOKEN',
                                  'ENTROPY_BLOCKED',
                                  'KEY_PAUSED',
                                  'LOW_BALANCE',
                                  'KEY_BUDGET_EXCEEDED',
                                  'BLOCK_RATE_SPIKE',
                                  'FIRST_BLOCK_OF_DAY',
                                  'CREDIT_EXPIRY_WARNING'
                                )),
  key_id               TEXT,
  threshold_value      INTEGER,
  window_seconds       INTEGER,
  dedup_window_seconds INTEGER NOT NULL DEFAULT 300,
  last_fired_at        INTEGER,
  created_at           INTEGER NOT NULL,
  active               INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_notif_rules_user_active
  ON notification_rules(user_id, active);

CREATE INDEX IF NOT EXISTS idx_notif_rules_key_trigger
  ON notification_rules(key_id, trigger_type, active);
