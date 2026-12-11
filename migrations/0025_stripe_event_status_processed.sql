-- Extend stripe_events.status CHECK constraint to accept 'processed'.
-- 'processed' = event handled but no credits applied (refunds, disputes).
-- 'credited'  = credits were applied (checkout, payment_intent.succeeded).
-- No backfill needed — pre-launch, no real user data.
-- stripe_events has NO secondary indexes (verified from 0018) — no index DDL needed.
--
-- Pattern: table-rename from migrations/0018_enum_check_constraints.sql.

PRAGMA foreign_keys = OFF;
BEGIN;

-- ── stripe_events (status) ────────────────────────────────────────────────────
ALTER TABLE stripe_events RENAME TO stripe_events_old;
CREATE TABLE stripe_events (
  event_id     TEXT    PRIMARY KEY,
  event_type   TEXT    NOT NULL,
  user_id      TEXT    REFERENCES users(id),
  amount_cents INTEGER,
  status       TEXT    NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'credited', 'failed', 'processed')),
  processed_at INTEGER NOT NULL
);
INSERT INTO stripe_events SELECT * FROM stripe_events_old;
DROP TABLE stripe_events_old;

COMMIT;
PRAGMA foreign_keys = ON;
