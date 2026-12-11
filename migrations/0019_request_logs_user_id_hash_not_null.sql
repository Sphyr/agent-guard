-- M-09: Enforce NOT NULL on request_logs.user_id_hash.
-- Step 1: Delete pre-migration-0014 rows with NULL user_id_hash (Option A).
--         If retention is required, run migration-0014 Option B backfill first.
-- Step 2: Recreate table with NOT NULL constraint (SQLite ALTER TABLE cannot add NOT NULL).
-- Step 3: Recreate all 7 indexes.
--
-- OPERATIONAL NOTE: request_logs may be large. Execute statements individually:
--   wrangler d1 execute agent_guard_db --command="DELETE FROM request_logs WHERE user_id_hash IS NULL" --remote
--   wrangler d1 execute agent_guard_db --command="ALTER TABLE request_logs RENAME TO request_logs_old" --remote
--   ... (one --command per statement)
-- Verify row count before and after: SELECT COUNT(*) FROM request_logs;

PRAGMA foreign_keys = OFF;

DELETE FROM request_logs WHERE user_id_hash IS NULL;

ALTER TABLE request_logs RENAME TO request_logs_old;

CREATE TABLE request_logs (
  id              TEXT    PRIMARY KEY,
  key_id          TEXT    NOT NULL,
  user_id_hash    TEXT    NOT NULL,
  url_hash        TEXT    NOT NULL,
  method          TEXT    NOT NULL,
  category        TEXT,
  outcome         TEXT    NOT NULL,
  risk_score      INTEGER NOT NULL DEFAULT 0,
  credits_used    INTEGER NOT NULL DEFAULT 0,
  rationale       TEXT,
  domain_hash     TEXT    NOT NULL DEFAULT '',
  caller_ip       TEXT,
  trace_id        TEXT,
  sess_token_hash TEXT,
  product         TEXT    NOT NULL DEFAULT 'gateway',
  raw_purge_at    INTEGER NOT NULL,
  retain_until    INTEGER NOT NULL,
  created_at      INTEGER NOT NULL
);

INSERT INTO request_logs SELECT * FROM request_logs_old;

DROP TABLE request_logs_old;

CREATE INDEX IF NOT EXISTS idx_logs_key_id      ON request_logs(key_id);
CREATE INDEX IF NOT EXISTS idx_logs_user_id_hash ON request_logs(user_id_hash);
CREATE INDEX IF NOT EXISTS idx_logs_outcome     ON request_logs(outcome, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_domain      ON request_logs(domain_hash, outcome);
CREATE INDEX IF NOT EXISTS idx_logs_purge       ON request_logs(raw_purge_at);
CREATE INDEX IF NOT EXISTS idx_logs_retain      ON request_logs(retain_until);
CREATE INDEX IF NOT EXISTS idx_logs_sess_hash   ON request_logs(key_id, sess_token_hash, created_at);

PRAGMA foreign_keys = ON;
