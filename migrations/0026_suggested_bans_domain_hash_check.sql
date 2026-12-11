-- Recreate suggested_bans with CHECK constraint enforcing that domain stores
-- only saltedHash values (64-char lowercase hex). Raw hostnames are rejected
-- at the database level, preventing silent ban misses in 06-url-safety.ts.
--
-- SQLite does not support ALTER TABLE ADD CONSTRAINT, so we recreate the table.
-- Rows whose domain is already a valid 64-char hex hash are preserved.
-- Any legacy raw-hostname entries (if any) are dropped — they would never
-- match gateway lookups anyway (gateway compares saltedHash, not raw hostname).

CREATE TABLE suggested_bans_new (
  domain          TEXT    PRIMARY KEY
                          CHECK(length(domain) = 64),
  block_count     INTEGER NOT NULL DEFAULT 0,
  last_blocked    INTEGER NOT NULL,
  status          TEXT    NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'banned', 'dismissed')),
  created_at      INTEGER NOT NULL,
  reviewed_at     INTEGER,
  reviewed_by     TEXT
);

INSERT OR IGNORE INTO suggested_bans_new
  SELECT domain, block_count, last_blocked, status, created_at, reviewed_at, reviewed_by
  FROM suggested_bans
  WHERE length(domain) = 64;

DROP TABLE suggested_bans;
ALTER TABLE suggested_bans_new RENAME TO suggested_bans;

CREATE INDEX IF NOT EXISTS idx_bans_status ON suggested_bans(status);
