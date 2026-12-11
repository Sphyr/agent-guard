-- Migration 0003: Runtime entropy allowlist + auto-learn pipeline
-- Apply with: wrangler d1 execute sphyr_db --file=migrations/0003_entropy_allowlist.sql --remote

-- Seed entropy_allowlist into system_config (safe to re-run)
INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at)
VALUES ('entropy_allowlist', '["integrity=sha","X-Amz-Signature=","X-Amz-Credential="]', 'system', unixepoch() * 1000);

-- Auto-learn pipeline: suggested entropy prefixes for admin review
CREATE TABLE IF NOT EXISTS suggested_allows (
  prefix        TEXT    PRIMARY KEY,
  hit_count     INTEGER NOT NULL DEFAULT 0,
  distinct_keys INTEGER NOT NULL DEFAULT 0,
  sample_field  TEXT,
  sample_bits   REAL,
  last_seen     INTEGER NOT NULL,
  status        TEXT    NOT NULL DEFAULT 'pending',
  created_at    INTEGER NOT NULL,
  reviewed_at   INTEGER,
  reviewed_by   TEXT
);

CREATE INDEX IF NOT EXISTS idx_allows_status ON suggested_allows(status);
