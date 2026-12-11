-- Migration 0011: idempotency_keys table
-- 24-hour TTL cache for write-path idempotency on 3 named admin/console mutations
-- Pruned by inline single-row delete on expired read + hourly GHA bulk-delete job
CREATE TABLE IF NOT EXISTS idempotency_keys (
  key_hash        TEXT    PRIMARY KEY,
  body_hash       TEXT    NOT NULL,
  response_json   TEXT    NOT NULL,
  status_code     INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
