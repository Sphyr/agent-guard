-- Migration 0012: Per-key HMAC signing secret
-- Adds a per-API-key HMAC secret column to console_keys.
-- DEFAULT '' is required so the ALTER succeeds on environments with existing rows
-- (test DBs may have rows from prior test runs even though there are no
--  production users yet). Empty string is treated as a legacy/test row by the
--  application code; production keys always have
--  a 64-char hex value populated by src/routes/console.ts POST /v1/console/keys.
ALTER TABLE console_keys ADD COLUMN hmac_secret TEXT NOT NULL DEFAULT '';
