-- Migration 0009: Customer Console — GitHub identity + key tracking
-- Adds github_id to users table for OAuth identity lookup.
-- Creates console_keys table as local source of truth for key listing (avoids Unkey list API).

ALTER TABLE users ADD COLUMN github_id INTEGER;
ALTER TABLE users ADD COLUMN github_login TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_github_id ON users(github_id);

CREATE TABLE IF NOT EXISTS console_keys (
  key_id       TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id),
  name         TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  revoked_at   INTEGER,
  revoked_by   TEXT
);
CREATE INDEX IF NOT EXISTS idx_console_keys_user ON console_keys(user_id, created_at);
