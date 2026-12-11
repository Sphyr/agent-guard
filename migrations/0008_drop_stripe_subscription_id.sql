-- Migration number: 0008  
-- Drop stripe_subscription_id using table rebuild pattern

CREATE TABLE users_new (
  id         TEXT PRIMARY KEY,
  stripe_id  TEXT UNIQUE,
  status     TEXT NOT NULL DEFAULT 'active',
  tier       TEXT NOT NULL DEFAULT 'free',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

INSERT INTO users_new SELECT id, stripe_id, status, tier, created_at, updated_at FROM users;

DROP TABLE users;
ALTER TABLE users_new RENAME TO users;

CREATE INDEX IF NOT EXISTS idx_users_stripe ON users(stripe_id);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
