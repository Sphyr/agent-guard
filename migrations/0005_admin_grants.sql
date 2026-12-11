-- Migration 0005: admin_grants table + max_grant_credits config seed
CREATE TABLE IF NOT EXISTS admin_grants (
  idempotency_key  TEXT    PRIMARY KEY,
  user_id          TEXT    NOT NULL REFERENCES users(id),
  amount_credits   INTEGER NOT NULL,
  reason           TEXT    NOT NULL,
  granted_at       INTEGER NOT NULL,
  admin_id         TEXT    NOT NULL
);

INSERT OR IGNORE INTO system_config (key, value, updated_by, updated_at)
  VALUES ('max_grant_credits', '10000', 'system', unixepoch() * 1000);
