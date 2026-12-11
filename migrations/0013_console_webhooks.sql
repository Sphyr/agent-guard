-- Console webhook endpoints registered by operators
CREATE TABLE IF NOT EXISTS console_webhooks (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id),
  url             TEXT NOT NULL,
  events          TEXT NOT NULL DEFAULT '[]',  -- JSON array: ["HONEYTOKEN","KEY_PAUSED",...]
  secret          TEXT NOT NULL,               -- HMAC-SHA256 signing secret for delivery
  status          TEXT NOT NULL DEFAULT 'active', -- active|failing|disabled
  last_delivery_at     INTEGER,
  last_delivery_status INTEGER,                -- HTTP status of last attempt
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);

-- Delivery log: last N attempts per webhook
CREATE TABLE IF NOT EXISTS console_webhook_deliveries (
  id          TEXT PRIMARY KEY,
  webhook_id  TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  event       TEXT NOT NULL,            -- e.g. "HONEYTOKEN"
  status_code INTEGER,                  -- HTTP response status, NULL = network error
  delivered_at INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_console_webhooks_user_id ON console_webhooks(user_id);
CREATE INDEX IF NOT EXISTS idx_console_webhook_deliveries_webhook_id
  ON console_webhook_deliveries(webhook_id, delivered_at DESC);
