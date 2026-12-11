CREATE TABLE admin_audit_log (
  id            TEXT    PRIMARY KEY,          -- UUID v4
  action_type   TEXT    NOT NULL             -- ban_domain | dismiss_ban | kill_switch_pause | kill_switch_resume | grant_credits | mark_compromised | update_system_config | update_flags | triage_resume | triage_revoke | triage_clear | resume_key | revoke_key | clear_compromised
                        CHECK (action_type IN (
                          'ban_domain', 'dismiss_ban',
                          'kill_switch_pause', 'kill_switch_resume',
                          'grant_credits', 'mark_compromised',
                          'update_system_config', 'update_flags',
                          'triage_resume', 'triage_revoke', 'triage_clear',
                          'resume_key', 'revoke_key', 'clear_compromised'
                        )),
  target_id     TEXT    NOT NULL,             -- domain_hash, key_id, user_id, or 'global'
  actor         TEXT    NOT NULL,             -- admin session UUID
  ip            TEXT,                         -- caller IP from CF-Connecting-IP (NULL in dev/tests)
  payload       TEXT,                         -- JSON summary of action params
  prev_hash     TEXT,                         -- SHA-256 of previous row's canonical JSON (NULL for first row)
  created_at    INTEGER NOT NULL              -- Unix ms
);
CREATE TABLE admin_grants (
  idempotency_key  TEXT    PRIMARY KEY,
  user_id          TEXT    NOT NULL REFERENCES users(id),
  amount_credits   INTEGER NOT NULL,      -- in credits (not microcents)
  reason           TEXT    NOT NULL,
  granted_at       INTEGER NOT NULL,      -- Unix ms
  admin_id         TEXT    NOT NULL       -- admin session token
);
CREATE TABLE compromised_keys (
  key_id          TEXT    PRIMARY KEY,          -- Unkey key_id
  user_id         TEXT    REFERENCES users(id),
  trigger_url_hash TEXT   NOT NULL,             -- SHA-256(url + LOG_SALT)
  detected_at     INTEGER NOT NULL,
  status          TEXT    NOT NULL DEFAULT 'flagged'
                          CHECK (status IN ('flagged', 'revoked', 'cleared', 'dismissed')),
                                                -- flagged | revoked | cleared | dismissed
  reviewed_at     INTEGER,                      -- NULL until admin acts
  reviewed_by     TEXT                          -- admin session UUID or 'bearer'
);
CREATE TABLE console_keys (
  key_id        TEXT    PRIMARY KEY,
  user_id       TEXT    NOT NULL REFERENCES users(id),
  name          TEXT    NOT NULL,
  hmac_secret   TEXT    NOT NULL
                        DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
                        CHECK (
                          hmac_secret = ''
                          OR hmac_secret LIKE 'enc:%'
                          OR LENGTH(hmac_secret) >= 64
                        ),
  created_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  revoked_by    TEXT
);
CREATE TABLE console_webhook_deliveries (
  id          TEXT PRIMARY KEY,
  webhook_id  TEXT NOT NULL REFERENCES console_webhooks(id) ON DELETE CASCADE,
  event       TEXT NOT NULL,
  status_code INTEGER,
  delivered_at INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE TABLE console_webhooks (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id),
  url             TEXT NOT NULL,
  events          TEXT NOT NULL DEFAULT '[]',  -- JSON array: ["HONEYTOKEN","KEY_PAUSED",...]
  secret          TEXT NOT NULL,               -- HMAC-SHA256 signing secret for delivery
  status          TEXT NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'failing', 'disabled')), -- active|failing|disabled
  last_delivery_at     INTEGER,
  last_delivery_status INTEGER,                -- HTTP status of last attempt
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
CREATE TABLE credit_balances (
  user_id                      TEXT    PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  balance                      INTEGER NOT NULL DEFAULT 0,   -- microcents (1 credit = 1,000,000)
  updated_at                   INTEGER NOT NULL,
  auto_topup_threshold_microcents INTEGER,                   -- NULL = disabled
  auto_topup_amount_microcents    INTEGER,                   -- NULL = disabled
  topup_in_progress               INTEGER NOT NULL DEFAULT 0, -- thundering-herd lock (0|1)
  last_topup_attempt              INTEGER                    -- Unix ms (NULL = never attempted)
);
CREATE TABLE credit_ledger (
  id              TEXT    PRIMARY KEY,          -- UUID v4
  user_id         TEXT    NOT NULL REFERENCES users(id),
  delta           INTEGER NOT NULL,             -- microcents, positive = credit, negative = debit
  balance_after   INTEGER NOT NULL,            -- microcents
  reason          TEXT    NOT NULL,
                                                -- stripe_topup | request_debit
                                                -- refund | admin_adjustment
  stripe_event_id TEXT,                         -- FK to stripe_events.event_id
  created_at      INTEGER NOT NULL
);
CREATE TABLE credit_purchases (
  id                           TEXT    PRIMARY KEY,       -- UUID v4
  user_id                      TEXT    NOT NULL REFERENCES users(id),
  source                       TEXT    NOT NULL           -- stripe_topup | signup_bonus | admin_grant
                               CHECK (source IN ('stripe_topup', 'signup_bonus', 'admin_grant')),
  amount_microcents            INTEGER NOT NULL,          -- initial volume
  balance_remaining_microcents INTEGER NOT NULL,          -- decremented only by reconciler
  purchased_at                 INTEGER NOT NULL,          -- Unix ms
  expires_at                   INTEGER NOT NULL,          -- Unix ms (purchased_at + 12 months)
  warning_sent_at              INTEGER,                   -- nullable (set on first expiry warning)
  stripe_payment_intent_id     TEXT,                      -- nullable (maps to Stripe pi_xxx for refund attribution)
  created_at                   INTEGER NOT NULL
);
CREATE TABLE idempotency_keys (
  key_hash        TEXT    PRIMARY KEY,
  body_hash       TEXT    NOT NULL,
  response_json   TEXT    NOT NULL,
  status_code     INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL
);
CREATE TABLE key_flags (
  key_id               TEXT    PRIMARY KEY,          -- Unkey key_id
  dry_run              INTEGER NOT NULL DEFAULT 0,   -- 1 = audit mode
  spend_limit_credits  INTEGER,                      -- microcents, NULL = unlimited per-key cap
  spend_used_credits   INTEGER NOT NULL DEFAULT 0,   -- microcents, running total charged to this key
  hourly_limit_credits INTEGER,                      -- microcents, NULL = unlimited per-key hourly cap
  hourly_used_credits  INTEGER NOT NULL DEFAULT 0,   -- microcents, running total charged this hour
  current_hour_bucket  INTEGER NOT NULL DEFAULT 0,   -- Unix hour index
  inbound_safety_mode  TEXT    NOT NULL DEFAULT 'BLOCK', -- REPORT | BLOCK | QUARANTINE
  max_response_bytes   INTEGER,                         -- NULL = use DEFAULT_BODY_LIMIT (64 KB)
  products_enabled     TEXT    NOT NULL DEFAULT 'gateway',
                                                         -- Comma-separated product entitlements
                                                         -- (e.g. "gateway,trace"). Gates access
                                                         -- to future product MCP tools per key.
  updated_at           INTEGER NOT NULL,
  updated_by           TEXT    NOT NULL DEFAULT 'system',
  CHECK (inbound_safety_mode IN ('REPORT', 'BLOCK', 'QUARANTINE')),
  CHECK (max_response_bytes IS NULL OR (max_response_bytes >= 4096 AND max_response_bytes <= 524288))
);
CREATE TABLE paused_keys (
  key_id          TEXT    PRIMARY KEY,          -- Unkey key_id
  user_id         TEXT    REFERENCES users(id),
  paused_by       TEXT    NOT NULL,             -- admin key_id
  reason          TEXT,
  paused_at       INTEGER NOT NULL,
  expires_at      INTEGER,                      -- NULL = indefinite
  status          TEXT    NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'cleared', 'revoked')),
                                                -- active | cleared | revoked
  cleared_at      INTEGER,                      -- Unix ms — set on admin soft-clear
  revoked_at      INTEGER                       -- Unix ms — set on admin revoke
);
CREATE TABLE reconciler_runs (
  id                        TEXT    PRIMARY KEY,       -- UUID v4
  run_date                  TEXT    NOT NULL UNIQUE,   -- calendar date e.g. '2026-04-09'
  started_at                INTEGER NOT NULL,          -- Unix ms
  completed_at              INTEGER,                   -- nullable (null = crashed)
  customers_processed       INTEGER NOT NULL DEFAULT 0,
  breakage_total_microcents INTEGER NOT NULL DEFAULT 0,
  drift_violations          INTEGER NOT NULL DEFAULT 0,
  lifo_restored_microcents  INTEGER NOT NULL DEFAULT 0  -- monitor for timing race explosion
);
CREATE TABLE request_logs (
  id              TEXT    PRIMARY KEY,          -- UUID v4
  key_id          TEXT    NOT NULL,             -- Unkey key_id
  user_id_hash    TEXT    NOT NULL,             -- HMAC-SHA256 pseudonym of user_id (migrations 0014/0019). GDPR Art 17.
  url_hash        TEXT    NOT NULL,             -- SHA-256(url + LOG_SALT)
  method          TEXT    NOT NULL,             -- HTTP method
  category        TEXT,                         -- agent-provided category (cat)
  outcome         TEXT    NOT NULL,             -- ALLOWED | BLOCKED | ERR_BLOCK | HONEYTOKEN
                                                -- | QUOTA_EXCEEDED | FORMAT_ERROR | DRY_RUN_BLOCKED
  risk_score      INTEGER NOT NULL DEFAULT 0,   -- 0–100
  credits_used    INTEGER NOT NULL DEFAULT 0,   -- microcents
  rationale       TEXT,                         -- PII-scrubbed sig rationale
                                                -- NULLed at raw_purge_at
  domain_hash     TEXT    NOT NULL DEFAULT '',  -- SHA-256(hostname + LOG_SALT)
                                                -- Enables weekly SQL domain aggregation
                                                -- without reversing the full url_hash
  caller_ip       TEXT,                         -- SHA-256(CF-Connecting-IP + LOG_SALT)
                                                -- Hashed fingerprint for IP-attribution
                                                -- forensics (sess_ip_mismatch, HONEYTOKEN)
  trace_id        TEXT,                         -- Operator-supplied correlation token (Finding #5)
                                                -- Links guard_net log entries to upstream agent
                                                -- planning logs. NOT hashed — opaque pass-through.
                                                -- Validated: /^[a-zA-Z0-9\-_:.]+$/, max 128 chars.
  sess_token_hash TEXT,                         -- PR 3 Shadow session detector
  product         TEXT    NOT NULL DEFAULT 'gateway',
                                                -- Product that generated this log entry
                                                -- (gateway | trace | box | state). Enables
                                                -- unified telemetry across future products.
  raw_purge_at    INTEGER NOT NULL,             -- Unix ms — null rationale after 30d (LOG_RAW_TTL_DAYS)
  retain_until    INTEGER NOT NULL,             -- Unix ms — delete row after 180d
  created_at      INTEGER NOT NULL
);
CREATE TABLE stripe_events (
  event_id        TEXT    PRIMARY KEY,          -- Stripe event.id  e.g. evt_xxx
  event_type      TEXT    NOT NULL,             -- e.g. checkout.session.completed
  user_id         TEXT    REFERENCES users(id),
  amount_cents    INTEGER,                      -- amount in smallest currency unit
  status          TEXT    NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'credited', 'failed')),
                                                -- pending | credited | failed
  processed_at    INTEGER NOT NULL
);
CREATE TABLE suggested_allows (
  prefix        TEXT    PRIMARY KEY,
  hit_count     INTEGER NOT NULL DEFAULT 0,
  distinct_keys INTEGER NOT NULL DEFAULT 0,
  sample_field  TEXT,
  sample_bits   REAL,
  last_seen     INTEGER NOT NULL,
  status        TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'dismissed')),
                                                -- pending | approved | dismissed
  created_at    INTEGER NOT NULL,
  reviewed_at   INTEGER,                        -- NULL until admin acts
  reviewed_by   TEXT                            -- admin session UUID or 'bearer'
);
CREATE TABLE suggested_bans (
  domain          TEXT    PRIMARY KEY,
  block_count     INTEGER NOT NULL DEFAULT 0,
  last_blocked    INTEGER NOT NULL,             -- Unix ms
  status          TEXT    NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'banned', 'dismissed')),
                                                -- pending | banned | dismissed
  created_at      INTEGER NOT NULL,
  reviewed_at     INTEGER,                      -- NULL until admin acts
  reviewed_by     TEXT                          -- admin session UUID or 'bearer'
);
CREATE TABLE system_config (
  key             TEXT    PRIMARY KEY,
  value           TEXT    NOT NULL,
  updated_by      TEXT,                         -- admin key_id or 'system'
  updated_at      INTEGER NOT NULL
);
CREATE TABLE users (
  id              TEXT    PRIMARY KEY,          -- Unkey customer_id
  stripe_id       TEXT    UNIQUE,               -- Stripe Customer ID
  status          TEXT    NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'paused', 'banned', 'scrubbed')),
                                                -- active | paused | banned | scrubbed
  tier            TEXT    NOT NULL DEFAULT 'free'
                          CHECK (tier IN ('free', 'pro')),
                                                -- free | pro (retained - removal deferred to cleanup phase)
  created_at      INTEGER NOT NULL,             -- Unix ms
  updated_at      INTEGER NOT NULL,
  -- migration 0009: GitHub identity for console sign-in (omitted from this baseline until 2026-12)
  github_id       INTEGER,
  github_login    TEXT
);
CREATE INDEX idx_allows_status ON suggested_allows(status);
CREATE INDEX idx_audit_action ON admin_audit_log(action_type, created_at);
CREATE INDEX idx_audit_created ON admin_audit_log(created_at);
CREATE INDEX idx_bans_status ON suggested_bans(status);
CREATE INDEX idx_console_keys_user ON console_keys(user_id, created_at);
CREATE INDEX idx_console_webhook_deliveries_webhook_id
  ON console_webhook_deliveries(webhook_id, delivered_at DESC);
CREATE INDEX idx_console_webhooks_user_id ON console_webhooks(user_id);
CREATE INDEX idx_idempotency_expires ON idempotency_keys(expires_at);
CREATE INDEX idx_ledger_created      ON credit_ledger(created_at);
CREATE INDEX idx_ledger_stripe_event ON credit_ledger(stripe_event_id);
CREATE INDEX idx_ledger_user         ON credit_ledger(user_id);
CREATE INDEX idx_ledger_user_created ON credit_ledger(user_id, created_at DESC);
CREATE INDEX idx_logs_domain  ON request_logs(domain_hash, outcome);
CREATE INDEX idx_logs_key_id  ON request_logs(key_id);
CREATE INDEX idx_logs_outcome ON request_logs(outcome, created_at);
CREATE INDEX idx_logs_purge   ON request_logs(raw_purge_at);
CREATE INDEX idx_logs_retain  ON request_logs(retain_until);
CREATE INDEX idx_logs_sess_hash ON request_logs(key_id, sess_token_hash, created_at);
CREATE INDEX idx_logs_user_id_hash ON request_logs(user_id_hash);
CREATE INDEX idx_purchases_expires ON credit_purchases(expires_at);
CREATE UNIQUE INDEX idx_purchases_pi ON credit_purchases(stripe_payment_intent_id);
CREATE UNIQUE INDEX idx_purchases_signup_bonus_per_user ON credit_purchases(user_id) WHERE source = 'signup_bonus';
CREATE INDEX idx_purchases_user    ON credit_purchases(user_id);
CREATE UNIQUE INDEX idx_users_github_id ON users(github_id);
CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_users_stripe ON users(stripe_id);
