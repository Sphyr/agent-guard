-- Migration 0020: Add CHECK constraint and update DEFAULT for console_keys.hmac_secret.
--
-- Valid states for hmac_secret:
--   ''           — legacy key (no per-key HMAC secret assigned)
--   'enc:...'    — AES-GCM encrypted secret (current format)
--   64+ hex chars — old unencrypted secret (migration window)
--
-- DEFAULT changes from '' to the 64-zero sentinel so new rows without an
-- explicit hmac_secret get a fail-safe value (HMAC always fails) rather
-- than silently accepting any signature.
--
-- D1 does not support ALTER TABLE ADD CONSTRAINT — full table rebuild required.

ALTER TABLE console_keys RENAME TO console_keys_old;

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

INSERT INTO console_keys SELECT * FROM console_keys_old;
DROP TABLE console_keys_old;

CREATE INDEX IF NOT EXISTS idx_console_keys_user ON console_keys(user_id, created_at);
