-- Migration 0052: registered secrets (values a key must never send out)
--
-- An operator registers an exact value (an API key, a password, a private key)
-- for a key. The gateway refuses any outbound request of that key, or of any key
-- issued under it (migration 0051), that carries the value in its URL, headers,
-- body or trace id, as it is or hex, base64 or percent encoded. Exact match: it
-- never fires on a value nobody registered.
--
-- The value itself is NOT stored. match_data holds, per encoded form of the value,
-- a keyed and salted HMAC tag, a keyed 30-bit rolling hash of its first 12
-- characters (the search anchor) and its length. The key is derived from LOG_SALT.
-- See lib/registered-secrets.ts.
--
-- id:         "rs_" and 20 random lower-case letters.
-- key_id:     the key the value is registered on. Its descendants inherit it.
-- label:      operator text naming the value. Refused if it contains the value.
-- match_data: JSON, written and read only by lib/registered-secrets.ts. A row
--             that cannot be read refuses the session (fail closed).
--
-- Snapshotted into the KV session at audit_sess with the ancestors' rows, so the
-- gateway reads it with no per-request I/O. At most 16 rows per key (enforced by
-- the admin route). No foreign key: SQLite cannot add one to a live table and
-- console_keys rows are revoked, not deleted.

CREATE TABLE IF NOT EXISTS registered_secrets (
  id          TEXT    PRIMARY KEY,
  key_id      TEXT    NOT NULL,
  label       TEXT    NOT NULL,
  match_data  TEXT    NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_registered_secrets_key ON registered_secrets(key_id);
