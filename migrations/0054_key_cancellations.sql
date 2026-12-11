-- Migration 0054: signed cancellation records (proof of cancellation)
--
-- When a key is paused or revoked (emergency_stop, console revoke, honeytoken,
-- the auto-pauses of phases 03 and 07, the circuit breaker, the shadow-session
-- cron), the gateway signs one cancellation record: the key, the keys issued
-- under it at that moment (key lineage, migration 0051), the time, the action
-- and which path did it. Same Ed25519 key and canonical form as action records
-- (lib/records.ts). See lib/cancellation.ts.
--
-- key_cancellations: every cancellation ever issued; never updated or deleted
--   by the gateway (a resume does not remove it).
--   cancellation_id: "sha256:" + hex SHA-256 of the canonical payload, so the id
--     is also the hash of what was signed.
--   payload: the canonical JSON that was signed (lib/records.ts canonical form).
--   sig: Ed25519 signature over payload, base64url.
--   No secret, session token, URL or free-text reason is stored (F-18).
-- paused_keys.cancellation_id: the cancellation of the current pause. Later
--   refusals of the key, and of every key issued under it, carry this id in
--   their signed record. NULL for pauses made before this migration, or when
--   no record could be signed (no signing key); the pause itself never depends
--   on it.

CREATE TABLE IF NOT EXISTS key_cancellations (
  cancellation_id TEXT    PRIMARY KEY,
  key_id          TEXT    NOT NULL,
  action          TEXT    NOT NULL CHECK (action IN ('pause', 'revoke')),
  payload         TEXT    NOT NULL,
  sig             TEXT    NOT NULL,
  created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_key_cancellations_key ON key_cancellations(key_id, created_at);

ALTER TABLE paused_keys ADD COLUMN cancellation_id TEXT;
