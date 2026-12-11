-- Migration 0051: key lineage (child keys) and a named owner on key_flags
--
-- parent_key_id: the key this key was issued under. NULL = a root key (the
--   pre-0051 behaviour for every existing key). Set once, through the admin route
--   admin_set_key_lineage, which refuses a child whose destination allowlist is
--   wider than any ancestor's. The gateway walks the chain (at most 8 ancestors)
--   at session start and in the pause check: a paused or revoked ancestor refuses
--   every descendant, and a child's allowlist is cut to what every ancestor still
--   allows, so narrowing a parent narrows each descendant on its next session.
-- card_fingerprint: opaque identifier ("sha256:...") of the card the key was issued
--   from. Computed outside the gateway; the gateway only copies it into records.
-- owner: free-text label of the person or team responsible for the key. Copied into
--   every signed record. A key with no owner of its own takes its nearest
--   ancestor's.
--
-- No foreign key and no index: SQLite cannot add a REFERENCES constraint through
-- ALTER, the chain is walked by primary-key lookups, and a dangling parent is
-- treated as a refusal by the gateway (fail closed).

ALTER TABLE key_flags ADD COLUMN parent_key_id TEXT;
ALTER TABLE key_flags ADD COLUMN card_fingerprint TEXT;
ALTER TABLE key_flags ADD COLUMN owner TEXT;
