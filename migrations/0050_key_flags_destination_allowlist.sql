-- Migration 0050: per-key destination allowlist on key_flags
--
-- Adds the default-deny egress control: when destination_allowlist is set, the
-- gateway forwards a request only if its hostname matches an entry. Like every
-- other knob on key_flags it is per-key and least-privilege: an allowlist on one
-- key never widens or narrows another.
--
-- destination_allowlist: JSON array of canonical host patterns. Each entry is an
--   exact hostname ("api.example.com") or a subdomain wildcard ("*.example.com",
--   which matches any subdomain on a label boundary but NOT the apex).
--   NULL = no allowlist (every public destination allowed, the pre-0050 behavior).
--   '[]' = allowlist on with no entries (every destination denied).
--   Validated and canonicalized by lib/destination-allowlist.ts before storage.
-- destination_allowlist_mode: ENFORCE (default) blocks off-list destinations;
--   MONITOR records what would be blocked and lets the request through, for
--   building a list from real traffic before turning enforcement on.
--
-- Both are snapshotted into the KV session at audit_sess (like dry_run /
-- entropy_allow_rules) so the gateway reads them with zero added per-request I/O.
-- No CHECK constraint: SQLite cannot add a table CHECK via ALTER, and a table
-- rebuild is not worth it for a two-value column. The mode is validated by
-- updateKeyFlags and the console route, and the gateway treats any value other
-- than MONITOR as ENFORCE (fail closed).

ALTER TABLE key_flags ADD COLUMN destination_allowlist TEXT;
ALTER TABLE key_flags ADD COLUMN destination_allowlist_mode TEXT NOT NULL DEFAULT 'ENFORCE';
