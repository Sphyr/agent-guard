-- Migration 0040: trace destination visibility columns on request_logs + privacy_mode on users
--
-- adds plaintext destination host and path to request_logs so the key
-- owner can see where their agent sent requests (Cloudflare Gateway model — visibility
-- default, redaction optional). Adds an account-level privacy_mode flag on users so
-- operators who prefer hash-everything behaviour can opt back into it.
--
-- DESTINATION COLUMNS (dest_host, dest_path):
--   PII-adjacent — these ARE subject to the existing 30-day raw_purge_at purge window,
--   just like rationale and other raw fields. This is in deliberate contrast to the
--   migration 0039 entropy columns (entropy_param / entropy_field / entropy_bits), which
--   are structural identifiers exempt from the purge.
--
--   Written NULL on pre-0040 rows (no backfill).
--   Written NULL when privacy_mode = 1 for the account.
--   Written NULL after raw_purge_at has elapsed (purge job runs on the existing schedule).
--   Never exposed to admin forensics endpoints.
--
-- PRIVACY MODE (privacy_mode on users):
--   Defaults OFF (0) for all accounts. A value of 1 instructs the write path
--   to store NULL in dest_host / dest_path on every new row, and triggers an immediate
--   retroactive scrub of already-stored rows.
--   NO backfill: pre-0040 rows already have NULL dest columns; the default is correct.
--
-- SUPERSESSION NOTE:
--   This migration supersedes the HASH-BLIND (permanent) convention established in
--   migration 0038 for these specific columns. Migration 0038 defined domain_hash as
--   a salted hash of the hostname because no cleartext destination should ever be stored.
--   For dest_host / dest_path that invariant is intentionally relaxed: destination
--   visibility is scoped to the key owner only and is NEVER exposed to admin surfaces
--   The privacy_mode toggle gives each account the ability to revert to
--   the hash-blind posture unilaterally.

ALTER TABLE request_logs ADD COLUMN dest_host TEXT;
ALTER TABLE request_logs ADD COLUMN dest_path TEXT;
ALTER TABLE users ADD COLUMN privacy_mode INTEGER NOT NULL DEFAULT 0 CHECK (privacy_mode IN (0, 1));
