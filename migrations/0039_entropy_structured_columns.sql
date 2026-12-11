-- Migration 0039: structured entropy-learning columns on request_logs
--
-- Piece 7 (post-Wave-4 review remediation): the weekly hardening job's entropy
-- false-positive learning loop previously encoded its cluster key (param name,
-- field, bits) into the human-readable `rationale` string and regex-parsed it
-- back. That implicit contract corrupted param names containing spaces, dropped
-- events whose URL-encoded name was sliced mid-%XX escape, and forced a full
-- materialization of every BLOCKED row into Worker memory.
--
-- These three nullable columns are the structured machine channel. They are
-- populated only on entropy blocks (phase 07 / phase 12 dry-run path) and are
-- NULL on every other row. entropy_param is a query-param NAME (structural, not
-- a destination, not PII); entropy_field is a request-field class; entropy_bits
-- is a number. None are PII, so they are exempt from the 30-day rationale purge.
--
-- No backfill: pre-0039 rows keep NULL. The learning window is 7 days, so
-- suggestions fully repopulate within a week of deploy; the feature is
-- advisory-only (suggestions auto-expire at 30 days and never auto-create rules).

ALTER TABLE request_logs ADD COLUMN entropy_param TEXT;
ALTER TABLE request_logs ADD COLUMN entropy_field TEXT;
ALTER TABLE request_logs ADD COLUMN entropy_bits REAL;
