-- Migration 0010: Audit log hardening — IP capture and tamper-evidence hash chain
-- Adds IP capture and tamper-evidence hash chain to admin_audit_log.
-- Both columns default to NULL for existing rows (no backfill needed pre-launch).
ALTER TABLE admin_audit_log ADD COLUMN ip TEXT;
ALTER TABLE admin_audit_log ADD COLUMN prev_hash TEXT;
