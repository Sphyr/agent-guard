-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0041: key_flags products_enabled default parity + index parity.
--
-- Commit 376b770a declared Trace a standard default product and changed
-- schema.sql's key_flags.products_enabled default from 'gateway' to
-- 'gateway,trace' — but no migration shipped, so production kept the old
-- 'gateway' default. Consequence: any key_flags row created as a SIDE EFFECT
-- of a partial upsert (setKeyDryRun, setKeyResponseLimit, spend/hourly limit
-- writes — none of which set products_enabled) silently disabled Trace for
-- that key in production while tests (built from schema.sql) had it enabled.
--
-- SQLite cannot ALTER a column default, so the table is rebuilt. Column
-- order intentionally matches schema.sql (this rebuild resets the stored
-- DDL text, restoring check:schema parity for this table).
--
-- Also:
--   * Repairs rows that picked up the accidental 'gateway' default. This
--     repair is correct ONLY for databases built from migrations (where the
--     default really was 'gateway' until this file runs).
--   * Creates idx_allows_status, present in schema.sql since the initial
--     release but never shipped in a migration.
--
-- PROD NOTE (2026-06-11): production was bootstrapped from schema.sql, not
-- the migration baseline — its key_flags table ALREADY had the
-- 'gateway,trace' default, and its one 'gateway'-valued row was therefore an
-- explicit write (possibly a deliberate Trace disable predating the console
-- audit log). Production got ONLY the CREATE INDEX statement from this file;
-- the rebuild is a no-op there and the UPDATE must not run against prod.

CREATE TABLE key_flags_new (
  key_id               TEXT    PRIMARY KEY,
  dry_run              INTEGER NOT NULL DEFAULT 0,
  spend_limit_credits  INTEGER,
  spend_used_credits   INTEGER NOT NULL DEFAULT 0,
  hourly_limit_credits INTEGER,
  hourly_used_credits  INTEGER NOT NULL DEFAULT 0,
  current_hour_bucket  INTEGER NOT NULL DEFAULT 0,
  inbound_safety_mode  TEXT    NOT NULL DEFAULT 'BLOCK',
  tool_drift_mode      TEXT    NOT NULL DEFAULT 'LOG',
  max_response_bytes   INTEGER,
  products_enabled     TEXT    NOT NULL DEFAULT 'gateway,trace',
  entropy_allow_rules  TEXT,
  entropy_builtin_rules_enabled INTEGER NOT NULL DEFAULT 1,
  updated_at           INTEGER NOT NULL,
  updated_by           TEXT    NOT NULL DEFAULT 'system',
  CHECK (inbound_safety_mode IN ('REPORT', 'BLOCK', 'QUARANTINE')),
  CHECK (tool_drift_mode IN ('LOG', 'BLOCK')),
  CHECK (max_response_bytes IS NULL OR (max_response_bytes >= 4096 AND max_response_bytes <= 524288))
);

INSERT INTO key_flags_new (
  key_id, dry_run, spend_limit_credits, spend_used_credits,
  hourly_limit_credits, hourly_used_credits, current_hour_bucket,
  inbound_safety_mode, tool_drift_mode, max_response_bytes,
  products_enabled, entropy_allow_rules, entropy_builtin_rules_enabled,
  updated_at, updated_by
)
SELECT
  key_id, dry_run, spend_limit_credits, spend_used_credits,
  hourly_limit_credits, hourly_used_credits, current_hour_bucket,
  inbound_safety_mode, tool_drift_mode, max_response_bytes,
  products_enabled, entropy_allow_rules, entropy_builtin_rules_enabled,
  updated_at, updated_by
FROM key_flags;

DROP TABLE key_flags;

ALTER TABLE key_flags_new RENAME TO key_flags;

-- Repair rows that inherited the accidental 'gateway'-only default.
UPDATE key_flags SET products_enabled = 'gateway,trace' WHERE products_enabled = 'gateway';

CREATE INDEX IF NOT EXISTS idx_allows_status ON suggested_allows(status);
