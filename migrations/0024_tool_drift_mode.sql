-- Migration 0024: Add tool_drift_mode flag to key_flags for MCP tool schema drift detection.
-- Simple ADD COLUMN — no table rename needed (CHECK constraint added inline in SQLite 3.37+).
-- Default 'LOG' matches inbound_safety_mode pattern: LOG is non-blocking, BLOCK is opt-in.
-- Simpler than migration 0023 (rename/recreate) because this adds a new column, not modifying
-- an existing CHECK constraint.

ALTER TABLE key_flags
  ADD COLUMN tool_drift_mode TEXT NOT NULL DEFAULT 'LOG'
    CHECK (tool_drift_mode IN ('LOG', 'BLOCK'));
