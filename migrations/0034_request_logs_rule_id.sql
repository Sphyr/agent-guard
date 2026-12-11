-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0034: Add rule_id column to request_logs.
--
-- store a stable gateway rule identifier on request_logs rows
-- so operators can surface which rule fired for each block event in the Trace UI.
--
-- The column is nullable — historical rows remain NULL. The gateway pipeline
-- populates rule_id at write time for new rows only. Backfilling rule_id on
-- historical rows is out of scope.
--
-- rule_id : stable string identifier for the rule that triggered the block
--           (e.g., 'domain_banned', 'entropy_violation', 'honeytoken_triggered').
--           NULL on historical rows; non-NULL on rows written by updated emitters.
--
-- D1 DDL restrictions: no transactions; each statement is auto-committed.

ALTER TABLE request_logs ADD COLUMN rule_id TEXT;
CREATE INDEX IF NOT EXISTS idx_logs_rule_id ON request_logs(key_id, rule_id, created_at);
