-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0035: Add agent_id column to request_logs.
--
-- record the per-agent identifier alongside each
-- request so operators can slice Trace queries by agent process.
--
-- The column is nullable — historical rows get NULL (acceptable per plan). New rows
-- written by gateway pipeline will carry the agent_id from the
-- session established at audit_sess handshake time. Column populated end-to-end
-- starting in (writeLog call sites updated).
--
-- agent_id : random UUID per SDK process; non-persistent (resets on restart).
--            Scopes per-agent session index: key_sess:{key_id}:{agent_id}.
--            NULL on historical rows; non-NULL on rows written by updated emitters.
--
-- D1 DDL restrictions: no transactions; each statement is auto-committed.

ALTER TABLE request_logs ADD COLUMN agent_id TEXT;
