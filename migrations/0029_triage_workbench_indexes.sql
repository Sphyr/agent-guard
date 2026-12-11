-- Composite indexes for the cross-key GET /v1/console/trace/sessions endpoint.
-- Index 1: base WHERE clause — filter by caller + time window, ORDER BY created_at.
-- Index 2: combined outcome filter — covers the common BLOCKED-synonym case.
-- Both are IF NOT EXISTS for idempotent apply on fresh or existing DBs.

CREATE INDEX IF NOT EXISTS idx_request_logs_user_created
  ON request_logs(user_id_hash, created_at);

CREATE INDEX IF NOT EXISTS idx_request_logs_user_outcome_created
  ON request_logs(user_id_hash, outcome, created_at);
