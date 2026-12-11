-- Migration 0004: Index on request_logs(created_at) for chart query performance
-- Apply with: wrangler d1 execute agent_guard_db --file=migrations/0004_request_logs_created_at_index.sql --remote
CREATE INDEX IF NOT EXISTS idx_logs_created_at ON request_logs(created_at);
