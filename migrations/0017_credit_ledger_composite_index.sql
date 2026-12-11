-- M-11: Add composite index on credit_ledger(user_id, created_at DESC).
-- The existing idx_ledger_user is retained for backwards compat.
-- The composite index serves activity feed queries that filter by user_id
-- and sort by created_at without a secondary sort step.
--
-- Apply with:
--   wrangler d1 execute agent_guard_db --file=migrations/0017_credit_ledger_composite_index.sql --remote
CREATE INDEX IF NOT EXISTS idx_ledger_user_created
  ON credit_ledger(user_id, created_at DESC);
