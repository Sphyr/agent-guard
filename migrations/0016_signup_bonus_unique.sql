-- Migration 0016: partial UNIQUE index on credit_purchases for signup_bonus rows.
-- Apply with: wrangler d1 execute agent_guard_db --file=migrations/0016_signup_bonus_unique.sql --remote
--
-- Closes AUTHZ-VULN-01 (Shannon Lane B): concurrent POST /v1/console/keys requests
-- could race past the application-layer TOCTOU guard in mintConsoleKey() and each
-- insert a 'signup_bonus' credit_purchases row. This index makes the DB the
-- authoritative atomic guard — only one signup_bonus row per user can ever exist.
--
-- A partial index (WHERE source = 'signup_bonus') is used so the constraint only
-- applies to bonus rows; stripe_topup and admin_grant rows are unaffected.
--
-- Safe to apply with traffic: CREATE UNIQUE INDEX on an existing table in SQLite/D1
-- acquires a brief write lock but does not require downtime. The index creation will
-- fail if duplicate signup_bonus rows already exist for any user — check first:
--   wrangler d1 execute agent_guard_db \
--     --command "SELECT user_id, COUNT(*) FROM credit_purchases WHERE source = 'signup_bonus' GROUP BY user_id HAVING COUNT(*) > 1;" \
--     --remote

CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_signup_bonus_per_user
  ON credit_purchases(user_id) WHERE source = 'signup_bonus';
