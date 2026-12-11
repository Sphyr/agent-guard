-- Migration 0045: Add auto_topup_consecutive_failures to credit_balances
-- R8: consecutive failure counter for auto-disable after 3 failures.
-- SQLite ADD COLUMN with a constant DEFAULT is valid (no table-rebuild required).

ALTER TABLE credit_balances
  ADD COLUMN auto_topup_consecutive_failures INTEGER NOT NULL DEFAULT 0;
