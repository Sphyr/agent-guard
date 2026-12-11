-- Add GitHub display name and primary email for Stripe receipt personalization.
-- Columns are nullable: existing users get NULL until they next sign in.
ALTER TABLE users ADD COLUMN github_name TEXT;
ALTER TABLE users ADD COLUMN github_email TEXT;
