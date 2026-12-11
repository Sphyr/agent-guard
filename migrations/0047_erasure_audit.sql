-- License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
-- Copyright (c) 2026 Sphyr

-- Migration 0047: Proof-of-erasure receipt table (security-matrix B3-1 / W-G10).
--
-- Erasure paths (scrubUser, runWeeklyHardening) delete data — including from
-- admin_audit_log / console_audit_log themselves — with no durable record that a
-- purge ran. erasure_audit is an append-only, NEVER-PURGED receipt: every GDPR
-- scrub and every weekly retention purge writes one row so a deletion is provable.
--
-- INVARIANT: this table must NOT appear in any retention/purge DELETE — it is the
-- record that survives them.
--
-- Privacy: user_id_hash / ip_hash are salted (never raw identity); actor is a role
-- label ('admin_mcp' | 'cron'), never a raw admin key. No prev_hash chain — the
-- load-bearing property is never-purged + no UPDATE/DELETE in code (D-1).
--
-- D1 NOTE: no BEGIN/COMMIT or PRAGMA — `wrangler d1 execute --file` applies the
-- batch atomically (per migration 0046).

CREATE TABLE IF NOT EXISTS erasure_audit (
  id            TEXT    PRIMARY KEY,
  user_id_hash  TEXT,
  trigger_type  TEXT    NOT NULL
                        CHECK (trigger_type IN ('gdpr_erasure', 'retention_purge')),
  rows_affected INTEGER NOT NULL,
  payload       TEXT    NOT NULL DEFAULT '{}',
  actor         TEXT,
  ip_hash       TEXT,
  created_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_created ON erasure_audit(created_at);
CREATE INDEX IF NOT EXISTS idx_erasure_user_created ON erasure_audit(user_id_hash, created_at);
