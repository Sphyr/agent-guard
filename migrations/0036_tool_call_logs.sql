-- Migration 0036: tool_call_logs — server-side ingest for sphyr-guard tool-call
-- audit events (closes / audit finding C-1, 2026-06-09 REVIEW.md).
--
-- The sphyr-guard SDK has POSTed HMAC-signed tool-call audit events to
-- /v1/tool-log since; this table is the persistence layer the
-- accepted risk deferred to "a future api-worker phase".
--
-- Dedicated table (NOT request_logs) so tool-call telemetry cannot inflate
-- request analytics, billing aggregations, or threat triage counts.
-- user_id_hash / sess_token_hash use the same saltedHash domains as
-- request_logs, so Trace can correlate across both tables.

CREATE TABLE IF NOT EXISTS tool_call_logs (
  id              TEXT    PRIMARY KEY,          -- UUID v4 (server-generated)
  key_id          TEXT    NOT NULL,             -- console_keys.key_id from the session
  user_id_hash    TEXT    NOT NULL,             -- saltedHash(user_id, LOG_SALT, 'user_id') — GDPR pseudonym
  agent_id        TEXT,                         -- per-agent UUID from the session (NULL on legacy sessions)
  event           TEXT    NOT NULL
    CHECK (event IN ('call', 'result', 'tool_poisoning_detected', 'tool_arg_entropy_detected')),
  tool_name       TEXT    NOT NULL,             -- serverName__toolName format, max 256 (AR-124-02 cap)
  server_name     TEXT    NOT NULL,             -- downstream MCP server name, max 256
  payload_hash    TEXT,                         -- args_hash (call) / result_hash (result) — NULL on security events
  detail          TEXT,                         -- JSON detail for security events ({patterns,mode} / {field,entropy,mode})
  mode            TEXT
    CHECK (mode IN ('BLOCK', 'LOG') OR mode IS NULL),
  trace_id        TEXT    NOT NULL,             -- client-generated UUID per event (replay dedupe key)
  sess_token_hash TEXT,                         -- saltedHash(sess_token, LOG_SALT, 'sess_token') — joins request_logs
  client_ts       INTEGER NOT NULL,             -- client-reported unix seconds (±300s validated)
  created_at      INTEGER NOT NULL,             -- server receive time, unix ms
  retain_until    INTEGER NOT NULL              -- unix ms — purged by the hardening cron after LOG_RETAIN_DAYS
);

-- Replay dedupe: an identical (key, trace_id, event) replay is INSERT OR IGNOREd.
-- Scoped per key so one tenant cannot pre-claim another tenant's trace_ids.
CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_logs_key_trace_event
  ON tool_call_logs(key_id, trace_id, event);
CREATE INDEX IF NOT EXISTS idx_tool_logs_key_created ON tool_call_logs(key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_logs_retain ON tool_call_logs(retain_until);
