-- Migration 0053: tool_call_logs accepts the 'tool_not_allowed' event
--
-- sphyr-guard tool grants (SPHYR_ALLOWED_TOOLS): a tools/call for a tool that is not on the
-- operator's allowed list is refused by the guard before it reaches any downstream server, and
-- the guard posts a signed 'tool_not_allowed' security event here (same wire shape as
-- tool_poisoning_detected / tool_arg_entropy_detected: HMAC over detail_hash). The event CHECK
-- on tool_call_logs lists the allowed values, and SQLite cannot alter a CHECK, so the table is
-- rebuilt with the new value. Rows, columns and indexes are unchanged.
--
-- Deploy order: apply this migration BEFORE deploying the API Worker that accepts the event
-- (an earlier Worker would hit the old CHECK and return 500). A guard that posts the event to a
-- Worker that does not know it yet gets a 400 and prints a stderr warning; the refusal itself
-- never depends on the audit post.

CREATE TABLE tool_call_logs_new (
  id              TEXT    PRIMARY KEY,          -- UUID v4 (server-generated)
  key_id          TEXT    NOT NULL,             -- console_keys.key_id from the session
  user_id_hash    TEXT    NOT NULL,             -- saltedHash(user_id, LOG_SALT, 'user_id') — GDPR pseudonym
  agent_id        TEXT,                         -- per-agent UUID from the session (NULL on legacy sessions)
  event           TEXT    NOT NULL
    CHECK (event IN ('call', 'result', 'tool_poisoning_detected', 'tool_arg_entropy_detected', 'tool_not_allowed')),
  tool_name       TEXT    NOT NULL,             -- serverName__toolName format, max 256 (AR-124-02 cap)
  server_name     TEXT    NOT NULL,             -- downstream MCP server name, max 256
  payload_hash    TEXT,                         -- args_hash (call) / result_hash (result) — NULL on security events
  detail          TEXT,                         -- JSON detail for security events ({patterns,mode} / {field,entropy,mode} / {reason,allowlist_hash,mode})
  mode            TEXT
    CHECK (mode IN ('BLOCK', 'LOG') OR mode IS NULL),
  trace_id        TEXT    NOT NULL,             -- client-generated UUID per event (replay dedupe key)
  sess_token_hash TEXT,                         -- saltedHash(sess_token, LOG_SALT, 'sess_token') — joins request_logs
  client_ts       INTEGER NOT NULL,             -- client-reported unix seconds (±300s validated)
  created_at      INTEGER NOT NULL,             -- server receive time, unix ms
  retain_until    INTEGER NOT NULL              -- unix ms — purged by the hardening cron after LOG_RETAIN_DAYS
);

INSERT INTO tool_call_logs_new
  (id, key_id, user_id_hash, agent_id, event, tool_name, server_name, payload_hash, detail, mode,
   trace_id, sess_token_hash, client_ts, created_at, retain_until)
SELECT
   id, key_id, user_id_hash, agent_id, event, tool_name, server_name, payload_hash, detail, mode,
   trace_id, sess_token_hash, client_ts, created_at, retain_until
FROM tool_call_logs;

DROP TABLE tool_call_logs;
ALTER TABLE tool_call_logs_new RENAME TO tool_call_logs;

CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_logs_key_trace_event
  ON tool_call_logs(key_id, trace_id, event);
CREATE INDEX IF NOT EXISTS idx_tool_logs_key_created ON tool_call_logs(key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_logs_retain ON tool_call_logs(retain_until);
