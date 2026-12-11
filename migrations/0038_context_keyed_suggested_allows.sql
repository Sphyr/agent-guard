-- Migration 0038: context-keyed entropy suggestions + richer ban clustering metadata
--
-- Piece 5 of the entropy allow-rules work: the auto-learn loop is re-keyed from
-- value-prefix (the random token, different every request) to stable context
-- (domain_hash, field, param name) — the same shape operator allow rules use.
--
-- suggested_allows is REBUILT (not migrated): existing rows are value-prefix
-- suggestions from the deprecated pipeline. They are advisory-only, auto-expire
-- after 30 days, and are exactly what this migration obsoletes — dropping them
-- is the correct behavior, not data loss.
--
-- HASH-BLIND (permanent): domain_hash is saltedHash(hostname); no cleartext
-- URLs/hostnames are ever stored. The operator recognizes the destination from
-- the param name + their own traffic and authors the actual per-key rule
-- themselves (suggestions never auto-create rules).
--
-- suggested_bans gains the same clustering metadata (distinct keys, risk-score
-- average, first seen) so high-risk and low-risk destination clustering surface
-- comparable evidence to the admin.

DROP TABLE IF EXISTS suggested_allows;
CREATE TABLE suggested_allows (
  domain_hash   TEXT    NOT NULL CHECK(length(domain_hash) = 64),
                                                -- saltedHash(hostname) — 64-char hex only
  field         TEXT    NOT NULL DEFAULT 'query',
                                                -- request field class (query-only today)
  param_name    TEXT    NOT NULL,               -- the param whose value tripped the gate
  hit_count     INTEGER NOT NULL DEFAULT 0,
  distinct_keys INTEGER NOT NULL DEFAULT 0,
  block_rate    REAL,                           -- entropy blocks / all requests to this domain (7d window)
  risk_avg      REAL,                           -- AVG(risk_score) over the cluster
  sample_bits   REAL,                           -- entropy bits from one sample hit
  first_seen    INTEGER,                        -- Unix ms
  last_seen     INTEGER NOT NULL,               -- Unix ms
  status        TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'dismissed')),
  created_at    INTEGER NOT NULL,
  reviewed_at   INTEGER,                        -- NULL until admin acts
  reviewed_by   TEXT,                           -- admin session UUID or 'bearer'
  PRIMARY KEY (domain_hash, field, param_name)
);

ALTER TABLE suggested_bans ADD COLUMN distinct_keys INTEGER;
ALTER TABLE suggested_bans ADD COLUMN risk_avg REAL;
ALTER TABLE suggested_bans ADD COLUMN first_seen INTEGER;
