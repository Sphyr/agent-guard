-- Local UAT seed data. Run with:
--   npx wrangler d1 execute agent_guard_db --file=./scripts/seed-local.sql -c wrangler.admin.toml

-- ─── Users ────────────────────────────────────────────────────────────────────
INSERT OR IGNORE INTO users (id, stripe_id, status, tier, created_at, updated_at) VALUES
  ('cus_alpha001', 'cus_stripe_alpha', 'active', 'pro',  unixepoch('now', '-30 days') * 1000, unixepoch('now') * 1000),
  ('cus_beta002',  'cus_stripe_beta',  'active', 'free', unixepoch('now', '-14 days') * 1000, unixepoch('now') * 1000),
  ('cus_gamma003', 'cus_stripe_gamma', 'paused', 'pro',  unixepoch('now', '-60 days') * 1000, unixepoch('now') * 1000);

-- ─── Credit balances ──────────────────────────────────────────────────────────
INSERT OR IGNORE INTO credit_balances (user_id, balance, updated_at) VALUES
  ('cus_alpha001', 12500000,  unixepoch('now') * 1000),   -- 12.5 credits
  ('cus_beta002',  250000,    unixepoch('now') * 1000),   -- 0.25 credits (low)
  ('cus_gamma003', 50000000,  unixepoch('now') * 1000);   -- 50 credits

-- ─── Credit ledger ────────────────────────────────────────────────────────────
INSERT OR IGNORE INTO credit_ledger (id, user_id, delta, balance_after, reason, created_at) VALUES
  ('led_001', 'cus_alpha001', 50000000,  50000000,  'stripe_topup',       unixepoch('now', '-28 days') * 1000),
  ('led_002', 'cus_alpha001', -37500000, 12500000,  'gateway_request',    unixepoch('now', '-1 days')  * 1000),
  ('led_003', 'cus_beta002',  1000000,   1000000,   'stripe_topup',       unixepoch('now', '-13 days') * 1000),
  ('led_004', 'cus_beta002',  -750000,   250000,    'gateway_request',    unixepoch('now', '-2 hours') * 1000),
  ('led_005', 'cus_gamma003', 50000000,  50000000,  'admin_grant',        unixepoch('now', '-55 days') * 1000);

-- ─── Key flags ────────────────────────────────────────────────────────────────
INSERT OR IGNORE INTO key_flags (key_id, dry_run, spend_limit_credits, inbound_safety_mode) VALUES
  ('key_alpha_main',   0, 10000000,  'BLOCK'),
  ('key_alpha_test',   1, NULL,      'REPORT'),   -- dry run, uncapped (triggers warning)
  ('key_beta_main',    0, 500000,    'BLOCK'),
  ('key_gamma_prod',   0, 20000000,  'BLOCK');

-- ─── Paused keys ──────────────────────────────────────────────────────────────
INSERT OR IGNORE INTO paused_keys (key_id, user_id, paused_by, reason, paused_at, status) VALUES
  ('key_gamma_prod', 'cus_gamma003', 'caa9a34a9d7e612a087fc9aa24046aa4e838563a84761b3d9507eef64022ab9a',
   'entropy_auto_pause', unixepoch('now', '-3 hours') * 1000, 'active');

-- ─── Compromised keys ─────────────────────────────────────────────────────────
INSERT OR IGNORE INTO compromised_keys (key_id, user_id, trigger_url_hash, detected_at, status) VALUES
  ('key_leaked_001', 'cus_alpha001',
   'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f600',
   unixepoch('now', '-6 hours') * 1000, 'flagged');

-- ─── Request logs (mixed outcomes) ────────────────────────────────────────────
INSERT OR IGNORE INTO request_logs
  (id, key_id, user_id, url_hash, method, category, outcome, risk_score, credits_used, rationale, domain_hash, created_at, raw_purge_at, sess_token_hash)
VALUES
  ('req_001', 'key_alpha_main', 'cus_alpha001', 'aabbcc0001', 'POST', 'llm',     'ALLOWED',         5,  250, NULL,                          'ddee0001', unixepoch('now', '-2 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_001'),
  ('req_002', 'key_alpha_main', 'cus_alpha001', 'aabbcc0002', 'POST', 'llm',     'ALLOWED',         8,  250, NULL,                          'ddee0001', unixepoch('now', '-2 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_001'),
  ('req_003', 'key_alpha_main', 'cus_alpha001', 'aabbcc0003', 'POST', 'llm',     'BLOCKED',        72,    0, 'entropy: high-entropy token', 'ddee0002', unixepoch('now', '-1 hour')   * 1000, unixepoch('now', '+150 days') * 1000, 'sess_002'),
  ('req_004', 'key_alpha_test', 'cus_alpha001', 'aabbcc0004', 'POST', 'tool',    'DRY_RUN_BLOCKED', 65,  0, 'header null byte detected',   'ddee0003', unixepoch('now', '-45 mins')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_003'),
  ('req_005', 'key_beta_main',  'cus_beta002',  'aabbcc0005', 'GET',  'search',  'ALLOWED',         3,  100, NULL,                          'ddee0004', unixepoch('now', '-3 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_004'),
  ('req_006', 'key_beta_main',  'cus_beta002',  'aabbcc0006', 'POST', 'llm',     'QUOTA_EXCEEDED',  0,    0, 'balance below minimum',       'ddee0001', unixepoch('now', '-30 mins')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_005'),
  ('req_007', 'key_gamma_prod', 'cus_gamma003', 'aabbcc0007', 'POST', 'llm',     'ALLOWED',         4,  500, NULL,                          'ddee0005', unixepoch('now', '-5 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_006'),
  ('req_008', 'key_gamma_prod', 'cus_gamma003', 'aabbcc0008', 'POST', 'llm',     'ERR_BLOCK',      88,    0, 'SSRF: private IP resolved',   'ddee0006', unixepoch('now', '-4 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_006'),
  ('req_009', 'key_leaked_001', 'cus_alpha001', 'aabbcc0009', 'POST', 'llm',     'HONEYTOKEN',     100,   0, 'honeytoken domain triggered', 'ddee0007', unixepoch('now', '-6 hours')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_007'),
  ('req_010', 'key_alpha_main', 'cus_alpha001', 'aabbcc0010', 'POST', 'browser', 'ALLOWED',         6,  250, NULL,                          'ddee0001', unixepoch('now', '-10 mins')  * 1000, unixepoch('now', '+150 days') * 1000, 'sess_008');

-- ─── Suggested bans ───────────────────────────────────────────────────────────
INSERT OR IGNORE INTO suggested_bans (domain, block_count, last_blocked, status, created_at) VALUES
  ('malicious-llm-proxy.io',  42, unixepoch('now', '-1 hour')   * 1000, 'pending',  unixepoch('now', '-2 days') * 1000),
  ('exfil-endpoint.xyz',      17, unixepoch('now', '-3 hours')  * 1000, 'pending',  unixepoch('now', '-1 day')  * 1000),
  ('safe-but-noisy.com',       5, unixepoch('now', '-12 hours') * 1000, 'dismissed', unixepoch('now', '-3 days') * 1000);

-- ─── Admin audit log ──────────────────────────────────────────────────────────
INSERT OR IGNORE INTO admin_audit_log (id, action_type, target_id, actor, payload, created_at) VALUES
  ('aud_001', 'key_paused',   'key_gamma_prod', 'system',  '{"reason":"entropy_auto_pause"}', unixepoch('now', '-3 hours') * 1000),
  ('aud_002', 'key_flagged',  'key_leaked_001', 'system',  '{"reason":"honeytoken"}',         unixepoch('now', '-6 hours') * 1000),
  ('aud_003', 'config_updated','honeytoken_domain','admin', '{"value":"local-dev-decoy.invalid"}', unixepoch('now', '-1 day') * 1000);
