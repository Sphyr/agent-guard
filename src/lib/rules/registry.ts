// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { SphyrError } from '../server-error';

// ─── Rule Registry ────────────────────────────────────────────────────────────
// Single source of truth for gateway rule metadata.
//
// Backend-only module — the SPA never imports this registry. Backend resolves
// rule_name and docs_url from the stored rule_id before returning session-detail
// rows to the SPA (: one source of truth, no SPA-side sync risk).
//
// The `category` field is the bridge between rule_id and analytics bucket:
// gateway writes high-level outcome codes (BLOCKED, QUOTA_EXCEEDED, FORMAT_ERROR)
// while OUTCOME_CATEGORY in console.ts is keyed by analytics codes (SSRF_BLOCKED,
// DOMAIN_BANNED). This registry's category field provides the rule_id → bucket bridge
// required by Plan 05's batched COUNT query.

// INVARIANT: every rule_id that a gateway phase emits MUST have an
// entry here with a category assignment. Add emitter + registry entry in the
// SAME commit — the registry enforcement test in tests/lib/rules-registry.test.ts
// will fail otherwise.
//
// Categories MUST use the 5 analytics bucket literals; uses category as
// the bridge between rule_id and OUTCOME_CATEGORY because stored outcome codes
// (BLOCKED, QUOTA_EXCEEDED, FORMAT_ERROR) do not key directly into OUTCOME_CATEGORY
// (which is keyed by analytics codes like DOMAIN_BANNED, SSRF_BLOCKED).
//
// getAllRuleIds() is the canonical way to get the full 28-ID list — use it in
// instead of re-implementing flatMap.
//
// No docs_url values are populated in v1 — rule doc pages are SPEC out-of-scope;
// the field is forward-compatible (add later without breaking tests).
// Dry-run rows carry rule_id: null (conservative default per A1 — DRY_RUN_BLOCKED
// writeLog in pipeline.ts uses compound rationale; safe degradation).

export type RuleCategory = 'rate_budget' | 'auth_session' | 'ssrf_url' | 'exfiltration' | 'inbound_safety';

export interface RuleMetadata {
  id: string;
  name: string;
  category: RuleCategory;
  severity: number; // 0–100, mirrors risk_score convention
  docs_url?: string; // absolute https:// URL; absent means no public doc yet
}

// INVARIANT: every rule_id that a gateway phase emits MUST have an entry here.
// Add emitter + registry entry in the SAME commit — the registry enforcement
// test in tests/lib/rules-registry.test.ts will fail otherwise. Categories MUST
// use the 5 analytics bucket literals; uses category as the bridge
// between rule_id and OUTCOME_CATEGORY because stored outcome codes (BLOCKED,
// QUOTA_EXCEEDED, FORMAT_ERROR) do not key directly into OUTCOME_CATEGORY (which
// is keyed by analytics codes like DOMAIN_BANNED, SSRF_BLOCKED). getAllRuleIds()
// is the canonical way to get the full 28-ID list — use it in instead of
// re-implementing flatMap.
const RULES: RuleMetadata[] = [
  // Phase 04 — Rate limiting (analytics bucket: rate_budget)
  // Severity 0: rate events are operational, not security events
  { id: 'rate_limit', name: 'Per-key rate limit exceeded', category: 'rate_budget', severity: 0 },
  { id: 'ip_rate_limit', name: 'Per-IP rate limit exceeded', category: 'rate_budget', severity: 0 },

  // Phase 05 — Pause checks (analytics bucket: auth_session)
  // Severity 90: paused key/global pause are operator-initiated blocks
  { id: 'key_paused', name: 'Key paused by operator', category: 'auth_session', severity: 90 },
  { id: 'global_pause', name: 'Global pause active', category: 'auth_session', severity: 90 },

  // Phase 06 — URL safety (analytics bucket: ssrf_url)
  // Severity range 60-100 depending on exploitability
  { id: 'insecure_protocol', name: 'Insecure protocol (non-HTTPS)', category: 'ssrf_url', severity: 60 },
  { id: 'userinfo_not_allowed', name: 'Userinfo in URL not allowed', category: 'ssrf_url', severity: 70 },
  { id: 'malformed_percent_encoding', name: 'Malformed percent-encoding in URL', category: 'ssrf_url', severity: 65 },
  { id: 'unicode_path_blocked', name: 'Unicode path traversal blocked', category: 'ssrf_url', severity: 75 },
  { id: 'hostname_too_long', name: 'Hostname exceeds length limit', category: 'ssrf_url', severity: 60 },
  { id: 'domain_banned', name: 'Domain banned by allowlist', category: 'ssrf_url', severity: 90 },
  { id: 'ssrf_hostname_match', name: 'SSRF — hostname matches private range', category: 'ssrf_url', severity: 95 },

  // Phase 09b — Destination allowlist (analytics bucket: ssrf_url)
  // Severity 90: an off-list destination on a restricted key is a policy violation
  {
    id: 'destination_not_allowed',
    name: "Destination not on the key's allowlist",
    category: 'ssrf_url',
    severity: 90,
  },

  // Phase 07 — Entropy (analytics bucket: exfiltration)
  // Severity 80: potential data exfiltration signal
  {
    id: 'entropy_violation',
    name: 'High-entropy value detected (exfiltration signal)',
    category: 'exfiltration',
    severity: 80,
  },
  // Phase 07, first step — registered secrets (analytics bucket: exfiltration)
  // Severity 95: an exact value the operator said must never leave
  {
    id: 'registered_secret',
    name: 'Registered secret in an outbound request',
    category: 'exfiltration',
    severity: 95,
  },

  // Phase 08 — DNS check (analytics bucket: ssrf_url)
  // Severity 90-95: DNS-based SSRF attacks
  { id: 'dns_failed', name: 'DNS resolution failed', category: 'ssrf_url', severity: 90 },
  { id: 'ssrf_dns_pinned', name: 'SSRF — DNS resolved to private IP', category: 'ssrf_url', severity: 95 },

  // Phase 09 — Honeytoken (analytics bucket: inbound_safety)
  // Severity 100: honeytoken trigger is highest-confidence attack indicator
  { id: 'honeytoken_triggered', name: 'Honeytoken triggered', category: 'inbound_safety', severity: 100 },

  // Phase 03 — Session checks (analytics bucket: auth_session)
  // Severity 90-100: session integrity violations are critical security events
  { id: 'hmac_invalid', name: 'HMAC signature invalid', category: 'auth_session', severity: 100 },
  { id: 'shadow_session_missing_index', name: 'Shadow session index missing', category: 'auth_session', severity: 90 },
  { id: 'shadow_session_mismatch', name: 'Shadow session mismatch', category: 'auth_session', severity: 95 },
  { id: 'sess_ip_mismatch', name: 'Session IP address mismatch', category: 'auth_session', severity: 90 },
  { id: 'header_invalid_key', name: 'Header contains invalid key', category: 'auth_session', severity: 90 },
  { id: 'header_null_byte_value', name: 'Header value contains null byte', category: 'auth_session', severity: 95 },
  { id: 'header_collision', name: 'Header collision detected', category: 'auth_session', severity: 90 },

  // Phase 10 — Credits (analytics bucket: rate_budget)
  // Severity: 0 for operational/rate events; 50 for credit_db_error (fail-safe path)
  { id: 'key_spend_cap_exceeded', name: 'Key spend cap exceeded', category: 'rate_budget', severity: 0 },
  { id: 'insufficient_credits', name: 'Insufficient credits for request', category: 'rate_budget', severity: 0 },
  { id: 'credit_db_error', name: 'Credit DB error (fail-safe: allowed)', category: 'rate_budget', severity: 50 },
  { id: 'preflight_validation_passed', name: 'Preflight validation passed', category: 'rate_budget', severity: 0 },
];

// At module load, validate all docs_url values are HTTPS (T-133-03 defense-in-depth)
for (const rule of RULES) {
  if (rule.docs_url !== undefined) {
    if (!/^https:\/\//.test(rule.docs_url)) {
      throw new SphyrError('REGISTRY_INVARIANT', { rule_id: rule.id, reason: 'docs_url must be https://' });
    }
  }
}

export function getRuleMetadata(rule_id: string): RuleMetadata | null {
  return RULES.find((r) => r.id === rule_id) ?? null;
}

export function getRulesByCategory(category: RuleCategory): string[] {
  return RULES.filter((r) => r.category === category).map((r) => r.id);
}

export function getAllRuleIds(): string[] {
  return (['rate_budget', 'auth_session', 'ssrf_url', 'exfiltration', 'inbound_safety'] as const).flatMap(
    getRulesByCategory,
  );
}
