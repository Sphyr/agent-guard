// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { getRuleMetadata, getRulesByCategory, getAllRuleIds } from '../../../src/lib/rules/registry';

// Static enumeration — must be updated when a new emitter is added.
// All 28 rule IDs from gateway phases, verified via .
const EXPECTED_RULE_IDS = [
  // Phase 04 — Rate limiting (category: rate_budget)
  'rate_limit', 'ip_rate_limit',
  // Phase 05 — Pause checks (category: auth_session)
  'key_paused', 'global_pause',
  // Phase 06 — URL safety (category: ssrf_url)
  'insecure_protocol', 'userinfo_not_allowed', 'malformed_percent_encoding',
  'unicode_path_blocked', 'hostname_too_long', 'domain_banned', 'ssrf_hostname_match',
  // Phase 07 — Entropy (category: exfiltration)
  'entropy_violation',
  // Phase 07, first step — registered secrets (category: exfiltration)
  'registered_secret',
  // Phase 08 — DNS check (category: ssrf_url)
  'dns_failed', 'ssrf_dns_pinned',
  // Phase 09 — Honeytoken (category: inbound_safety)
  'honeytoken_triggered',
  // Phase 09 — Destination allowlist, runs after the honeytoken scan (category: ssrf_url)
  'destination_not_allowed',
  // Phase 03 — Session checks (category: auth_session)
  'hmac_invalid', 'shadow_session_missing_index', 'shadow_session_mismatch',
  'sess_ip_mismatch', 'header_invalid_key', 'header_null_byte_value', 'header_collision',
  // Phase 10 — Credits (category: rate_budget)
  'key_spend_cap_exceeded', 'insufficient_credits', 'credit_db_error',
  'preflight_validation_passed',
];

const VALID_CATEGORIES = [
  'rate_budget',
  'auth_session',
  'ssrf_url',
  'exfiltration',
  'inbound_safety',
] as const;

describe('Rule registry completeness + category enforcement', () => {
  it.each(EXPECTED_RULE_IDS)(
    'registry has entry for rule_id: %s with valid category',
    (rule_id) => {
      const meta = getRuleMetadata(rule_id);
      expect(meta).not.toBeNull();
      expect(meta!.id).toBe(rule_id);
      expect(typeof meta!.name).toBe('string');
      expect(meta!.name.length).toBeGreaterThan(0);
      expect(VALID_CATEGORIES).toContain(meta!.category);
    },
  );

  it('getRuleMetadata returns null for unknown rule_id', () => {
    expect(getRuleMetadata('unknown_future_rule')).toBeNull();
  });

  it('docs_url entries are absolute https URLs', () => {
    for (const id of EXPECTED_RULE_IDS) {
      const meta = getRuleMetadata(id);
      if (meta?.docs_url !== undefined) {
        expect(meta.docs_url).toMatch(/^https:\/\//);
      }
    }
  });

  it('getRulesByCategory returns expected rule_ids for ssrf_url bucket (per batches COUNT by rule_id within category)', () => {
    const ssrfIds = getRulesByCategory('ssrf_url');
    const expectedSsrf = [
      'domain_banned',
      'ssrf_hostname_match',
      'ssrf_dns_pinned',
      'dns_failed',
      'insecure_protocol',
      'userinfo_not_allowed',
      'malformed_percent_encoding',
      'unicode_path_blocked',
      'hostname_too_long',
      'destination_not_allowed',
    ];
    for (const id of expectedSsrf) {
      expect(ssrfIds).toContain(id);
    }
    for (const id of ssrfIds) {
      expect(EXPECTED_RULE_IDS).toContain(id);
    }
  });

  it('every rule belongs to exactly one analytics bucket (partition invariant)', () => {
    const total = VALID_CATEGORIES.reduce(
      (sum, b) => sum + getRulesByCategory(b).length,
      0,
    );
    expect(total).toBe(EXPECTED_RULE_IDS.length);

    // Union of all bucket arrays equals EXPECTED_RULE_IDS as a set
    const unionSet = new Set(VALID_CATEGORIES.flatMap((b) => getRulesByCategory(b)));
    expect(unionSet).toEqual(new Set(EXPECTED_RULE_IDS));

    // inbound_safety bucket returns exactly ['honeytoken_triggered']
    expect(getRulesByCategory('inbound_safety')).toEqual(['honeytoken_triggered']);
  });

  it('getAllRuleIds returns all 28 rule_ids matching EXPECTED_RULE_IDS (per Cursor review: avoid duplicating flatten-categories logic)', () => {
    const all = getAllRuleIds();
    expect(all.length).toBe(28);
    expect(new Set(all)).toEqual(new Set(EXPECTED_RULE_IDS));
    // Consistency invariant: getAllRuleIds() returns same set as union of all getRulesByCategory calls
    const fromCategories = VALID_CATEGORIES.flatMap(getRulesByCategory);
    expect(new Set(all)).toEqual(new Set(fromCategories));
  });
});
