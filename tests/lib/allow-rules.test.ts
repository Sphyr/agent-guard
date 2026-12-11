// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import {
  isAllowedSignedUrlParam,
  hostMatchesSuffix,
  parseOperatorAllowRules,
  canonicalizeOperatorAllowRules,
  MAX_OPERATOR_ALLOW_RULES,
} from '../../src/lib/allow-rules';

// A well-formed AWS SigV4 presigned-URL param set.
const AWS_SIBLINGS = new Set([
  'X-Amz-Algorithm',
  'X-Amz-Credential',
  'X-Amz-Date',
  'X-Amz-SignedHeaders',
  'X-Amz-Signature',
]);
const VALID_SIG = 'fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024'; // 64 hex

describe('hostMatchesSuffix', () => {
  it('matches the exact host', () => {
    expect(hostMatchesSuffix('amazonaws.com', 'amazonaws.com')).toBe(true);
  });
  it('matches a dot-bounded subdomain', () => {
    expect(hostMatchesSuffix('my-bucket.s3.amazonaws.com', 'amazonaws.com')).toBe(true);
  });
  it('does NOT match a look-alike suffix (no dot boundary)', () => {
    expect(hostMatchesSuffix('evil-amazonaws.com', 'amazonaws.com')).toBe(false);
    expect(hostMatchesSuffix('amazonaws.com.evil.com', 'amazonaws.com')).toBe(false);
  });
});

describe('isAllowedSignedUrlParam — AWS SigV4', () => {
  it('SKIPS a well-formed signature on an amazonaws.com host (full structure + shape)', () => {
    expect(
      isAllowedSignedUrlParam('my-bucket.s3.amazonaws.com', 'X-Amz-Signature', VALID_SIG, AWS_SIBLINGS),
    ).toBe(true);
  });

  it('SCANS (does not skip) when required sibling params are missing', () => {
    const lonely = new Set(['X-Amz-Signature']); // no Algorithm/Credential/Date/SignedHeaders
    expect(isAllowedSignedUrlParam('my-bucket.s3.amazonaws.com', 'X-Amz-Signature', VALID_SIG, lonely)).toBe(
      false,
    );
  });

  it('SCANS when the value is not a 64-hex signature (anti-exfiltration: a stuffed secret)', () => {
    const secretShaped = 'aB3dE6gH9jK2mN5pQ8sT1vW4xZ7cF0iL9oP2rU5wY8zC1bD'; // base64-ish, not 64 hex
    expect(
      isAllowedSignedUrlParam('attacker-bucket.s3.amazonaws.com', 'X-Amz-Signature', secretShaped, AWS_SIBLINGS),
    ).toBe(false);
  });

  it('SCANS when the host is not an AWS host even with a perfect param set', () => {
    expect(isAllowedSignedUrlParam('evil.com', 'X-Amz-Signature', VALID_SIG, AWS_SIBLINGS)).toBe(false);
  });

  it('SCANS a non-allowlisted high-entropy param even on an AWS host', () => {
    expect(isAllowedSignedUrlParam('my-bucket.s3.amazonaws.com', 'secret', VALID_SIG, AWS_SIBLINGS)).toBe(false);
  });
});

describe('isAllowedSignedUrlParam — GCS', () => {
  it('SKIPS a well-formed GCS V4 signature', () => {
    const siblings = new Set([
      'X-Goog-Algorithm',
      'X-Goog-Credential',
      'X-Goog-Date',
      'X-Goog-SignedHeaders',
      'X-Goog-Signature',
    ]);
    expect(isAllowedSignedUrlParam('storage.googleapis.com', 'X-Goog-Signature', VALID_SIG, siblings)).toBe(true);
  });
});

describe('isAllowedSignedUrlParam — deferred (loose-shape) params are NOT auto-allowed', () => {
  it('does NOT auto-allow an opaque AWS STS security-token (no tight shape → exfil risk)', () => {
    const siblings = new Set([
      'X-Amz-Algorithm',
      'X-Amz-Credential',
      'X-Amz-Date',
      'X-Amz-SignedHeaders',
      'X-Amz-Signature',
      'X-Amz-Security-Token',
    ]);
    const token = 'IQoJb3JpZ2luX2VjEandexampleSTStokenblob0123456789abcdefghijklmnop';
    expect(
      isAllowedSignedUrlParam('b.s3.amazonaws.com', 'X-Amz-Security-Token', token, siblings),
    ).toBe(false);
  });

  it('does NOT auto-allow an Azure SAS sig (deferred to operator rules)', () => {
    const siblings = new Set(['se', 'sp', 'sv', 'sig']);
    expect(isAllowedSignedUrlParam('acct.blob.core.windows.net', 'sig', 'r/x8s9Qe3kLpN7mZ1vW4aB6cD0fH2jK', siblings)).toBe(
      false,
    );
  });
});

describe('parseOperatorAllowRules', () => {
  it('returns [] for null/empty/invalid JSON (fail-safe)', () => {
    expect(parseOperatorAllowRules(null)).toEqual([]);
    expect(parseOperatorAllowRules('')).toEqual([]);
    expect(parseOperatorAllowRules('not json')).toEqual([]);
    expect(parseOperatorAllowRules('{"not":"an array"}')).toEqual([]);
  });

  it('parses a valid operator rule (host + name)', () => {
    const rules = parseOperatorAllowRules(JSON.stringify([{ hostSuffix: 'cdn.example.com', name: 'token' }]));
    expect(rules).toHaveLength(1);
    expect(rules[0]).toMatchObject({ hostSuffix: 'cdn.example.com', name: 'token', field: 'query', source: 'operator' });
  });

  it('drops malformed entries but keeps valid ones', () => {
    const rules = parseOperatorAllowRules(
      JSON.stringify([
        { hostSuffix: 'ok.example.com', name: 'sig' },
        { hostSuffix: '', name: 'bad' }, // empty host
        { name: 'no-host' }, // missing host
        { hostSuffix: 'h.example.com' }, // missing name
        42, // not an object
      ]),
    );
    expect(rules).toHaveLength(1);
    expect(rules[0]!.hostSuffix).toBe('ok.example.com');
  });

  it('caps the number of rules', () => {
    const many = Array.from({ length: MAX_OPERATOR_ALLOW_RULES + 50 }, (_, i) => ({
      hostSuffix: `h${i}.example.com`,
      name: 'sig',
    }));
    expect(parseOperatorAllowRules(JSON.stringify(many))).toHaveLength(MAX_OPERATOR_ALLOW_RULES);
  });

  it('round-trips canonicalizeOperatorAllowRules output (write path → read path)', () => {
    const result = canonicalizeOperatorAllowRules([
      { hostSuffix: 'CDN.Example.COM', name: 'token', requiredSiblings: ['expires'] },
    ]);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const parsed = parseOperatorAllowRules(result.json);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]).toMatchObject({
      hostSuffix: 'cdn.example.com',
      name: 'token',
      requiredSiblings: ['expires'],
      field: 'query',
      source: 'operator',
    });
  });

  it('an operator rule (no shape) skips on host + name match', () => {
    const rules = parseOperatorAllowRules(JSON.stringify([{ hostSuffix: 'cdn.example.com', name: 'token' }]));
    const present = new Set(['token']);
    // High-entropy value skipped because the operator opted in for this host+param.
    expect(
      isAllowedSignedUrlParam('assets.cdn.example.com', 'token', 'aB3dE6gH9jK2mN5pQ8sT1vW4xZ7cF0iL', present, rules),
    ).toBe(true);
    // Different host → not skipped.
    expect(
      isAllowedSignedUrlParam('evil.com', 'token', 'aB3dE6gH9jK2mN5pQ8sT1vW4xZ7cF0iL', present, rules),
    ).toBe(false);
  });
});

// ─── canonicalizeOperatorAllowRules (write-path strict validation) ────────────
//
// Unlike parseOperatorAllowRules (read path, fail-safe: drops bad entries),
// the write path must REJECT invalid input so an operator gets a 400 with a
// reason instead of silently losing a rule they thought they saved.

describe('canonicalizeOperatorAllowRules', () => {
  it('accepts a valid rule list and produces canonical JSON', () => {
    const result = canonicalizeOperatorAllowRules([
      { hostSuffix: 'cdn.example.com', name: 'token' },
      { hostSuffix: 'acct.blob.core.windows.net', name: 'sig', requiredSiblings: ['se', 'sp', 'sv'] },
    ]);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(JSON.parse(result.json!)).toEqual([
      { hostSuffix: 'cdn.example.com', name: 'token' },
      { hostSuffix: 'acct.blob.core.windows.net', name: 'sig', requiredSiblings: ['se', 'sp', 'sv'] },
    ]);
  });

  it('returns json: null for an empty array (clears rules — stores NULL, not "[]")', () => {
    const result = canonicalizeOperatorAllowRules([]);
    expect(result).toEqual({ ok: true, json: null, count: 0 });
  });

  it('lowercases hostSuffix and trims fields (request-time hosts are lowercase — uppercase rules would never match)', () => {
    const result = canonicalizeOperatorAllowRules([{ hostSuffix: '  CDN.Example.COM ', name: ' token ' }]);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(JSON.parse(result.json!)).toEqual([{ hostSuffix: 'cdn.example.com', name: 'token' }]);
  });

  it('rejects non-array input', () => {
    for (const bad of [null, undefined, 'rules', 42, { hostSuffix: 'a.com', name: 'x' }]) {
      const result = canonicalizeOperatorAllowRules(bad);
      expect(result.ok).toBe(false);
    }
  });

  it('rejects more than MAX_OPERATOR_ALLOW_RULES entries', () => {
    const many = Array.from({ length: MAX_OPERATOR_ALLOW_RULES + 1 }, (_, i) => ({
      hostSuffix: `h${i}.example.com`,
      name: 'sig',
    }));
    const result = canonicalizeOperatorAllowRules(many);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toContain(String(MAX_OPERATOR_ALLOW_RULES));
  });

  it('rejects a malformed hostSuffix (not a hostname)', () => {
    for (const bad of [
      '',
      'has space.com',
      'https://example.com',
      'example.com/path',
      '.leading-dot.com',
      'trailing-dot.com.',
      'double..dot.com',
      'a'.repeat(254),
    ]) {
      const result = canonicalizeOperatorAllowRules([{ hostSuffix: bad, name: 'sig' }]);
      expect(result.ok, `hostSuffix ${JSON.stringify(bad)} should be rejected`).toBe(false);
    }
  });

  it('rejects a missing, empty, or oversized param name', () => {
    expect(canonicalizeOperatorAllowRules([{ hostSuffix: 'a.example.com' }]).ok).toBe(false);
    expect(canonicalizeOperatorAllowRules([{ hostSuffix: 'a.example.com', name: '' }]).ok).toBe(false);
    expect(canonicalizeOperatorAllowRules([{ hostSuffix: 'a.example.com', name: 'x'.repeat(129) }]).ok).toBe(false);
  });

  it('rejects invalid requiredSiblings entries', () => {
    expect(
      canonicalizeOperatorAllowRules([{ hostSuffix: 'a.example.com', name: 'sig', requiredSiblings: 'se' }]).ok,
    ).toBe(false);
    expect(
      canonicalizeOperatorAllowRules([{ hostSuffix: 'a.example.com', name: 'sig', requiredSiblings: [42] }]).ok,
    ).toBe(false);
    expect(
      canonicalizeOperatorAllowRules([
        { hostSuffix: 'a.example.com', name: 'sig', requiredSiblings: ['x'.repeat(129)] },
      ]).ok,
    ).toBe(false);
  });

  it('rejects duplicate (hostSuffix, name) pairs — explicit beats silent dedupe', () => {
    const result = canonicalizeOperatorAllowRules([
      { hostSuffix: 'cdn.example.com', name: 'token' },
      { hostSuffix: 'CDN.example.com', name: 'token' },
    ]);
    expect(result.ok).toBe(false);
  });

  it('rejects non-object entries', () => {
    expect(canonicalizeOperatorAllowRules([42]).ok).toBe(false);
    expect(canonicalizeOperatorAllowRules([null]).ok).toBe(false);
    expect(canonicalizeOperatorAllowRules(['rule']).ok).toBe(false);
  });
});
