// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Context-scoped allow rules for the entropy gate.
 *
 * The entropy detector cannot tell a benign high-entropy value (a signed-URL
 * signature) from a real secret — they are information-theoretically identical.
 * Instead of allowlisting by the random value (which differs every request), we
 * allowlist by STABLE context: the destination host + the parameter name.
 *
 * SECURITY (anti-exfiltration): a single param name is NOT enough to skip a value.
 * Because anyone can create, e.g., an S3 bucket, matching only "X-Amz-Signature on
 * *.amazonaws.com" would let a compromised agent smuggle a secret as
 * `?X-Amz-Signature=<secret>` to an attacker-controlled bucket. So a value is skipped
 * ONLY when:
 *   1. the destination host matches the rule's host suffix, AND
 *   2. every sibling param a real signed URL always carries is also present, AND
 *   3. the value matches the format's exact shape (e.g. a SigV4 signature is 64 hex).
 * A non-conforming value (wrong shape, missing siblings, wrong host) is scanned
 * normally. This keeps the rules safe even though they are public (a self-hosted
 * deployment ships them) — their secrecy is never load-bearing.
 *
 * Rule evaluation runs in phase 07; this module is pure (no I/O) so it is trivially
 * testable and the detector (`entropy.ts`) stays untouched.
 */

export interface AllowRule {
  /** Host suffix: matches `host === suffix` OR `host.endsWith('.' + suffix)`. */
  hostSuffix: string;
  /** Field the rule applies to. Query-string params only for now. */
  field: 'query';
  /** The param name whose value may be skipped. */
  name: string;
  /** Param names that must ALL be present for the rule to apply (structure proof). */
  requiredSiblings: readonly string[];
  /**
   * If set, the skipped value must match this exact format, else it is scanned.
   * Built-in rules always set a tight shape. Operator rules may omit it — the
   * operator is the data controller for their own deployment and consciously accepts
   * the (audited) exception for a host+param they know to be safe.
   */
  valueShape?: RegExp;
  /** Provenance — built-in (shipped) vs operator-authored. */
  source: 'builtin' | 'operator';
}

// AWS SigV4 / GCS V4 signatures are lowercase hex SHA-256 (exactly 64 chars). This tight
// shape bounds any abuse to 32 bytes per request in a full signed-URL structure — the
// reason these are safe to auto-allow.
const SIG_HEX64 = /^[0-9a-f]{64}$/;

/**
 * Built-in rules for well-known cloud signed-URL formats. Public by design — they are
 * hardened (full structure + exact value shape) so disclosure does not weaken the gate.
 *
 * SCOPE: only params with a TIGHT, secret-distinguishing shape are auto-allowed —
 * currently the AWS and GCS V4 signatures (exactly 64 hex). Params whose value is an
 * opaque variable-length base64 blob (AWS `X-Amz-Security-Token` for STS/temporary
 * credentials, Azure SAS `sig`) are deliberately NOT built in: their values cannot be
 * distinguished from a stuffed secret by shape, so auto-allowing them would widen the
 * exfiltration surface. Those are supported via operator-authored rules instead.
 */
export const BUILTIN_ALLOW_RULES: readonly AllowRule[] = [
  // ── AWS Signature V4 presigned URLs (S3 and other services) ──
  {
    hostSuffix: 'amazonaws.com',
    field: 'query',
    name: 'X-Amz-Signature',
    requiredSiblings: ['X-Amz-Algorithm', 'X-Amz-Credential', 'X-Amz-Date', 'X-Amz-SignedHeaders'],
    valueShape: SIG_HEX64,
    source: 'builtin',
  },
  // ── Google Cloud Storage V4 signed URLs ──
  {
    hostSuffix: 'storage.googleapis.com',
    field: 'query',
    name: 'X-Goog-Signature',
    requiredSiblings: ['X-Goog-Algorithm', 'X-Goog-Credential', 'X-Goog-Date', 'X-Goog-SignedHeaders'],
    valueShape: SIG_HEX64,
    source: 'builtin',
  },
];

/** Host suffix match: exact host or a dot-bounded subdomain of the suffix. */
export function hostMatchesSuffix(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith('.' + suffix);
}

/**
 * Returns true if a query-param value should be SKIPPED (not entropy-scanned) because
 * it satisfies an enabled allow rule: host matches, all required siblings present, and
 * the value matches the format's exact shape. Pure function — safe to call per param.
 */
export function isAllowedSignedUrlParam(
  host: string,
  paramName: string,
  paramValue: string,
  presentParams: ReadonlySet<string>,
  rules: readonly AllowRule[] = BUILTIN_ALLOW_RULES,
): boolean {
  for (const rule of rules) {
    if (rule.field !== 'query') continue;
    if (rule.name !== paramName) continue;
    if (!hostMatchesSuffix(host, rule.hostSuffix)) continue;
    if (!rule.requiredSiblings.every((s) => presentParams.has(s))) continue;
    if (rule.valueShape && !rule.valueShape.test(paramValue)) continue;
    return true;
  }
  return false;
}

/** Max operator rules per deployment — bounds config size and match cost. */
export const MAX_OPERATOR_ALLOW_RULES = 100;

/** DNS hostname suffix: dot-separated alphanumeric/hyphen labels, no leading/trailing dot. */
const HOST_SUFFIX_SHAPE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

/**
 * Strictly validates and canonicalizes operator-authored allow rules for the WRITE
 * path (admin API). Unlike `parseOperatorAllowRules` (read path, fail-safe: drops bad
 * entries so a corrupt stored value cannot fail the gate), this REJECTS invalid input
 * with a reason — an operator gets a 400 instead of silently losing a rule they
 * thought they saved.
 *
 * Canonicalization: hostSuffix is lowercased (request-time hosts are lowercase, so an
 * uppercase rule would be permanently dead), fields are trimmed, duplicate
 * (hostSuffix, name) pairs are rejected, and an empty list canonicalizes to
 * `json: null` (column NULL = no rules) rather than storing `"[]"`.
 */
export function canonicalizeOperatorAllowRules(
  raw: unknown,
): { ok: true; json: string | null; count: number } | { ok: false; error: string } {
  if (!Array.isArray(raw)) return { ok: false, error: 'rules must be an array' };
  if (raw.length > MAX_OPERATOR_ALLOW_RULES)
    return { ok: false, error: `rules array exceeds maximum of ${MAX_OPERATOR_ALLOW_RULES} entries` };

  const canonical: Array<{ hostSuffix: string; name: string; requiredSiblings?: string[] }> = [];
  const seen = new Set<string>();
  for (const [i, item] of raw.entries()) {
    if (typeof item !== 'object' || item === null || Array.isArray(item))
      return { ok: false, error: `rule ${i}: must be an object` };
    const r = item as Record<string, unknown>;

    if (typeof r['hostSuffix'] !== 'string') return { ok: false, error: `rule ${i}: hostSuffix must be a string` };
    const hostSuffix = r['hostSuffix'].trim().toLowerCase();
    if (hostSuffix.length === 0 || hostSuffix.length > 253 || !HOST_SUFFIX_SHAPE.test(hostSuffix))
      return { ok: false, error: `rule ${i}: hostSuffix must be a valid hostname suffix (e.g. cdn.example.com)` };

    if (typeof r['name'] !== 'string') return { ok: false, error: `rule ${i}: name must be a string` };
    const name = r['name'].trim();
    if (name.length === 0 || name.length > 128) return { ok: false, error: `rule ${i}: name must be 1–128 characters` };

    let requiredSiblings: string[] | undefined;
    if (r['requiredSiblings'] !== undefined) {
      if (!Array.isArray(r['requiredSiblings']))
        return { ok: false, error: `rule ${i}: requiredSiblings must be an array of strings` };
      requiredSiblings = [];
      for (const s of r['requiredSiblings']) {
        if (typeof s !== 'string' || s.trim().length === 0 || s.length > 128)
          return { ok: false, error: `rule ${i}: each requiredSiblings entry must be a string of 1–128 characters` };
        requiredSiblings.push(s.trim());
      }
    }

    const dedupeKey = hostSuffix + ' ' + name;
    if (seen.has(dedupeKey)) return { ok: false, error: `rule ${i}: duplicate rule for ${hostSuffix} + ${name}` };
    seen.add(dedupeKey);

    canonical.push(
      requiredSiblings && requiredSiblings.length > 0 ? { hostSuffix, name, requiredSiblings } : { hostSuffix, name },
    );
  }

  if (canonical.length === 0) return { ok: true, json: null, count: 0 };
  return { ok: true, json: JSON.stringify(canonical), count: canonical.length };
}

/**
 * Parses operator-authored allow rules from the `entropy_allow_rules` system_config
 * value (a JSON array). Defensive: invalid entries are dropped rather than throwing, so
 * a malformed config degrades to "no operator rules" instead of failing the gate.
 *
 * Operator rules are intentionally host+name scoped (no regex shape — avoids ReDoS from
 * untrusted patterns and keeps authoring simple); `requiredSiblings` is optional.
 */
export function parseOperatorAllowRules(json: string | null | undefined): AllowRule[] {
  if (!json) return [];
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    return [];
  }
  if (!Array.isArray(raw)) return [];
  const rules: AllowRule[] = [];
  for (const item of raw.slice(0, MAX_OPERATOR_ALLOW_RULES)) {
    if (typeof item !== 'object' || item === null) continue;
    const r = item as Record<string, unknown>;
    const hostSuffix = r['hostSuffix'];
    const name = r['name'];
    if (typeof hostSuffix !== 'string' || hostSuffix.length === 0 || hostSuffix.length > 253) continue;
    if (typeof name !== 'string' || name.length === 0 || name.length > 128) continue;
    const siblings = Array.isArray(r['requiredSiblings'])
      ? r['requiredSiblings'].filter((s): s is string => typeof s === 'string' && s.length <= 128)
      : [];
    rules.push({ hostSuffix, field: 'query', name, requiredSiblings: siblings, source: 'operator' });
  }
  return rules;
}
