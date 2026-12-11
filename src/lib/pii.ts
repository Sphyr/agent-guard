// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── PII Scrubbing ────────────────────────────────────────────────────────────
// Applied to sig rationale strings before they are written to D1.
// Ensures GDPR/CCPA compliance even if agents accidentally include PII in metadata.

// Bounded qualifiers prevent O(N^2) backtracking on huge non-matching strings
export const EMAIL_RE = /[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,255}\.[a-zA-Z]{2,24}/g;
// Matches E.164 international numbers (1 (555) 867-5309) and North American
// format numbers (555-867-5309 / (555) 867.5309). Requires separators or the
// `+` prefix so bare digit sequences like Unix timestamps and credit amounts
// do not match. Maximum effective digit count is bounded by E.164's 15-digit
// limit (6–14 intervening chars in the international branch).
const PHONE_RE = /(\+\d[\d\s\-().]{6,14}\d|(?<!\d)\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}(?!\d))/g;
export const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;

// IPv6: Requires full 8-group form OR at least one "::" compression marker.
// This prevents false matches on port-like patterns ("1234:5678"), timestamps,
// and UUID sub-sequences that contain short colon-separated hex runs.
// Lookbehind (?<![a-fA-F0-9:]) prevents matching mid-token (e.g. inside "xfe80::1").
// Lookahead (?![a-fA-F0-9:]) prevents matching a prefix of a longer token.
// Four branches (linear alternation, no backtracking):
//   1. Full 8-group:       xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx
//   2. Left/mid "::":      xxxx:...(1-7 groups)::[xxxx(:xxxx)*]
//   3. Leading "::" + hex: ::[xxxx(:xxxx)*]  (covers ::1, fe80::1, etc.)
//   4. Bare "::":          ::  (the all-zeros / unspecified address)
export const IPV6_RE =
  /(?<![a-fA-F0-9:])(?:(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}|(?:[a-fA-F0-9]{1,4}:){1,7}:(?:[a-fA-F0-9]{1,4})?(?::[a-fA-F0-9]{1,4})*|::(?:[a-fA-F0-9]{1,4}:){0,6}[a-fA-F0-9]{1,4}|::)(?![a-fA-F0-9:])/g;

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

// Matches a full Sphyr v1 credential: sphyr_v1_<UUIDv4 36 chars>.<64 hex chars>.
// Pattern is bounded (UUID is exactly 36 chars, secret is exactly 64 hex chars = 109 total)
// with no backtracking risk. Positioned FIRST in the scrubPii chain so the full token
// is redacted atomically before UUID_RE can fragment it (CRED-09 runtime half).
const SPHYR_CRED_RE = /sphyr_v1_[0-9a-f-]{36}\.[0-9a-f]{64}/gi;

// Matches URL query-parameter values whose key contains a credential keyword.
// Covers OAuth codes, bearer tokens, API keys, secrets, and passwords that an
// upstream redirect Location header might embed.
// Pattern: (?<=[?&]) ensures we only match actual query parameters (not path segments).
// The key capture group (group 1) is preserved; only the value is replaced.
// Structural match for query-parameters: matches separator, key, and value.
// Filtered in scrubPii to avoid polynomial backtracking on mismatch.
const SECRET_PARAM_RE = /([?&])([a-zA-Z0-9_%-]+)=([^&\s#"'<>]{4,})/gi;
const SECRET_KEYWORDS = ['token', 'code', 'secret', 'key', 'apikey', 'api_key', 'password', 'pass', 'auth'];

/**
 * Scrubs PII and credentials from rationale strings before log entry.
 * Optimized for O(N) execution time with zero backtracking.
 *
 * @performance **Linear Time Structural Replacement**: Guarantees O(N) execution
 * by matching generally and filtering in synchronous callback.
 */
export function scrubPii(text: string): string {
  if (text.length > 1_048_576) {
    text = text.slice(0, 1_048_576) + '...[TRUNCATED]';
  }
  return text
    .replace(SPHYR_CRED_RE, '[SPHYR_CREDENTIAL]') // FIRST: redact full credential before UUID sub-matches fire
    .replace(EMAIL_RE, '[EMAIL]')
    .replace(PHONE_RE, '[PHONE]')
    .replace(IPV4_RE, '[IPv4]')
    .replace(UUID_RE, '[UUID]')
    .replace(IPV6_RE, '[IPv6]')
    .replace(SECRET_PARAM_RE, (match, sep, key) => {
      const lowerKey = key.toLowerCase();
      if (SECRET_KEYWORDS.some((k) => lowerKey.includes(k))) {
        return `${sep}${key}=[SECRET]`;
      }
      return match;
    });
}

/**
 * Sanitizes rationale strings for log storage.
 * Strips control characters and replaces structural characters with underscores
 * to prevent CSV/log-parser injection attacks.
 */
export function sanitizeRationale(text: string): string {
  return scrubPii(text)
    .replace(/[\x00-\x1F\x7F]/g, '') // control characters
    .replace(/[",'\n\r\\]/g, '_') // CSV/JSON structure chars
    .slice(0, 200); // hard length cap
}
