// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-entropy.ts
//
// Standalone Shannon-entropy scanning for the sphyr-guard binary. Used to block
// credential exfiltration in MCP tool-call arguments BEFORE they are forwarded to a
// downstream server.
//
// Copied verbatim from src/lib/entropy.ts (package-boundary isolation:
// sdk/ts is MIT; src/ is FSL-1.1-ALv2 — no cross-boundary import allowed).
// The algorithm/consts/functions below MUST stay byte-identical to src/lib/entropy.ts;
// the drift guard in tests/guard-entropy.test.ts enforces this at test time.
//
// Zero external dependencies — uses only Node built-ins (atob, Math, Map, RegExp).
//
// ─── Shannon entropy scan for Base64 payload smuggling ───────────────────────
//
// @limitation Steganographic encodings defeat pure Shannon-entropy detection:
// dictionary-word substitution, spreading characters across fields, and other
// low per-token entropy shapes can evade this scanner. Treat as one layer;
// a trained secret-format classifier (see roadmap) is the intended complement.
//
// Attack pattern: an agent (or compromised prompt) embeds a secret (API key,
// session token, private key) as a Base64 blob inside the `url` or `sig`
// fields, relying on Agent Guard to proxy it out. Random-looking Base64 data has
// entropy ≈ 5.5–6.0 bits/char. Legitimate URL path/query values are lower.
//
// Algorithm:
//   1. Pre-scan for JWTs with a dedicated regex (includes dots), decode and
//      recursively scan all three segments (header, payload, signature).
//   2. Extract all contiguous Base64-alphabet substrings ≥ MIN_WINDOW chars.
//   3. Calculate Shannon entropy for each token via sliding window.
//   4. Block if any token exceeds the threshold.
//   5. Shadow-zone cumulative budget: accumulate excess bits from tokens in
//      [3.5, 4.5] range to catch split-secret exfiltration.
//
// Threshold guidance:
//   4.5 bits/char  — the default; catches AES keys, random API secrets, RSA blobs
//   5.0 bits/char  — tighter; may produce false positives on some URL-safe b64
//   4.0 bits/char  — very aggressive; will flag base64-encoded JSON payloads
//
// The Base64 alphabet includes URL-safe variants (- and _) so that both standard
//  and URL-safe (-_) encodings are caught in a single pass.

// RFC 4648: padding = is end-only, 0-2 chars. Standard and url-safe (_-) alphabets covered in one pass.
// @limitation Short payloads (≤5 bytes → ≤7 alphabet chars before padding) won't match the {8,} minimum.
// These are below 40-bit entropy and excluded from threat scenarios regardless.
const BASE64_ALPHABET_RE = /[A-Za-z0-9+/_-]{8,}={0,2}/g;
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;
const JWT_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const MIN_WINDOW = 16; // per-token sliding window minimum — below this, full-string entropy only

// Minimum fragment length included in the cumulative entropy budget.
// Lower than MIN_WINDOW so that sub-16-char fragments can still contribute to the budget
// and trigger exfiltration detection even when no individual token crosses the per-token threshold.
const MIN_CUMULATIVE_WINDOW = 8;

// Hex-encoded secrets (e.g. API keys re-encoded as hex) have a mathematical
// entropy ceiling of log₂(16) = 4.0 bits/char — always below the general 4.5
// threshold. A dedicated lower threshold closes this bypass.
const HEX_ENTROPY_THRESHOLD = 3.1; // bits/char — flags non-random hex (real secrets ≈ 3.8–4.0)

// Shadow-zone cumulative budget constants
const SHADOW_FLOOR = 3.5; // Excludes English prose (2.5–3.2 bits/char)
const SHADOW_CEILING = 4.5; // Excludes tokens already caught by per-token check
const CUMULATIVE_BASE_BUDGET = 25; // Catches 5+ fragment split secrets
const CUMULATIVE_FIELD_SCALE = 3.0; // Budget grows with legitimate field size
const MIN_SHADOW_TOKENS = 3; // Eliminates false positives from 1-2 incidental tokens

// Pre-compute c * log2(c) for c <= 32 to eliminate float precision drift
// during incremental additions/subtractions in the sliding window.
const C_LOG_C_TABLE = Array.from({ length: 33 }, (_, c) => (c === 0 ? 0 : c * Math.log2(c)));

export interface EntropyHit {
  /** Truncated token — never log the full value to avoid persisting the smuggled data */
  tokenPreview: string;
  /** Calculated Shannon entropy in bits per character */
  entropy: number;
  /** Which field the hit was found in */
  field: string;
  /** First 16 chars of the raw token — used by the auto-learn pipeline to aggregate FP patterns */
  tokenPrefix: string;
}

/**
 * Scans one or more fields for high-entropy Base64 smuggling attempts.
 *
 * Returns the first hit found, or null if all fields are clean.
 * Stops at the first violation (fail-fast).
 *
 * @param bodyLimitBytes When provided (inbound response scanning), the cumulative
 *   shadow-zone budget is skipped — per-token detection is sufficient for large
 *   inbound payloads. Pass undefined for outbound request scanning.
 * @performance **Incremental Sliding Window**: Utilizes an O(1) additive/subtractive
 * math update model with fixed-table Lookups to maintain O(|Token|) linear time.
 */
export function scanForEntropy(
  fields: Record<string, string>,
  threshold = 4.5,
  bodyLimitBytes?: number,
  allowlistPrefixes: string[] = [],
): EntropyHit | null {
  for (const [fieldName, value] of Object.entries(fields)) {
    const hit = scanField(value, fieldName, threshold, 0, bodyLimitBytes, allowlistPrefixes);
    if (hit) return hit;
  }
  return null;
}

// ─── Internals ────────────────────────────────────────────────────────────────

/**
 * True only when `headerSegment` base64url-decodes to a real JWT header — a JSON
 * object carrying `alg`/`typ`. A forged wrapper ("eyJ" + raw-base64 of a secret)
 * fails this, so the JWT pre-scan must NOT blank it: its high-entropy segments are
 * left for the sliding-window pass to catch. Closes the JWT-wrap exfil bypass.
 */
function isRealJwtHeader(headerSegment: string): boolean {
  try {
    let b64 = headerSegment.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const parsed: unknown = JSON.parse(atob(b64));
    return typeof parsed === 'object' && parsed !== null && ('alg' in parsed || 'typ' in parsed);
  } catch {
    return false;
  }
}

/**
 * Scans one field for high-entropy Base64 content.
 *
 * @security **Shadow-zone cumulative budget (Audit Finding #8):** If no individual
 * token triggers the per-token threshold, entropy from tokens in the shadow zone
 * [SHADOW_FLOOR, SHADOW_CEILING] is accumulated and checked against a dynamic
 * budget that scales with field length: max(CUMULATIVE_BASE_BUDGET, input.length / CUMULATIVE_FIELD_SCALE).
 * Requires MIN_SHADOW_TOKENS (3) qualifying fragments to trigger.
 * Skipped entirely for inbound responses (when bodyLimitBytes is provided).
 */
// eslint-disable-next-line max-lines-per-function -- Cohesive sliding-window algorithm; extraction would be marginal
function scanField(
  input: string,
  fieldName: string,
  threshold: number,
  depth = 0,
  bodyLimitBytes?: number,
  allowlistPrefixes: string[] = [],
): EntropyHit | null {
  // ── JWT pre-scan ────────────────────────────────────────────────────────
  // Dedicated regex that includes dots, so JWTs are matched as a single token
  // even when embedded in URL query params (e.g. ?t=eyJ... where BASE64_ALPHABET_RE
  // would merge the `t=` prefix and split at dots).
  // JWT pre-scan: decode each segment and scan recursively, then remove the
  // matched JWT text from input so the sliding-window pass below does not
  // re-flag the signature segment (which is always high-entropy by design).
  let inputForTokens = input;
  if (depth < 2) {
    // Single matchAll pass: decode+recurse each segment, then blank ONLY genuine
    // JWT regions, rebuilding the string once. Per-match `.replace` was O(n) each →
    // O(n²) on bodies packed with tiny JWTs; this is O(n) total. Conditional blanking
    // (real header only) leaves forged eyJ-wrappers for the sliding window to catch.
    const matches = [...input.matchAll(JWT_RE)];
    if (matches.length > 0) {
      const segmentNames = ['jwt_header', 'jwt_payload', 'jwt_signature'];
      let rebuilt = '';
      let cursor = 0;
      for (const m of matches) {
        const jwt = m[0];
        const parts = jwt.split('.');
        if (parts.length !== 3) continue;
        let hit: EntropyHit | null = null;
        for (let seg = 0; seg < 3 && !hit; seg++) {
          // Skip segments too short to hold a detectable secret (sliding window needs
          // MIN_WINDOW chars). Avoids a recursion per tiny segment — the dominant cost
          // when a body is packed with thousands of minimal JWTs.
          if (!parts[seg] || parts[seg]!.length < MIN_WINDOW) continue;
          try {
            let b64 = parts[seg]!.replace(/-/g, '+').replace(/_/g, '/');
            while (b64.length % 4) b64 += '=';
            const decoded = atob(b64);
            hit = scanField(
              decoded,
              `${fieldName}.${segmentNames[seg]}`,
              threshold,
              depth + 1,
              bodyLimitBytes,
              allowlistPrefixes,
            );
          } catch {
            // Segment is not valid Base64 — will be caught by sliding window below
          }
        }
        if (hit) return hit;
        if (isRealJwtHeader(parts[0]!)) {
          // Structurally-real JWT (header is JWT-shaped JSON) → blank so the sliding
          // window doesn't re-flag the always-high-entropy signature.
          const start = m.index ?? 0;
          rebuilt += input.slice(cursor, start) + ' '.repeat(jwt.length);
          cursor = start + jwt.length;
        } else {
          // Forged wrapper: the dots fragment a smuggled secret into short segments that
          // each fall under the per-token threshold and don't trip the 3-fragment shadow
          // budget. Scan the de-dotted concatenation as ONE contiguous candidate so a
          // secret split across the segments is still caught. [SEC-2026-06-20]
          const joined = parts.join('');
          if (joined.length >= MIN_WINDOW) {
            const joinedHit = scanField(
              joined,
              `${fieldName}.jwt_joined`,
              threshold,
              depth + 1,
              bodyLimitBytes,
              allowlistPrefixes,
            );
            if (joinedHit) return joinedHit;
          }
        }
      }
      inputForTokens = rebuilt + input.slice(cursor);
    }
  }

  // Strip trailing '=' padding before analysis — padding is encoding format, not payload data.
  // Including '=' in the character frequency skews entropy scores and can cause the same payload
  // to score differently depending on whether it was base64-padded. Stripping normalizes this.
  const tokens = (inputForTokens.match(BASE64_ALPHABET_RE) ?? []).map((t) => t.replace(/=+$/, ''));

  // ── Single-pass: sliding-window check + shadow-zone accumulation ──────────
  // Shadow-zone entropy (full-string) is accumulated inline alongside the
  // per-token sliding-window check, eliminating the previous second pass.
  // For tokens < windowSize, shannonEntropy() is called once and reused for
  // both the per-token check and shadow accumulation — no duplicate work.
  //
  // Only accumulate entropy from tokens in the shadow zone [SHADOW_FLOOR, SHADOW_CEILING].
  // Below SHADOW_FLOOR: clearly prose/structural → excluded (no false positives).
  // Above SHADOW_CEILING: caught by per-token check → excluded (redundant).
  // Budget scales with field length: max(25, input.length / 3.0).
  //
  // @limitation 2-fragment attacks evade cumulative (MIN_SHADOW_TOKENS = 3).
  // @limitation Padding evasion: attacker adds legitimate content to inflate budget.
  // @limitation Cross-field splitting: each field has its own budget.
  // @security Audit Finding #8.
  const skipShadow = bodyLimitBytes != null;
  let shadowBits = 0;
  let shadowCount = 0;
  let totalScannedChars = 0;

  for (const token of tokens) {
    // Skip tokens matching structural allow-list prefixes (known-safe high-entropy patterns).
    if (allowlistPrefixes.length > 0 && allowlistPrefixes.some((prefix) => token.startsWith(prefix))) continue;

    if (token.length < MIN_WINDOW) {
      // Tokens too short for sliding window (MIN_CUMULATIVE_WINDOW–MIN_WINDOW-1 chars)
      // can still contribute to the cumulative shadow-zone budget.
      if (!skipShadow && token.length >= MIN_CUMULATIVE_WINDOW) {
        const ent = shannonEntropy(token);
        totalScannedChars += token.length;
        if (ent >= SHADOW_FLOOR && ent <= SHADOW_CEILING) {
          shadowBits += (ent - SHADOW_FLOOR) * token.length;
          shadowCount++;
        }
      }
      continue;
    }

    const isHexOnly = HEX_ONLY_RE.test(token);
    const effectiveThreshold = isHexOnly ? Math.min(HEX_ENTROPY_THRESHOLD, threshold) : threshold;

    // Sliding window scan: prevents padding attacks (e.g. key + "0000000000")
    const windowSize = isHexOnly ? 16 : 32;
    if (token.length < windowSize) {
      // Full-string entropy used for both per-token check and shadow accumulation.
      const tokenEntropy = shannonEntropy(token);
      if (tokenEntropy > effectiveThreshold) {
        return {
          tokenPreview: `${token.slice(0, 12)}… (${token.length} chars)`,
          entropy: Math.round(tokenEntropy * 1000) / 1000,
          field: fieldName,
          tokenPrefix: token.slice(0, 16),
        };
      }
      if (!skipShadow) {
        totalScannedChars += token.length;
        if (tokenEntropy >= SHADOW_FLOOR && tokenEntropy <= SHADOW_CEILING) {
          shadowBits += (tokenEntropy - SHADOW_FLOOR) * token.length;
          shadowCount++;
        }
      }
      continue;
    }

    // Tokens long enough for sliding window: accumulate full-string entropy for
    // the shadow zone (one shannonEntropy call), then run the incremental scan.
    if (!skipShadow) {
      const ent = shannonEntropy(token);
      totalScannedChars += token.length;
      if (ent >= SHADOW_FLOOR && ent <= SHADOW_CEILING) {
        shadowBits += (ent - SHADOW_FLOOR) * token.length;
        shadowCount++;
      }
    }

    const freq = new Map<string, number>();
    let sum_c_log_c = 0;

    const addChar = (ch: string) => {
      const c = (freq.get(ch) ?? 0) + 1;
      freq.set(ch, c);
      if (c > 1) sum_c_log_c -= C_LOG_C_TABLE[c - 1]!;
      sum_c_log_c += C_LOG_C_TABLE[c]!;
    };

    const removeChar = (ch: string) => {
      const c = freq.get(ch);
      if (c === undefined) return;
      sum_c_log_c -= C_LOG_C_TABLE[c]!;
      if (c > 1) {
        sum_c_log_c += C_LOG_C_TABLE[c - 1]!;
        freq.set(ch, c - 1);
      } else {
        freq.delete(ch);
      }
    };

    // Initialize first window
    for (let i = 0; i < windowSize; i++) {
      addChar(token[i]!);
    }

    const log2_L = Math.log2(windowSize);
    let entropy = log2_L - sum_c_log_c / windowSize;

    if (entropy > effectiveThreshold) {
      return {
        tokenPreview: `${token.slice(0, 12)}… (${token.length} chars)`,
        entropy: Math.round(entropy * 1000) / 1000,
        field: fieldName,
        tokenPrefix: token.slice(0, 16),
      };
    }

    // Slide window
    for (let i = 1; i <= token.length - windowSize; i++) {
      const oldChar = token[i - 1]!;
      const newChar = token[i + windowSize - 1]!;

      if (oldChar !== newChar) {
        removeChar(oldChar);
        addChar(newChar);
        entropy = log2_L - sum_c_log_c / windowSize;
      }

      if (entropy > effectiveThreshold) {
        return {
          tokenPreview: `${token.slice(0, 12)}… (${token.length} chars)`,
          entropy: Math.round(entropy * 1000) / 1000,
          field: fieldName,
          tokenPrefix: token.slice(0, 16),
        };
      }
    }
  }

  // ── Shadow-zone cumulative budget check ───────────────────────────────────
  // Entropy was accumulated inline during the loop above; no second pass needed.
  if (!skipShadow) {
    const budget = Math.max(CUMULATIVE_BASE_BUDGET, input.length / CUMULATIVE_FIELD_SCALE);
    if (shadowCount >= MIN_SHADOW_TOKENS && shadowBits > budget) {
      return {
        tokenPreview: `(${shadowCount} fragments, cumulative ${Math.round(shadowBits)} shadow-zone bits)`,
        entropy: Math.round((totalScannedChars > 0 ? shadowBits / totalScannedChars : 0) * 1000) / 1000,
        field: fieldName,
        tokenPrefix: '(cumulative)',
      };
    }
  }

  return null;
}

/**
 * Shannon entropy: H = -Σ p_i · log₂(p_i)
 *
 * Returns bits per character. Maximum for an N-symbol alphabet is log₂(N).
 * For Base64 (64 symbols): max ≈ 6.0 bits/char.
 * For hex (16 symbols):    max ≈ 4.0 bits/char.
 * For ASCII English prose: typically 4.0–4.5 bits/char.
 */
export function shannonEntropy(str: string): number {
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }

  const len = str.length;
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
