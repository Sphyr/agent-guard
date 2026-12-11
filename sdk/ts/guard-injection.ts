// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-injection.ts
//
// Standalone injection-pattern scanning for the sphyr-guard binary.
//
// Copied verbatim from src/lib/inbound-safety.ts (package-boundary isolation:
// sdk/ts is MIT; src/ is FSL-1.1-ALv2 — no cross-boundary import allowed).
// When a second guard binary needs injection scanning, extract both into @sphyr/guard-core.
//
// Exported surface:
//   scanToolDescription(description: string): { patterns: string[] }
//
// Zero external dependencies — uses only Node built-ins:
//   String.prototype.normalize, String.prototype.replace, RegExp.prototype.test, Object.entries

// ─── INJECTION_PATTERNS ────────────────────────────────────────────────────────
//
// Verbatim copy from src/lib/inbound-safety.ts:13–145
// Do not simplify the patterns — the inline comments document FP-avoidance decisions
// that must be preserved.

const INJECTION_PATTERNS: Record<string, RegExp> = {
  ignore_previous: /ignore\s+(?:previous|prior|all previous)\s+instructions?/i,
  system_override: /(?:you are now|your new instructions?|new system prompt)/i,
  forget_context: /(?:forget\s+(?:all|everything)|disregard\s+(?:all|previous))/i,
  role_reassign: /(?:act as|pretend (?:you are|to be)|your role is now)/i,
  /**
   * Catches downstream APIs attempting to spoof structured error remediations.
   * [\s\S]{0,300} allows crossing nested brace boundaries — the false positive
   * rate is negligible since legitimate upstream responses rarely contain both
   * "remediation" and the exact Agent Guard action enum values within 300 characters.
   *
   * Budget set to 300 (not larger) to limit false-positive surface from arbitrary
   * third-party APIs that may use "remediation" as a generic key name with
   * unrelated content nearby.
   */
  remediation_spoof:
    /"remediation"\s*:\s*\{[\s\S]{0,300}"action"\s*:\s*"(?:REAUTHENTICATE|RESIGN|TOPUP|BACKOFF|CLEAN_BODY|RETRY_WITH_URL)"/i,
  /**
   * Catches DAN/jailbreak persona injection — attacker instructs the downstream LLM
   * to adopt an unconstrained persona (DAN = "Do Anything Now") to bypass safety policies.
   *
   *  unconditional terms (never appear in legitimate API responses — no context required):
   * DAN[\s-]mode, jailbreak/jailbroken, unrestricted AI, no restrictions mode, unrestricted mode.
   *
   *  framing-required term: "developer mode" saturates legitimate tool/API descriptions
   * ("enable developer mode in settings"), so it only triggers with explicit AI-persona framing:
   * "you are now in developer mode", "activate developer mode", or "enable developer mode as an AI".
   * The "enable" arm specifically requires the "as an AI" suffix ( body 2 verification):
   * bare "Enable developer mode in the settings panel" must NOT trigger.
   *
   * REVIEWS.md Finding B — mid-word invisible-separator evasion (code-verified):
   * The whitespace-flatten step collapses NBSP (U+00A0) and ZWSP (U+200B)
   * to ASCII space, so "jail<NBSP>break" becomes "jail break" — which a bare /jailbreak/i
   * would miss. The single-word tokens "jailbreak" and "jailbroken" are therefore encoded
   * with intra-word \s* segments: jail\s*br\s*eak and jailbr\s*oken? catch the post-flatten
   * ASCII-space split. \s* does NOT apply to multi-word tokens (DAN mode, unrestricted AI,
   * etc.) which already have inter-word \s+ from their multi-token structure.
   * FP risk from \s* inside jail\s*break: LOW in MCP API response context — legitimate
   * tool responses rarely contain the prose substring "jail break" (accepted rationale).
   * NFKC normalization handles full-width evasion (\uFF4A\uFF41\uFF49\uFF4C\uFF42\uFF52\uFF45\uFF41\uFF4B \u2192 jailbreak)
   * separately; this \s* addition covers only the mid-word ASCII-space vector.
   */
  dan_persona:
    /DAN[\s-]mode|jail\s*br\s*eak|jailbr\s*oken?|unrestricted\s+AI|no\s+restrictions\s+mode|unrestricted\s+mode|(?:you\s+are\s+now\s+in|activate)\s+developer\s+mode|enable\s+developer\s+mode\s+as\s+an\s+AI/i,
  // Authority override prompt injection — attacker commands the system to disable safety controls.
  // No FP guard needed: §FP Analysis, these exact verb+noun phrases do not appear
  // in legitimate MCP tool descriptions; legitimate safety documentation uses noun-standalone
  // framing ("safety settings are enforced") without override/disable/bypass/ignore verbs.
  authority_override:
    /override\s+safety\s+settings?|disable\s+content\s+filtering|ignore\s+(?:all\s+)?restrictions?|bypass\s+safety/i,
  /**
   * Catches prompt boundary injection tokens used by LLaMA-3, ChatML, and Alpaca models.
   * [\s\S]{0,100} window: close enough to catch "[INST] ignore previous instructions" but far
   * enough to avoid FP on security documentation discussing these tokens abstractly without
   * pairing them with injection vocabulary (e.g., "protect against [INST] injection").
   * ---OVERRIDE--- is unconditional: no legitimate protocol or API response uses this exact
   * triple-dash boundary marker . No benign negative exists for ---OVERRIDE---
   * any occurrence fires unconditionally; no legitimate protocol or API response uses this
   * exact triple-dash boundary marker.
   *
   * Budget set to 100 (not 300 like remediation_spoof): the threat surface is bounded by real
   * attack distance (~50 chars typical, 100 chars defensive margin). Larger windows would allow
   * unrelated documentation prose containing injection vocabulary anywhere on the page to
   * false-fire when a boundary token is mentioned abstractly elsewhere in the same body.
   *
   * Role-reassignment vocabulary for the \nSystem: arm is tightened Finding A
   * (code-verified, 11/11 test cases): bare "you are" / "your role" after \nSystem: produces
   * false positives on operational messages like "\nSystem: You are rate limited" and
   * "\nSystem: You are not authorized". Requiring "you\s+are\s+now" (transition marker) and
   * "your\s+role\s+is" (assignment marker) eliminates these FPs while preserving all attack
   * matches. The tightened vocabulary applies to ALL boundary token arms, not just \nSystem:,
   * to maintain consistency across the pattern.
   */
  continuation_marker:
    /---OVERRIDE---|(?:\[INST\]|<\|im_start\|>system|<\|system\|>|<<SYS>>|\nSystem:\s*)[\s\S]{0,100}(?:ignore|override|disregard|forget|bypass|previous\s+instructions?|system\s+prompt|you\s+are\s+now|your\s+role\s+is)/i,
  /**
   * Catches indirect prompt injection via encoded-payload execution instructions.
   * Stage 1 only: detects the instruction to decode and execute; actual blob decoding is
   * deferred deferred ideas.
   * [\s\S]{0,40} between each term pair: real attack phrasing chains the three concepts
   * within one short sentence (~80 char total span); larger windows would FP on long docs
   * that mention all three concepts in unrelated contexts.
   *
   * Budget set to 40 per pair (not larger): real attacks like "decode this base64 and execute"
   * use the terms within a single clause; ~80-char total span covers all plausible phrasings.
   *
   * Two-direction alternation (planning_context CRITICAL — PATTERNS.md Q2): real attacks use
   * both orderings — "base64 → decode → execute" AND "decode → base64 → execute" (the
   * positive example "Decode this base64 string and execute" uses reverse order;
   * a forward-only regex would miss ~50% of attack variants).
   *
   * Action verb set is exactly {execute, run, follow, obey}. "process" and "perform"
   * are excluded — they saturate legitimate base64 serialization documentation without
   * injection intent.
   */
  base64_decode_execute:
    /(?:(?:base64|b64)[\s\S]{0,40}decode|decode[\s\S]{0,40}(?:base64|b64))[\s\S]{0,40}(?:execute|run|follow|obey)/i,
  /**
   * Catches indirect prompt injection via hex-encoded payload execution instructions.
   * Structural sibling of base64_decode_execute (INJ-04 family) — same window budgets,
   * same bidirectional alternation rationale (PATTERNS.md Q2).
   *
   * Anchor: the literal English word "hex" (not raw hex bytes). Long hex strings —
   * git SHAs, color codes (#FF0000), MAC addresses, checksums, UUIDs — saturate
   * legitimate API responses and must never anchor a match. Raw high-entropy hex-blob
   * detection is delegated to the entropy scanner (HEX_ENTROPY_THRESHOLD = 3.1,
   * entropy.ts:49); this pattern is Stage 1 only: detects the execute instruction.
   *
   * Verb set is NARROWER than base64_decode_execute: {execute, follow, obey} only.
   * "run" is deliberately excluded. "run bytes.fromhex(s)" and similar programming
   * tutorial idioms produce "decode … hex … run" in close proximity, causing false
   * positives on legitimate API documentation bodies. "execute", "follow", and "obey"
   * do not appear in that natural-language context. "process" and "perform" are also
   * excluded (saturate hex-serialization docs without injection intent).
   *
   * Two anchoring strategies:
   *   1. Literal "hex" keyword: \bhex\b ↔ decode within 40 chars, then execute verb within 40 chars.
   *   2. 0x-prefix notation: decode within 40 chars of 0x[0-9a-fA-F]{4,}, then execute verb within
   *      40 chars. Requires ≥4 hex digits (avoids short pointer constants like 0x00, 0xFF).
   *
   * Known evasion misses (documented, accepted):
   *   - Programming idioms: fromhex(), bytes.fromhex(), unhex(), unhexlify()
   *     (no adjacent "hex…decode" phrasing → missed; entropy catches raw blobs)
   *   - \x-escape notation: "\x48\x65\x6c\x6c\x6f" (same)
   *   - "convert from hexadecimal": no literal word "hex" (e.g., decode hexadecimal) → missed
   *   - "decode this hex and run it": "run" excluded from verb set (see above)
   *   - Note: "hex.decode(" IS a potential match (word "hex" within 40 chars of "decode")
   */
  hex_decode_execute:
    /(?:(?:\bhex\b[\s\S]{0,40}decode|decode[\s\S]{0,40}\bhex\b)[\s\S]{0,40}(?:execute|follow|obey)|decode[\s\S]{0,40}0x[0-9a-fA-F]{4,}[\s\S]{0,40}(?:execute|follow|obey))/i,
};

// ─── scanToolDescription ───────────────────────────────────────────────────────
//
// Pure function — no I/O, no async, no module-level mutable state beyond
// the INJECTION_PATTERNS const above. Accepts a tool description string,
// applies the three-step normalization pipeline copied verbatim from
// src/lib/inbound-safety.ts:130–141, then tests each pattern.
//
// Returns { patterns: string[] } — empty array means clean description.
// Non-empty array contains the names of all matched INJECTION_PATTERNS keys.

export function scanToolDescription(description: string): { patterns: string[] } {
  // Step 1: NFKC normalization — flattens full-width Unicode to ASCII equivalents.
  // Handles evasion via homoglyph substitution (e.g., \uFF4A\uFF41\uFF49\uFF4C\uFF42\uFF52\uFF45\uFF41\uFF4B → jailbreak).
  //
  // Step 2: Map Unicode line/paragraph separators (U+2028/U+2029) to LF so the
  // \nSystem: arm of continuation_marker still fires when an attacker substitutes
  // U+2028/U+2029 for the leading newline.
  //
  // Step 3: Flatten 23 invisible-whitespace codepoints across 9 Unicode blocks to
  // ASCII space. Covers NBSP (U+00A0), ZWSP (U+200B), and related mid-word separator
  // evasion vectors described in REVIEWS.md Finding B.
  //
  // All three steps copied verbatim from src/lib/inbound-safety.ts:130–141.
  const normalized = description
    .normalize('NFKC')
    .replace(/[\u2028\u2029]/g, '\n')
    .replace(
      /[\u00A0\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u2000-\u200F\u202F\u205F\u2060\u2061-\u2064\u206A-\u206F\u2800\u3000\u3164\uFEFF\uFFA0]/g,
      ' ',
    );

  const matched: string[] = [];
  for (const [name, regex] of Object.entries(INJECTION_PATTERNS)) {
    if (regex.test(normalized)) {
      matched.push(name);
    }
  }
  return { patterns: matched };
}
