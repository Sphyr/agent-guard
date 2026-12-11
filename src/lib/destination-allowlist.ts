// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Per-key destination allowlist — the default-deny egress control.
 *
 * When a key has an allowlist, the gateway forwards a request only if the
 * destination hostname matches an entry. This module owns the two halves that
 * must agree for that to be safe: how entries are validated and canonicalized
 * on write, and how a request hostname is matched on read.
 *
 * ENTRY GRAMMAR (deliberately small — hostname matching is where allowlists fail):
 *   - exact host:        "api.example.com"  matches that host only.
 *   - subdomain wildcard "*.example.com"    matches any host that ends with
 *                        ".example.com". It does NOT match the apex
 *                        "example.com"; list both if both are wanted.
 * Nothing else is accepted: no scheme, port, path, userinfo, IP literal, bare
 * "*", or wildcard in any position but a leading "*.". A wildcard needs at
 * least two labels after it, so "*.com" is rejected.
 *
 * MATCHING is string equality or a suffix test that starts at a dot. The leading
 * dot is what anchors the match to a label boundary: "evilexample.com" does not
 * end with ".example.com", and "example.com.evil.net" does not end with it either.
 * IP-literal destinations never match (entries are hostnames only), so a key with
 * an allowlist cannot reach a raw IP.
 *
 * The request hostname must already be canonical — lowercased, IDNA-encoded and
 * with any trailing root dot stripped. Phase 06 does this (WHATWG URL parse plus
 * the trailing-dot strip); entries are canonicalized the same way here on write.
 *
 * Pure module, no I/O.
 */

export type DestinationAllowlistMode = 'ENFORCE' | 'MONITOR';

export const DESTINATION_ALLOWLIST_MODES: readonly DestinationAllowlistMode[] = ['ENFORCE', 'MONITOR'];

/** Upper bound on entries per key. Keeps the KV session small and matching O(small). */
export const DESTINATION_ALLOWLIST_MAX_ENTRIES = 100;

const MAX_HOSTNAME_LENGTH = 253;
const WILDCARD_PREFIX = '*.';

// One DNS label: letters, digits, hyphen, underscore; no leading or trailing hyphen; 1-63 chars.
// Checked AFTER WHATWG canonicalization, so non-ASCII input has already become punycode.
const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const IPV4_LITERAL_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// Characters that can only appear if the caller passed a URL or host:port instead of a hostname.
const NON_HOSTNAME_CHARS_RE = /[\s/\\:@?#[\]%]/;

export type ParseAllowlistResult = { ok: true; entries: string[] } | { ok: false; error: string };

function canonicalizeHostname(raw: string): string | null {
  if (raw.length === 0 || raw.length > MAX_HOSTNAME_LENGTH) return null;
  if (NON_HOSTNAME_CHARS_RE.test(raw) || raw.includes('*')) return null;
  let host: string;
  try {
    // Same canonicalizer the gateway applies to request URLs: lowercases, applies
    // IDNA, and normalizes numeric IPv4 spellings ("0x7f.1" → "127.0.0.1").
    host = new URL(`https://${raw}/`).hostname;
  } catch {
    return null;
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host.length === 0 || host.length > MAX_HOSTNAME_LENGTH) return null;
  if (IPV4_LITERAL_RE.test(host)) return null;
  const labels = host.split('.');
  if (labels.length < 2) return null;
  if (!labels.every((label) => LABEL_RE.test(label))) return null;
  return host;
}

function canonicalizeEntry(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.startsWith(WILDCARD_PREFIX)) {
    const base = canonicalizeHostname(trimmed.slice(WILDCARD_PREFIX.length));
    return base === null ? null : WILDCARD_PREFIX + base;
  }
  return canonicalizeHostname(trimmed);
}

/**
 * Validates and canonicalizes operator input into storable allowlist entries.
 * Rejects the whole list on the first invalid entry — a partially applied
 * allowlist is worse than a rejected write. Duplicates (after canonicalization)
 * are dropped, first occurrence wins.
 */
export function parseDestinationAllowlist(input: unknown): ParseAllowlistResult {
  if (!Array.isArray(input)) return { ok: false, error: 'destination_allowlist must be an array of hostnames' };
  if (input.length > DESTINATION_ALLOWLIST_MAX_ENTRIES) {
    return { ok: false, error: `destination_allowlist accepts at most ${DESTINATION_ALLOWLIST_MAX_ENTRIES} entries` };
  }
  const entries: string[] = [];
  const seen = new Set<string>();
  for (const raw of input as unknown[]) {
    if (typeof raw !== 'string') return { ok: false, error: 'destination_allowlist entries must be strings' };
    const entry = canonicalizeEntry(raw);
    if (entry === null) {
      return {
        ok: false,
        error: `Invalid destination_allowlist entry "${raw.slice(0, 80)}": use a hostname such as api.example.com, or *.example.com for subdomains. No scheme, port, path or IP address.`,
      };
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      entries.push(entry);
    }
  }
  return { ok: true, entries };
}

/**
 * True when `hostname` matches at least one entry. `hostname` must be canonical
 * (see module header); `entries` must come from parseDestinationAllowlist.
 */
export function matchesDestinationAllowlist(hostname: string, entries: readonly string[]): boolean {
  for (const entry of entries) {
    if (entry.startsWith(WILDCARD_PREFIX)) {
      // entry.slice(1) keeps the leading dot (".example.com"), which pins the
      // suffix test to a label boundary.
      if (hostname.endsWith(entry.slice(1))) return true;
    } else if (hostname === entry) {
      return true;
    }
  }
  return false;
}

export type DecodedAllowlist =
  | { state: 'off' }
  | { state: 'on'; entries: string[] }
  // Stored value exists but is not a valid entry list. Callers must fail closed.
  | { state: 'corrupt' };

/**
 * Decodes the JSON string stored in key_flags.destination_allowlist (and cached
 * in the KV session). null/undefined = no allowlist. Anything that is present
 * but does not round-trip through the validator is 'corrupt': the gateway treats
 * that as deny-all rather than silently turning the control off.
 */
export function decodeDestinationAllowlist(stored: string | null | undefined): DecodedAllowlist {
  if (stored === null || stored === undefined) return { state: 'off' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(stored);
  } catch {
    return { state: 'corrupt' };
  }
  const result = parseDestinationAllowlist(parsed);
  if (!result.ok) return { state: 'corrupt' };
  return { state: 'on', entries: result.entries };
}
