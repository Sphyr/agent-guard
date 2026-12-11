import { describe, it, expect } from 'vitest';
import {
  DESTINATION_ALLOWLIST_MAX_ENTRIES,
  decodeDestinationAllowlist,
  matchesDestinationAllowlist,
  parseDestinationAllowlist,
} from '../../src/lib/destination-allowlist';

/** Parses and returns entries, failing the test loudly if the input is rejected. */
function entriesOf(input: unknown): string[] {
  const result = parseDestinationAllowlist(input);
  if (!result.ok) throw new Error(`expected a valid allowlist, got: ${result.error}`);
  return result.entries;
}

describe('parseDestinationAllowlist — accepted entries', () => {
  it('keeps exact hosts and subdomain wildcards', () => {
    expect(entriesOf(['api.example.com', '*.example.org'])).toEqual(['api.example.com', '*.example.org']);
  });

  it('canonicalizes case, surrounding whitespace and a trailing root dot', () => {
    expect(entriesOf(['  API.Example.COM  ', 'example.net.', '*.Example.ORG'])).toEqual([
      'api.example.com',
      'example.net',
      '*.example.org',
    ]);
  });

  it('stores internationalized names as punycode, the form request hostnames arrive in', () => {
    expect(entriesOf(['bücher.example'])).toEqual(['xn--bcher-kva.example']);
  });

  it('drops duplicates after canonicalization, first occurrence wins', () => {
    expect(entriesOf(['a.example.com', 'A.EXAMPLE.COM', 'b.example.com', 'a.example.com.'])).toEqual([
      'a.example.com',
      'b.example.com',
    ]);
  });

  it('accepts an empty list (allowlist on, nothing allowed)', () => {
    expect(entriesOf([])).toEqual([]);
  });

  it(`accepts exactly ${DESTINATION_ALLOWLIST_MAX_ENTRIES} entries`, () => {
    const max = Array.from({ length: DESTINATION_ALLOWLIST_MAX_ENTRIES }, (_, i) => `h${i}.example.com`);
    expect(entriesOf(max)).toHaveLength(DESTINATION_ALLOWLIST_MAX_ENTRIES);
  });
});

describe('parseDestinationAllowlist — rejected input [@security]', () => {
  // Each of these would either widen the allowlist beyond what the operator can
  // reason about, or can never match a request hostname and so would mislead.
  const REJECTED: ReadonlyArray<[label: string, entry: unknown]> = [
    ['bare wildcard', '*'],
    ['wildcard over a whole TLD', '*.com'],
    ['wildcard in the middle', 'api.*.example.com'],
    ['wildcard as a label prefix', '*api.example.com'],
    ['double wildcard', '*.*.example.com'],
    ['trailing wildcard', 'example.*'],
    ['scheme', 'https://api.example.com'],
    ['path', 'api.example.com/v1'],
    ['port', 'api.example.com:8443'],
    ['userinfo', 'user@api.example.com'],
    ['query', 'api.example.com?x=1'],
    ['fragment', 'api.example.com#x'],
    ['percent-encoding', 'api%2eexample.com'],
    ['IPv4 literal', '93.184.216.34'],
    ['IPv4 literal in hex form', '0x5d.0xb8.0xd8.0x22'],
    ['IPv6 literal', '[2606:2800:220:1:248:1893:25c8:1946]'],
    ['single label', 'localhost'],
    ['empty string', ''],
    ['whitespace only', '   '],
    ['embedded space', 'api example.com'],
    ['label with leading hyphen', '-api.example.com'],
    ['empty label', 'api..example.com'],
    ['non-string entry', 42],
    ['null entry', null],
  ];

  it.each(REJECTED)('rejects %s', (_label, entry) => {
    const result = parseDestinationAllowlist(['ok.example.com', entry]);
    expect(result.ok).toBe(false);
  });

  it('rejects a non-array value', () => {
    expect(parseDestinationAllowlist('api.example.com')).toEqual({
      ok: false,
      error: 'destination_allowlist must be an array of hostnames',
    });
  });

  it(`rejects more than ${DESTINATION_ALLOWLIST_MAX_ENTRIES} entries`, () => {
    const tooMany = Array.from({ length: DESTINATION_ALLOWLIST_MAX_ENTRIES + 1 }, (_, i) => `h${i}.example.com`);
    expect(parseDestinationAllowlist(tooMany)).toEqual({
      ok: false,
      error: `destination_allowlist accepts at most ${DESTINATION_ALLOWLIST_MAX_ENTRIES} entries`,
    });
  });

  it('names the offending entry in the error so the operator can fix it', () => {
    const result = parseDestinationAllowlist(['https://api.example.com']);
    expect(result).toEqual({
      ok: false,
      error:
        'Invalid destination_allowlist entry "https://api.example.com": use a hostname such as api.example.com, or *.example.com for subdomains. No scheme, port, path or IP address.',
    });
  });
});

describe('matchesDestinationAllowlist [@security]', () => {
  const ENTRIES = entriesOf(['api.example.com', '*.example.org']);

  it('matches an exact entry', () => {
    expect(matchesDestinationAllowlist('api.example.com', ENTRIES)).toBe(true);
  });

  it('matches one and several labels under a wildcard', () => {
    expect(matchesDestinationAllowlist('a.example.org', ENTRIES)).toBe(true);
    expect(matchesDestinationAllowlist('a.b.c.example.org', ENTRIES)).toBe(true);
  });

  // The hostname-confusion class (same family as F-22): each of these shares a
  // prefix or suffix with an allowed name and must NOT match.
  const CONFUSABLE: readonly string[] = [
    'api.example.com.attacker.net', // allowed name as a prefix
    'evilapi.example.com', // exact entry is not a suffix rule
    'sub.api.example.com', // exact entry does not cover subdomains
    'example.com', // parent of an exact entry
    'example.org', // apex is not covered by *.example.org
    'notexample.org', // suffix without a label boundary
    'example.org.attacker.net', // wildcard base as a prefix
    'a.example.org.attacker.net',
    'xn--exmple-cua.org', // homograph of example.org in punycode
    '93.184.216.34', // IP literal
    '[2606:2800:220:1:248:1893:25c8:1946]',
  ];

  it('rejects every confusable hostname', () => {
    expect(CONFUSABLE).toHaveLength(11);
    for (const host of CONFUSABLE) {
      expect(matchesDestinationAllowlist(host, ENTRIES), host).toBe(false);
    }
  });

  it('matches nothing against an empty list', () => {
    expect(matchesDestinationAllowlist('api.example.com', [])).toBe(false);
  });
});

describe('decodeDestinationAllowlist', () => {
  it('reports off for null and undefined', () => {
    expect(decodeDestinationAllowlist(null)).toEqual({ state: 'off' });
    expect(decodeDestinationAllowlist(undefined)).toEqual({ state: 'off' });
  });

  it('decodes a stored canonical list', () => {
    expect(decodeDestinationAllowlist('["api.example.com","*.example.org"]')).toEqual({
      state: 'on',
      entries: ['api.example.com', '*.example.org'],
    });
  });

  it('decodes an empty stored list as on with no entries', () => {
    expect(decodeDestinationAllowlist('[]')).toEqual({ state: 'on', entries: [] });
  });

  // Fail-closed contract: a present-but-unreadable value must never decode to 'off'.
  it.each([
    ['invalid JSON', 'not json'],
    ['empty string', ''],
    ['a JSON object', '{"hosts":["api.example.com"]}'],
    ['a JSON string', '"api.example.com"'],
    ['a list holding an invalid entry', '["api.example.com","*"]'],
    ['JSON null', 'null'],
  ])('reports corrupt for %s [@security]', (_label, stored) => {
    expect(decodeDestinationAllowlist(stored)).toEqual({ state: 'corrupt' });
  });
});
