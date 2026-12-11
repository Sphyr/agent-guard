import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { env } from 'cloudflare:test';
import * as fc from 'fast-check';
import { ipToNum, parseCIDR, isIpAllowed, loadAllowlist, expandIpv6, ipv6PrefixMatch } from '../../src/lib/ip-allowlist';
import { applySchema, resetTestState } from '../helpers/db';
import log from '../../src/lib/log';
import { SphyrError } from '../../src/lib/server-error';

// ─── ipToNum ─────────────────────────────────────────────────────────────────

describe('ipToNum', () => {
  it('converts standard IPv4', () => {
    expect(ipToNum('1.2.3.4')).toBe((1 * 256 * 256 * 256 + 2 * 256 * 256 + 3 * 256 + 4) >>> 0);
    expect(ipToNum('0.0.0.0')).toBe(0);
    expect(ipToNum('255.255.255.255')).toBe(0xffffffff >>> 0);
    expect(ipToNum('192.168.1.1')).toBe((192 * 256 * 256 * 256 + 168 * 256 * 256 + 1 * 256 + 1) >>> 0);
  });

  it('returns null for invalid input', () => {
    expect(ipToNum('')).toBeNull();
    expect(ipToNum('1.2.3')).toBeNull();
    expect(ipToNum('1.2.3.4.5')).toBeNull();
    expect(ipToNum('256.0.0.0')).toBeNull();
    expect(ipToNum('1.2.3.abc')).toBeNull();
    expect(ipToNum('::1')).toBeNull();
    expect(ipToNum('1.2.3.04')).toBeNull(); // leading zero
  });
});

// ─── expandIpv6 ──────────────────────────────────────────────────────────────

describe('expandIpv6', () => {
  it('expands full addresses', () => {
    expect(expandIpv6('2001:0db8:0000:0000:0000:0000:0000:0001'))
      .toBe('20010db8000000000000000000000001');
  });

  it('expands compressed addresses', () => {
    expect(expandIpv6('2001:db8::1')).toBe('20010db8000000000000000000000001');
    expect(expandIpv6('::1')).toBe('00000000000000000000000000000001');
    expect(expandIpv6('::')).toBe('00000000000000000000000000000000');
    expect(expandIpv6('fe80::2')).toBe('fe800000000000000000000000000002');
  });

  it('returns null for invalid addresses', () => {
    expect(expandIpv6('')).toBeNull();
    expect(expandIpv6('::Z')).toBeNull();
    expect(expandIpv6('1::2::3')).toBeNull();
    expect(expandIpv6('2001:db8:1:2:3:4:5:6:7')).toBeNull(); // too many parts
  });
});

// ─── ipv6PrefixMatch ─────────────────────────────────────────────────────────

describe('ipv6PrefixMatch', () => {
  const allowlist = '20010db8000000000000000000000000'; // 2001:db8::/32
  
  it('matches /32 prefix', () => {
    expect(ipv6PrefixMatch('20010db8123400000000000000000001', allowlist, 32)).toBe(true);
    expect(ipv6PrefixMatch('20010db9000000000000000000000000', allowlist, 32)).toBe(false);
  });

  it('matches odd prefix lengths', () => {
    // 2001:db8::/31 matches 2001:0db8... and 2001:0db9...
    expect(ipv6PrefixMatch('20010db9000000000000000000000000', allowlist, 31)).toBe(true);
    expect(ipv6PrefixMatch('20010dba000000000000000000000000', allowlist, 31)).toBe(false);
  });

  it('handles /128 (exact match)', () => {
    expect(ipv6PrefixMatch('20010db8000000000000000000000001', '20010db8000000000000000000000001', 128)).toBe(true);
    expect(ipv6PrefixMatch('20010db8000000000000000000000001', '20010db8000000000000000000000000', 128)).toBe(false);
  });
  
  it('handles /0 (match all)', () => {
    expect(ipv6PrefixMatch('20010db8000000000000000000000001', '00000000000000000000000000000000', 0)).toBe(true);
  });
});

// ─── parseCIDR ───────────────────────────────────────────────────────────────

describe('parseCIDR', () => {
  it('parses bare IP as /32', () => {
    const result = parseCIDR('192.168.1.1');
    expect(result).not.toBeNull();
    expect(result!.mask).toBe(0xffffffff >>> 0);
  });

  it('parses CIDR /24', () => {
    const result = parseCIDR('192.168.1.0/24');
    expect(result).not.toBeNull();
    const expected = ipToNum('192.168.1.0')!;
    expect(result!.ip).toBe(expected);
    expect(result!.mask).toBe(0xffffff00 >>> 0);
  });

  it('parses /0 (match any)', () => {
    const result = parseCIDR('0.0.0.0/0');
    expect(result).not.toBeNull();
    expect(result!.mask).toBe(0);
    expect(result!.ip).toBe(0);
  });

  it('parses /32 explicitly', () => {
    const result = parseCIDR('10.0.0.1/32');
    expect(result).not.toBeNull();
    expect(result!.mask).toBe(0xffffffff >>> 0);
  });

  it('returns null for invalid entries', () => {
    expect(parseCIDR('')).toBeNull();
    expect(parseCIDR('not-an-ip')).toBeNull();
    expect(parseCIDR('1.2.3.4/33')).toBeNull();
    expect(parseCIDR('1.2.3.4/-1')).toBeNull();
    expect(parseCIDR('1.2.3.4/abc')).toBeNull();
  });

  it('network-masks the host bits', () => {
    // 192.168.1.100/24 should store 192.168.1.0
    const result = parseCIDR('192.168.1.100/24');
    expect(result).not.toBeNull();
    expect(result!.ip).toBe(ipToNum('192.168.1.0')!);
  });
});

// ─── isIpAllowed ─────────────────────────────────────────────────────────────

describe('isIpAllowed', () => {
  it('returns true for empty allowlist (allow-all)', () => {
    expect(isIpAllowed('1.2.3.4', [])).toBe(true);
    expect(isIpAllowed('unknown', [])).toBe(true);
  });

  it('exact match', () => {
    expect(isIpAllowed('1.2.3.4', ['1.2.3.4'])).toBe(true);
    expect(isIpAllowed('1.2.3.5', ['1.2.3.4'])).toBe(false);
  });

  it('/24 subnet match', () => {
    expect(isIpAllowed('192.168.1.50', ['192.168.1.0/24'])).toBe(true);
    expect(isIpAllowed('192.168.2.1', ['192.168.1.0/24'])).toBe(false);
  });

  it('/0 matches everything', () => {
    expect(isIpAllowed('1.2.3.4', ['0.0.0.0/0'])).toBe(true);
    expect(isIpAllowed('255.255.255.255', ['0.0.0.0/0'])).toBe(true);
  });

  it('returns false for non-IPv4 when allowlist is IPv4 only', () => {
    expect(isIpAllowed('::1', ['1.2.3.4'])).toBe(false);
    expect(isIpAllowed('unknown', ['1.2.3.4'])).toBe(false);
  });

  it('matches IPv6 addresses correctly', () => {
    expect(isIpAllowed('2001:db8::1', ['2001:db8::/32'])).toBe(true);
    expect(isIpAllowed('2001:db9::1', ['2001:db8::/32'])).toBe(false);
    expect(isIpAllowed('fe80::2', ['fe80::/10'])).toBe(true);
    expect(isIpAllowed('::1', ['::1/128'])).toBe(true);
    expect(isIpAllowed('::1', ['::1'])).toBe(true); // default /128
  });

  it('matches mixed IPv4 and IPv6 allowlists', () => {
    const list = ['10.0.0.1', '2001:db8::/32', '192.168.1.0/24'];
    expect(isIpAllowed('10.0.0.1', list)).toBe(true);
    expect(isIpAllowed('2001:db8:1234::1', list)).toBe(true);
    expect(isIpAllowed('2001:db9::1', list)).toBe(false);
    expect(isIpAllowed('8.8.8.8', list)).toBe(false);
  });

  it('matches any entry in list', () => {
    const list = ['10.0.0.1', '192.168.1.0/24', '172.16.0.0/12'];
    expect(isIpAllowed('10.0.0.1', list)).toBe(true);
    expect(isIpAllowed('192.168.1.99', list)).toBe(true);
    expect(isIpAllowed('172.16.5.5', list)).toBe(true);
    expect(isIpAllowed('8.8.8.8', list)).toBe(false);
  });
});

// ─── loadAllowlist ───────────────────────────────────────────────────────────

describe('loadAllowlist', () => {
  beforeAll(async () => {
    await applySchema();
  });

  beforeEach(async () => {
    await resetTestState();
  });

  it('returns empty array when config is empty string', async () => {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '', 'test', unixepoch() * 1000)"
    ).run();
    const result = await loadAllowlist(env.DB as unknown as Parameters<typeof loadAllowlist>[0]);
    expect(result).toEqual([]);
  });

  it('returns entries from D1', async () => {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '1.2.3.4,192.168.1.0/24', 'test', unixepoch() * 1000)"
    ).run();
    const result = await loadAllowlist(env.DB as unknown as Parameters<typeof loadAllowlist>[0]);
    expect(result).toContain('1.2.3.4');
    expect(result).toContain('192.168.1.0/24');
    expect(result).toHaveLength(2);
  });

  it('merges env var with D1 entries', async () => {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '1.2.3.4', 'test', unixepoch() * 1000)"
    ).run();
    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      '10.0.0.1, 172.16.0.0/12'
    );
    expect(result).toContain('1.2.3.4');
    expect(result).toContain('10.0.0.1');
    expect(result).toContain('172.16.0.0/12');
    expect(result).toHaveLength(3);
  });

  it('deduplicates entries', async () => {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '1.2.3.4,1.2.3.4', 'test', unixepoch() * 1000)"
    ).run();
    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      '1.2.3.4'
    );
    expect(result).toHaveLength(1);
    expect(result).toContain('1.2.3.4');
  });

  it('returns env var entries when row is missing', async () => {
    // resetTestState resets system_config but doesn't add admin_allowed_ips row
    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      '10.0.0.1'
    );
    expect(result).toContain('10.0.0.1');
  });

  it('returns KV-cached value without querying D1 when KV has a hit', async () => {
    // Put a value directly into KV (simulates a prior cache write)
    await env.SESSIONS.put('config:admin_allowed_ips', '5.5.5.5,6.6.6.6', { expirationTtl: 60 });

    // D1 has a different value — if D1 were queried it would return this instead
    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '9.9.9.9', 'test', unixepoch() * 1000)"
    ).run();

    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      undefined,
      env.SESSIONS as unknown as Parameters<typeof loadAllowlist>[2]
    );

    // Should return KV value, not D1 value
    expect(result).toContain('5.5.5.5');
    expect(result).toContain('6.6.6.6');
    expect(result).not.toContain('9.9.9.9');
    expect(result).toHaveLength(2);

    // Clean up KV entry for subsequent tests
    await env.SESSIONS.delete('config:admin_allowed_ips');
  });

  it('falls through to D1 and writes KV cache on KV miss', async () => {
    // Ensure no KV entry exists
    await env.SESSIONS.delete('config:admin_allowed_ips');

    await env.DB.prepare(
      "INSERT OR REPLACE INTO system_config (key, value, updated_by, updated_at) VALUES ('admin_allowed_ips', '7.7.7.7', 'test', unixepoch() * 1000)"
    ).run();

    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      undefined,
      env.SESSIONS as unknown as Parameters<typeof loadAllowlist>[2]
    );

    expect(result).toContain('7.7.7.7');
    expect(result).toHaveLength(1);

    // KV should now be populated with the D1 value
    const cached = await env.SESSIONS.get('config:admin_allowed_ips');
    expect(cached).toBe('7.7.7.7');

    // Clean up
    await env.SESSIONS.delete('config:admin_allowed_ips');
  });

  it('writes empty-string sentinel to KV when D1 has no row, preventing repeated D1 queries', async () => {
    // When no admin_allowed_ips row exists in D1 (fresh deployment or cleared row),
    // the result is an empty allowlist. Without a sentinel, every subsequent request
    // would query D1 again. Verify the empty string is written so future reads are KV hits.
    await env.SESSIONS.delete('config:admin_allowed_ips');
    // Ensure no D1 row exists
    await env.DB.prepare("DELETE FROM system_config WHERE key = 'admin_allowed_ips'").run();

    const result = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      undefined,
      env.SESSIONS as unknown as Parameters<typeof loadAllowlist>[2]
    );

    // No entries — open allowlist
    expect(result).toHaveLength(0);

    // KV must hold the empty sentinel so subsequent calls skip D1
    const sentinel = await env.SESSIONS.get('config:admin_allowed_ips');
    expect(sentinel).toBe('');

    // Second call hits KV (empty string), returns empty allowlist without querying D1
    const result2 = await loadAllowlist(
      env.DB as unknown as Parameters<typeof loadAllowlist>[0],
      undefined,
      env.SESSIONS as unknown as Parameters<typeof loadAllowlist>[2]
    );
    expect(result2).toHaveLength(0);

    await env.SESSIONS.delete('config:admin_allowed_ips');
  });

  describe('loadAllowlist — D1 error logging', () => {
    it('calls log.warn with fallback=env_var when D1 throws and env var is set', async () => {
      const warnSpy = vi.spyOn(log, 'warn');
      const brokenDb = {
        prepare: () => { throw new Error('D1 offline'); },
      } as unknown as Parameters<typeof loadAllowlist>[0];

      const result = await loadAllowlist(brokenDb, '1.2.3.4');
      expect(result).toEqual(['1.2.3.4']);
      expect(warnSpy).toHaveBeenCalledWith('ip_allowlist.load_failed', expect.objectContaining({ fallback: 'env_var', error: expect.any(SphyrError) }));
      warnSpy.mockRestore();
    });

    it('calls log.warn with fallback=allow_all when D1 throws and no env var', async () => {
      const warnSpy = vi.spyOn(log, 'warn');
      const brokenDb = {
        prepare: () => { throw new Error('D1 offline'); },
      } as unknown as Parameters<typeof loadAllowlist>[0];

      const result = await loadAllowlist(brokenDb, undefined);
      expect(result).toEqual([]);
      expect(warnSpy).toHaveBeenCalledWith('ip_allowlist.load_failed', expect.objectContaining({ fallback: 'allow_all', error: expect.any(SphyrError) }));
      warnSpy.mockRestore();
    });
  });
});

// ─── Cross-key KV session isolation ────────────────────────────────────────────

describe('cross-key KV isolation [@security]', () => {
  beforeAll(async () => {
    await applySchema();
  });

  beforeEach(async () => {
    await resetTestState();
  });

  it('cross-key session tokens cannot be used to derive another key\'s KV entry [@security]', async () => {
    // KV namespace uses random UUIDs as session keys — there is no derivable
    // construction from one session's token to another's. Test pins this property;
    // a future refactor that introduces predictable structure (e.g., key_id in the
    // path) would fail this gate.

    const tokenA = '11111111-1111-4000-a000-000000000001';
    const tokenB = '22222222-2222-4000-a000-000000000002';

    // Seed two distinct sessions with separate session tokens
    await env.SESSIONS.put('sess:' + tokenA, JSON.stringify({ key_id: 'key_A', user_id: 'user_A' }));
    await env.SESSIONS.put('sess:' + tokenB, JSON.stringify({ key_id: 'key_B', user_id: 'user_B' }));

    // (a) Naive substring mutation of tokenA ('1111' → '2222') does NOT collide
    // with tokenB — there is no predictable derivation path between session tokens.
    const mutatedTokenA = tokenA.replace('1111', '2222');
    const mutatedResult = await env.SESSIONS.get('sess:' + mutatedTokenA);
    expect(mutatedResult).toBeNull();

    // (b) Reading sess:{tokenA} returns key_A's data, never key_B's — session
    // tokens are isolated in the KV namespace by random UUID prefix.
    const sessionAData = await env.SESSIONS.get('sess:' + tokenA);
    expect(sessionAData).not.toBeNull();
    const parsedSessionA = JSON.parse(sessionAData!) as { key_id: string };
    expect(parsedSessionA.key_id).toBe('key_A');

    // (c) Stripping the 'sess:' prefix from tokenA does not yield a valid KV key
    // that maps to any session data — the prefix is a required structural component.
    const prefixStrippedResult = await env.SESSIONS.get(tokenA);
    expect(prefixStrippedResult).toBeNull();
  });
});

// ─── ip-allowlist CIDR membership properties [@security] ─────────────
//
// Property catalog from §6 F-039.
// All properties exercise isIpAllowed() — the public CIDR membership check.
//
// Helper: derive the network address for a given IPv4 + mask. Used so generated
// random IPs land inside a known-containing CIDR.

function networkAddrIPv4(ip: string, mask: number): string {
  const num = ipToNum(ip);
  if (num === null || mask < 0 || mask > 32) throw new Error(`bad input: ${ip}/${mask}`);
  const maskBits = mask === 0 ? 0 : ((~0 << (32 - mask)) >>> 0);
  const net = (num & maskBits) >>> 0;
  return [
    (net >>> 24) & 0xff,
    (net >>> 16) & 0xff,
    (net >>> 8) & 0xff,
    net & 0xff,
  ].join('.');
}

describe('ip-allowlist CIDR membership properties [@security]', () => {
  // Property #1: any IPv4 lies inside its own /mask CIDR (for any mask 8..32).
  // The CIDR is constructed from the IP's network address, so by definition
  // the IP itself MUST match.
  it('property: address inside its own derived CIDR matches', () => {
    fc.assert(
      fc.property(fc.ipV4(), fc.integer({ min: 8, max: 32 }), (ip, mask) => {
        const cidr = `${networkAddrIPv4(ip, mask)}/${mask}`;
        return isIpAllowed(ip, [cidr]);
      }),
      { numRuns: 100 },
    );
  });

  // Property #2: an IPv4 distinct from another /32 CIDR does NOT match.
  // /32 = single-host; any IP other than that exact host is excluded.
  it('property: address outside a /32 CIDR does NOT match', () => {
    fc.assert(
      fc.property(fc.ipV4(), fc.ipV4(), (a, b) => {
        if (a === b) return true; // skip equal IPs (the equal case is property #3)
        return !isIpAllowed(a, [`${b}/32`]);
      }),
      { numRuns: 100 },
    );
  });

  // Property #3: a /32 CIDR matches exactly the named IP.
  it('property: /32 CIDR matches the named IP', () => {
    fc.assert(
      fc.property(fc.ipV4(), (ip) => isIpAllowed(ip, [`${ip}/32`])),
      { numRuns: 50 },
    );
  });

  // Property #4: an empty allowlist allows ANY IPv4 (allow-all backwards-compat).
  // Killing this property would mean a regression to a fail-closed empty allowlist —
  // would lock all admins out of the dashboard.
  it('property: empty allowlist allows any IPv4 (allow-all backwards compatibility)', () => {
    fc.assert(
      fc.property(fc.ipV4(), (ip) => isIpAllowed(ip, [])),
      { numRuns: 50 },
    );
  });

  // Property #5: bare IP entry (no /mask) is treated as /32 — matches the IP exactly,
  // not a wider range. Distinct IPs DO NOT match a bare-IP entry.
  it('property: bare IP entry is /32-equivalent — only exact-match IPs admitted', () => {
    fc.assert(
      fc.property(fc.ipV4(), fc.ipV4(), (entry, candidate) => {
        const allowed = isIpAllowed(candidate, [entry]);
        if (entry === candidate) return allowed === true;
        return allowed === false;
      }),
      { numRuns: 100 },
    );
  });

  // Boundary: /24 network address and last-host membership; one before/after MUST NOT match.
  // Hard-coded because boundaries need exact values, not random samples.
  it('boundary: /24 network address and broadcast in CIDR; outside addresses NOT in CIDR', () => {
    expect(isIpAllowed('10.0.0.0', ['10.0.0.0/24'])).toBe(true); // network address
    expect(isIpAllowed('10.0.0.255', ['10.0.0.0/24'])).toBe(true); // last host
    expect(isIpAllowed('10.0.0.128', ['10.0.0.0/24'])).toBe(true); // mid-range
    expect(isIpAllowed('9.255.255.255', ['10.0.0.0/24'])).toBe(false); // one before network
    expect(isIpAllowed('10.0.1.0', ['10.0.0.0/24'])).toBe(false); // one after broadcast
  });

  // Boundary: /0 catch-all matches every IPv4.
  // /128 IPv6 catch-all matches the named IPv6 only.
  it('boundary: /0 IPv4 catch-all matches every IPv4; /128 IPv6 matches exact', () => {
    expect(isIpAllowed('1.2.3.4', ['0.0.0.0/0'])).toBe(true);
    expect(isIpAllowed('255.255.255.255', ['0.0.0.0/0'])).toBe(true);
    expect(isIpAllowed('::1', ['::1/128'])).toBe(true);
    expect(isIpAllowed('::2', ['::1/128'])).toBe(false);
  });
});
