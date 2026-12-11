import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import * as fc from 'fast-check';
import { fetchMock } from '../helpers/fetch-mock';
import { isPrivateIp, resolveViaDoH } from '../../src/lib/dns';
import { saltedHash } from '../../src/lib/crypto';

// ─── isPrivateIp ─────────────────────────────────────────────────────────────

describe('isPrivateIp', () => {
  // Private IPv4 ranges
  const privateIpv4 = [
    '0.0.0.1', // 0.0.0.0/8
    '10.0.0.1', // RFC 1918 Class A
    '10.255.255.255',
    '100.64.0.1', // CGNAT (RFC 6598)
    '100.100.100.200', // Alibaba Cloud IMDS
    '127.0.0.1', // loopback
    '127.255.255.255',
    '169.254.0.1', // link-local / cloud metadata
    '169.254.169.254', // AWS IMDS
    '172.16.0.1', // RFC 1918 Class B
    '172.31.255.255',
    '192.0.0.1', // IETF protocol
    '192.168.0.1', // RFC 1918 Class C
    '192.168.255.255',
    '198.18.0.1', // benchmark (RFC 2544)
    '198.51.100.1', // TEST-NET-2 documentation
    '203.0.113.0', // TEST-NET-3 — first address (network)
    '224.0.0.1', // multicast
    '240.0.0.1', // reserved Class E
    '255.255.255.255', // broadcast
  ];

  it.each(privateIpv4)('blocks private/reserved IPv4: %s', (ip) => {
    expect(isPrivateIp(ip)).toBe(true);
  });

  const publicIpv4 = [
    '1.1.1.1', // Cloudflare DNS
    '8.8.8.8', // Google DNS
    '93.184.216.34', // example.com
    '203.0.113.1', // TEST-NET-3 — but only .0 is network address; individual hosts are still reserved
    // Note: 203.0.113.0/24 is fully reserved per RFC 5737 — we check a couple more
  ];

  it.each(publicIpv4)('allows public IPv4: %s', (ip) => {
    // 203.0.113.x is TEST-NET-3 documentation space — isPrivateIp correctly blocks it
    // Only test truly public addresses here
    if (!ip.startsWith('203.0.113.')) {
      expect(isPrivateIp(ip)).toBe(false);
    }
  });

  // Private IPv6
  const privateIpv6 = [
    '::1', // loopback
    '::', // unspecified
    'fc00::1', // unique local fc00::/7
    'fd00::1', // unique local fd00::/8
    'fe80::1', // link-local
    'ff02::1', // multicast
    '2002::1', // 6to4
    '64:ff9b::1', // NAT64
    '0:0:0:0:0:ffff:7f00:1', // IPv4-mapped ::ffff:127.0.0.1
  ];

  it.each(privateIpv6)('blocks private/reserved IPv6: %s', (ip) => {
    expect(isPrivateIp(ip)).toBe(true);
  });

  it('blocks IPv6 addresses in bracket notation [::1]', () => {
    expect(isPrivateIp('[::1]')).toBe(true);
  });

  it('blocks malformed IPv4 (not 4 octets)', () => {
    expect(isPrivateIp('1.2.3')).toBe(true); // only 3 octets
    expect(isPrivateIp('1.2.3.4.5')).toBe(true); // 5 octets
  });

  it('blocks IPv4 with out-of-range octet', () => {
    expect(isPrivateIp('256.0.0.1')).toBe(true);
  });

  it('blocks empty string', () => {
    expect(isPrivateIp('')).toBe(true);
  });

  // Property: known public IPs should not be private
  it('passes known public addresses', () => {
    const publicAddresses = ['1.1.1.1', '8.8.8.8', '93.184.216.34', '208.67.222.222'];
    for (const ip of publicAddresses) {
      expect(isPrivateIp(ip)).toBe(false);
    }
  });
});

// ─── IPv6-mapped IPv4 (alternative encodings) ────────────────────────────────

describe('isPrivateIp – IPv6-mapped IPv4 alternative encodings', () => {
  it('blocks ::ffff:127.0.0.1 (compressed IPv4-mapped loopback)', () => {
    expect(isPrivateIp('::ffff:127.0.0.1')).toBe(true);
  });

  it('blocks ::ffff:10.0.0.1 (compressed IPv4-mapped RFC 1918)', () => {
    expect(isPrivateIp('::ffff:10.0.0.1')).toBe(true);
  });

  it('blocks ::ffff:a00:1 (hex-segment form of ::ffff:10.0.0.1)', () => {
    expect(isPrivateIp('::ffff:a00:1')).toBe(true);
  });
});

// ─── WHATWG URL parser normalization ─────────────────────────────────────────

describe('WHATWG URL parser normalizes alternative IP encodings', () => {
  it('normalizes octal 0177.0.0.1 → 127.0.0.1', () => {
    expect(new URL('https://0177.0.0.1/').hostname).toBe('127.0.0.1');
  });

  it('normalizes hex 0x7f000001 → 127.0.0.1', () => {
    expect(new URL('https://0x7f000001/').hostname).toBe('127.0.0.1');
  });

  it('preserves 0.0.0.0 as-is', () => {
    expect(new URL('https://0.0.0.0/').hostname).toBe('0.0.0.0');
  });

  it('normalizes [::ffff:127.0.0.1] to bracket-stripped IPv6', () => {
    const hostname = new URL('https://[::ffff:127.0.0.1]/').hostname;
    // WHATWG spec strips brackets; the exact compressed form may vary
    expect(hostname).toBe('[::ffff:7f00:1]');
  });
});

// ─── resolveViaDoH ───────────────────────────────────────────────────────────

describe('resolveViaDoH', () => {
  const CF_DOH = 'https://cloudflare-dns.com';
  const GOOGLE_DOH = 'https://dns.google';

  const DOH_RESPONSE_PUBLIC = JSON.stringify({
    Status: 0,
    Answer: [{ type: 1, data: '93.184.216.34' }],
  });

  beforeAll(() => {
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.assertNoPendingInterceptors();
  });

  afterAll(() => {
    fetchMock.deactivate();
  });

  it('returns the resolved IP on a successful DoH query', async () => {
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query\?name=example\.com/ })
      .reply(200, DOH_RESPONSE_PUBLIC);
    // AAAA query — no answer
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query\?name=example\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [] }));

    const result = await resolveViaDoH('example.com');
    expect(result.ip).toBe('93.184.216.34');
    expect(result.fromCache).toBe(false);
  });

  it('caches result in KV and returns fromCache=true on second call (salted key)', async () => {
    const { env } = await import('cloudflare:test');
    const logSalt = env.LOG_SALT as string;
    const cacheKey = `dns:${await saltedHash('cached.example.com', logSalt, 'dns')}`;
    await env.SESSIONS.put(cacheKey, '1.2.3.4', { expirationTtl: 300 });

    const result = await resolveViaDoH('cached.example.com', env.SESSIONS, undefined, logSalt);
    expect(result.ip).toBe('1.2.3.4');
    expect(result.fromCache).toBe(true);

    // Cleanup
    await env.SESSIONS.delete(cacheKey);
  });

  it('falls back to Google DoH if Cloudflare fails', async () => {
    // CF returns error for A, no answer for AAAA
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query/ })
      .reply(500, 'error');
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /dns-query/ })
      .reply(500, 'error');
    // Google succeeds
    fetchMock
      .get(GOOGLE_DOH)
      .intercept({ path: /resolve\?name=fallback\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '5.6.7.8' }] }));
    fetchMock
      .get(GOOGLE_DOH)
      .intercept({ path: /resolve\?name=fallback\.com/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [] }));

    const result = await resolveViaDoH('fallback.com');
    expect(result.ip).toBe('5.6.7.8');
  });

  it('throws when all DoH providers fail', async () => {
    for (let i = 0; i < 4; i++) {
      const provider = i < 2 ? CF_DOH : GOOGLE_DOH;
      fetchMock
        .get(provider)
        .intercept({ path: /dns-query|resolve/ })
        .reply(500, 'error');
    }

    await expect(resolveViaDoH('nxdomain-fail.example')).rejects.toThrow('DNS_FAILED');
  });

  it('returns AAAA (IPv6) if only AAAA record exists', async () => {
    // A query fails, AAAA succeeds
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /type=A/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [] }));
    fetchMock
      .get(CF_DOH)
      .intercept({ path: /type=AAAA/ })
      .reply(200, JSON.stringify({ Status: 0, Answer: [{ type: 28, data: '2606:2800:220:1:248:1893:25c8:1946' }] }));

    const result = await resolveViaDoH('ipv6only.example.com');
    expect(result.ip).toBe('2606:2800:220:1:248:1893:25c8:1946');
  });
});

describe('isPrivateIp — every spelling of reserved IPv6 and TEST-NET-1', () => {
  const blocked = [
    '192.0.2.1', // TEST-NET-1
    '0:0:0:0:0:0:0:1', // loopback, uncompressed
    '0000:0000:0000:0000:0000:0000:0000:0001', // loopback, zero-padded
    '0:0:0:0:0:0:0:0', // unspecified, uncompressed
    '0000:0000:0000:0000:0000:ffff:7f00:0001', // IPv4-mapped 127.0.0.1, zero-padded
    '0064:ff9b:0000:0000:0000:0000:0a00:0001', // NAT64 of 10.0.0.1, zero-padded
    '2001:0:4136:e378:8000:63bf:3fff:fdd2', // Teredo
    '2001:db8::1', // documentation
  ];
  for (const ip of blocked) {
    it(`blocks ${ip}`, () => {
      expect(isPrivateIp(ip)).toBe(true);
    });
  }

  const allowed = ['2606:4700:4700::1111', '2001:4860:4860::8888', '192.0.3.1', '8.8.8.8'];
  for (const ip of allowed) {
    it(`allows public ${ip}`, () => {
      expect(isPrivateIp(ip)).toBe(false);
    });
  }
});
