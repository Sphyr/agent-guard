// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// ─── DNS-over-HTTPS (DoH) resolution with private-IP rejection ───────────────
//
// Cache key security: DNS hostnames are stored under a salted SHA-256 hash
// (dns:<saltedHash>) rather than plaintext (dns:<hostname>) so that KV
// namespace access does not leak which domains the gateway has resolved.
//
// Why DoH instead of OS DNS?
//   Cloudflare Workers have no raw DNS socket access. DoH gives us the resolved
//   IP before we open a connection, so the gateway can refuse hostnames that resolve
//   to private or reserved addresses. The resolved IP is passed to fetch as
//   cf.resolveOverride, but Cloudflare honours that only for hosts in the Worker's own
//   zone: for third-party hosts fetch resolves again, so this is not a DNS pin and does
//   not by itself stop rebinding. What stops a rebound private address is that
//   Cloudflare's fetch refuses to connect to private IPs.
//
// Latency strategy:
//   Resolved IPs are cached in KV for DNS_CACHE_TTL_SEC to keep p99 overhead
//   well under 10ms on cache hits. DoH cold calls typically add 15–30ms (still
//   within the <50ms budget when Smart Placement co-locates with Cloudflare DoH).

import { saltedHash } from './crypto';
import { expandIpv6 } from './ip-allowlist';
import log from './log';
import { SphyrError } from './server-error';
import { ERR } from '../mcp/utils/errors';

const DNS_CACHE_TTL_SEC = 300; // 5-minute IP cache — safe given attacker TTL games

// Cloudflare DoH is fastest from inside the Cloudflare network (Smart Placement).
// Google is the fallback in case Cloudflare's endpoint is unreachable.
const DOH_PROVIDERS = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'] as const;

interface DoHResponse {
  Status: number; // 0 = NOERROR
  Answer?: Array<{ type: number; data: string }>;
}

// ─── Private / reserved IPv4 CIDR table ──────────────────────────────────────
// Any IP in these ranges is off-limits — agent could be attacking internal infra.
const PRIVATE_IPV4_CIDRS: Array<[number, number]> = [
  // [base_int, prefix_length]
  cidr('0.0.0.0', 8), // "this" network
  cidr('10.0.0.0', 8), // RFC 1918 Class A private
  cidr('100.64.0.0', 10), // CGNAT / shared address space (RFC 6598)
  cidr('127.0.0.0', 8), // loopback
  cidr('169.254.0.0', 16), // link-local
  cidr('172.16.0.0', 12), // RFC 1918 Class B private
  cidr('192.0.0.0', 24), // IETF protocol assignments
  cidr('192.0.2.0', 24), // TEST-NET-1 documentation
  cidr('192.168.0.0', 16), // RFC 1918 Class C private
  cidr('198.18.0.0', 15), // benchmark testing (RFC 2544)
  cidr('198.51.100.0', 24), // TEST-NET-2 documentation
  cidr('203.0.113.0', 24), // TEST-NET-3 documentation
  cidr('224.0.0.0', 4), // multicast
  cidr('240.0.0.0', 4), // reserved (Class E)
  cidr('255.255.255.255', 32), // broadcast
  cidr('100.100.100.200', 32), // Alibaba Cloud IMDS
];

// Private IPv6 prefixes (string match — full BPF-style range check not needed here)
const PRIVATE_IPV6_PREFIXES = [
  '::1', // loopback (::1/128)
  '::', // unspecified (::/128) — also catches compressed ::ffff:*/::ffff:x.x.x.x ACCEPTED OVER-BLOCK (ISR-IN-03): any legitimate public IPv4-mapped address (e.g. ::ffff:8.8.8.8) reaching DNS resolution as IPv6 is anomalous in agent traffic; safe to block.
  '0:0:0:0:0:ffff:', // IPv4-mapped IPv6 (expanded form) — e.g. 0:0:0:0:0:ffff:7f00:1
  'fc', // unique local fc00::/7
  'fd', // unique local fd00::/8 (subset of above, matches first)
  'fe8', // link-local fe80::/10
  'fe9',
  'fea',
  'feb',
  'ff', // multicast ff00::/8
  '2002', // 6to4 (RFC 3056) — embeds an IPv4 addr; block to prevent 6to4→private bypass
  '64:ff9b:', // NAT64 (RFC 6052)
  // Expanded forms (expandIpv6 output: 32 hex digits, no colons). The colon prefixes
  // above only match addresses written that way; these catch every other spelling.
  '000000000000000000000000', // ::/96: unspecified, loopback, IPv4-compatible (e.g. 0:0:0:0:0:0:0:1)
  '00000000000000000000ffff', // ::ffff:0:0/96 IPv4-mapped (e.g. 0000:…:ffff:7f00:0001)
  '0064ff9b', // NAT64 64:ff9b::/96 and 64:ff9b:1::/48 (RFC 8215)
  '20010000', // Teredo 2001::/32 — embeds an IPv4 addr
  '20010db8', // documentation 2001:db8::/32
];

// ─── Public API ───────────────────────────────────────────────────────────────

export interface DnsResult {
  ip: string;
  fromCache: boolean;
}

/**
 * Resolves a hostname to its first A (IPv4) or AAAA (IPv6) record via DoH.
 * Results are cached in KV for DNS_CACHE_TTL_SEC to keep latency low on repeat calls.
 *
 * Pass `ctx` (Cloudflare ExecutionContext) so the cache write is registered with
 * waitUntil() and survives Worker CPU-budget termination after the response is sent.
 *
 * Throws if resolution fails across all providers.
 */
export async function resolveViaDoH(
  hostname: string,
  cache?: KVNamespace,
  ctx?: ExecutionContext,
  logSalt?: string,
  request_id?: string,
): Promise<DnsResult> {
  // Compute cache key once — used for both the lookup and the write.
  const cacheKey = cache
    ? logSalt
      ? `dns:${await saltedHash(hostname, logSalt, 'dns')}`
      : `dns:${hostname}`
    : undefined;

  // ── Cache lookup ────────────────────────────────────────────────────────────
  if (cache && cacheKey) {
    const cached = await cache.get(cacheKey);
    if (cached) return { ip: cached, fromCache: true };
  }

  // ── Query A and AAAA in parallel across providers ──────────────────────────
  const ip = await queryWithFallback(hostname);

  // ── Cache the result ────────────────────────────────────────────────────────
  if (cache && cacheKey) {
    // Register with waitUntil so the write is not dropped if the Worker's CPU
    // budget expires immediately after the response is returned.
    const putPromise = cache.put(cacheKey, ip, { expirationTtl: DNS_CACHE_TTL_SEC }).catch((err: unknown) => {
      log.warn('dns.kv_cache_write_failed', {
        request_id,
        error:
          err instanceof SphyrError
            ? err
            : new SphyrError('DNS_KV_WRITE_FAILED', {
                caught: true,
                errName: err?.constructor?.name ?? 'UnknownError',
              }),
      });
    });
    if (ctx) {
      ctx.waitUntil(putPromise);
    }
  }

  return { ip, fromCache: false };
}

/**
 * Returns true if the IP is in any private, reserved, or loopback range.
 * Both IPv4 (dotted-decimal) and IPv6 (colon-hex) are handled.
 */
export function isPrivateIp(ip: string): boolean {
  const clean = ip.replace(/^\[/, '').replace(/\]$/, '').toLowerCase().trim();

  // IPv6 — normalize to canonical expanded hex form before prefix matching
  // to prevent non-canonical representations (e.g. leading zeros, mixed case,
  // compressed '::' notation) from bypassing the blocklist.
  if (clean.includes(':')) {
    if (clean === '::1' || clean === '::') return true;
    const expanded = expandIpv6(clean);
    // Malformed IPv6 → reject (fail-closed)
    if (!expanded) return true;
    // Check both the original lowercased form and the expanded hex form
    // against the prefix table. The table contains short prefixes (e.g. 'fc',
    // 'fd', 'fe8') that work against both representations.
    return PRIVATE_IPV6_PREFIXES.some((p) => clean.startsWith(p) || expanded.startsWith(p));
  }

  // IPv4 — parse and range-check
  const parts = clean.split('.');
  if (parts.length !== 4) return true; // malformed → reject
  if (parts.some((p) => p === '' || isNaN(Number(p)) || Number(p) > 255)) return true;

  const ipInt = ipv4ToInt(clean);
  return PRIVATE_IPV4_CIDRS.some(([base, prefix]) => {
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ipInt & mask) === (base & mask);
  });
}

// ─── Internals ────────────────────────────────────────────────────────────────

async function queryWithFallback(hostname: string): Promise<string> {
  for (const provider of DOH_PROVIDERS) {
    try {
      // Query A and AAAA in parallel — use whichever answers first
      const [ipv4, ipv6] = await Promise.allSettled([
        queryDoH(provider, hostname, 'A'),
        queryDoH(provider, hostname, 'AAAA'),
      ]);

      if (ipv4.status === 'fulfilled' && ipv4.value) return ipv4.value;
      if (ipv6.status === 'fulfilled' && ipv6.value) return ipv6.value;
    } catch {
      // Try next provider
    }
  }
  throw new SphyrError(ERR.DNS_FAILED, { hostname });
}

async function queryDoH(provider: string, hostname: string, type: 'A' | 'AAAA'): Promise<string | null> {
  const url = `${provider}?name=${encodeURIComponent(hostname)}&type=${type}`;
  const res = await fetch(url, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(3_000), // 3s per DoH call
  });

  if (!res.ok) return null;

  const data = (await res.json()) as DoHResponse;
  if (data.Status !== 0) return null; // NXDOMAIN, SERVFAIL, etc.

  const recordType = type === 'A' ? 1 : 28; // DNS record type numbers
  const record = data.Answer?.find((r) => r.type === recordType);
  const raw = record?.data ?? null;
  if (raw === null) return null;

  // Validate the DoH-provided value is actually an IP address of the expected family.
  // A malicious or misconfigured DoH provider could return a hostname or CNAME here,
  // which would bypass isPrivateIp() (it does not parse hostnames) downstream.
  if (type === 'A') {
    // Must be dotted-decimal IPv4
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(raw)) return null;
  } else {
    // AAAA — must contain at least one colon (IPv6 colon-hex notation)
    if (!raw.includes(':')) return null;
  }

  return raw;
}

// ─── Bit-math helpers ─────────────────────────────────────────────────────────

function ipv4ToInt(ip: string): number {
  const [a, b, c, d] = ip.split('.').map(Number);
  return ((a! << 24) | (b! << 16) | (c! << 8) | d!) >>> 0;
}

function cidr(base: string, prefix: number): [number, number] {
  return [ipv4ToInt(base), prefix];
}
