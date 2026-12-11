// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import log from './log';
import { SphyrError } from './server-error';

/**
 * Expands an IPv6 address into a full 32-character hex string (e.g., "20010db8000000000000000000000001").
 * Returns null for malformed input.
 */
export function expandIpv6(ip: string): string | null {
  const parts = ip.split('::');
  if (parts.length > 2) return null;

  let fullParts: string[];
  if (parts.length === 2) {
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts[1] ? parts[1].split(':') : [];
    const missing = 8 - head.length - tail.length;
    if (missing < 0) return null;
    fullParts = [...head, ...Array(missing).fill('0'), ...tail];
  } else {
    fullParts = ip.split(':');
  }

  if (fullParts.length !== 8) return null;

  for (const p of fullParts) {
    if (!/^[0-9a-fA-F]{0,4}$/.test(p)) return null;
  }

  return fullParts.map((p) => (p || '0').padStart(4, '0').toLowerCase()).join('');
}

export function ipv6PrefixMatch(clientHex: string, allowHex: string, prefixLen: number): boolean {
  if (prefixLen < 0 || prefixLen > 128) return false;
  const fullChars = Math.floor(prefixLen / 4);
  const remBits = prefixLen % 4;

  if (clientHex.slice(0, fullChars) !== allowHex.slice(0, fullChars)) return false;

  if (remBits > 0) {
    const clientChar = parseInt(clientHex[fullChars] || '0', 16);
    const allowChar = parseInt(allowHex[fullChars] || '0', 16);
    const mask = (0xf << (4 - remBits)) & 0xf;
    if ((clientChar & mask) !== (allowChar & mask)) return false;
  }

  return true;
}

/**
 * Converts a dotted-quad IPv4 string to a 32-bit unsigned integer.
 * Returns null for malformed input.
 */
export function ipToNum(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const n = parseInt(part, 10);
    if (isNaN(n) || n < 0 || n > 255 || String(n) !== part) return null;
    result = (result * 256 + n) >>> 0;
  }
  return result >>> 0;
}

/**
 * Parses a CIDR entry (e.g. "1.2.3.4/24") or bare IP ("1.2.3.4", treated as /32).
 * Returns { ip, mask } where both are 32-bit unsigned integers, or null on invalid input.
 */
export function parseCIDR(entry: string): { ip: number; mask: number } | null {
  const trimmed = entry.trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf('/');
  const ipPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixLen = slashIdx === -1 ? 32 : parseInt(trimmed.slice(slashIdx + 1), 10);

  if (isNaN(prefixLen) || prefixLen < 0 || prefixLen > 32) return null;

  const ipNum = ipToNum(ipPart);
  if (ipNum === null) return null;

  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return { ip: (ipNum & mask) >>> 0, mask };
}

/**
 * Returns true if clientIp matches any entry in allowlist.
 * Returns true (allow-all) if allowlist is empty — backwards compatible.
 */
export function isIpAllowed(clientIp: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;

  const isIpv6 = clientIp.includes(':');

  if (isIpv6) {
    const cleanClient = expandIpv6(clientIp);
    if (!cleanClient) return false;

    for (const entry of allowlist) {
      if (!entry.includes(':')) continue;
      const slashIdx = entry.indexOf('/');
      const ipPart = slashIdx === -1 ? entry : entry.slice(0, slashIdx);
      const prefixLen = slashIdx === -1 ? 128 : parseInt(entry.slice(slashIdx + 1), 10);

      const cleanEntry = expandIpv6(ipPart);
      if (!cleanEntry) continue;

      if (ipv6PrefixMatch(cleanClient, cleanEntry, prefixLen)) return true;
    }
    return false;
  }

  const clientNum = ipToNum(clientIp);
  if (clientNum === null) return false;

  for (const entry of allowlist) {
    if (entry.includes(':')) continue;
    const parsed = parseCIDR(entry);
    if (!parsed) continue;
    if ((clientNum & parsed.mask) >>> 0 === parsed.ip) return true;
  }
  return false;
}

/**
 * Loads the admin IP allowlist from D1 system_config (with optional KV read-through
 * cache), optionally merged with the ADMIN_ALLOWED_IPS env var (comma-separated).
 * Returns deduplicated entries.
 *
 * When kv is provided, checks KV key 'config:admin_allowed_ips' first (60s TTL)
 * and falls through to D1 on a cache miss. D1 hits are written back to KV.
 * When kv is not provided, always queries D1 directly (backward compat).
 */
export async function loadAllowlist(db: D1Database, envVar?: string, kv?: KVNamespace): Promise<string[]> {
  const entries = new Set<string>();
  try {
    let rawValue: string | null = null;
    if (kv) {
      const cached = await kv.get('config:admin_allowed_ips');
      rawValue = cached ?? null; // null means KV miss — fall through to D1
    }
    if (rawValue === null) {
      const row = await db
        .prepare("SELECT value FROM system_config WHERE key = 'admin_allowed_ips'")
        .first<{ value: string }>();
      rawValue = row?.value ?? null;
      // Cache the result (60s TTL). Write empty string when no row exists so
      // subsequent calls skip D1 — consistent with getSystemConfig's sentinel pattern.
      if (kv) {
        await kv.put('config:admin_allowed_ips', rawValue ?? '', { expirationTtl: 60 });
      }
    }
    if (rawValue) {
      for (const e of rawValue.split(',')) {
        const t = e.trim();
        if (t) entries.add(t);
      }
    }
  } catch (err) {
    log.warn('ip_allowlist.load_failed', {
      error:
        err instanceof SphyrError
          ? err
          : new SphyrError('IP_ALLOWLIST_LOAD_FAILED', {
              caught: true,
              errName: err instanceof Error ? err.constructor.name : 'UnknownError',
            }),
      fallback: envVar ? 'env_var' : 'allow_all',
    });
  }

  // Merge env var (recovery path — always checked even if D1 has entries)
  if (envVar) {
    for (const e of envVar.split(',')) {
      const t = e.trim();
      if (t) entries.add(t);
    }
  }

  return [...entries];
}
