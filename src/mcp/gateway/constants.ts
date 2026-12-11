// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

export { CLOUD_METADATA_HOSTNAMES } from '../../lib/constants';

// During a system-wide maintenance pause, agents may still reach foundational
// AI providers (degraded mode).
export const DEGRADED_WHITELIST = new Set(['api.openai.com', 'api.anthropic.com']);

// Hop-by-hop headers must never be forwarded to upstream services.
// RFC 2616 §13.5.1 — these are connection-specific, not end-to-end.
export const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
]);

// Proxy override and IP-assertion headers that must never be forwarded.
//
// Three categories are covered:
//
// 1. Method override — can turn a signed POST into a DELETE at the upstream
//    while our audit trail still records the original method.
//    e.g. X-HTTP-Method-Override, X-Method-Override, X-HTTP-Method
//
// 2. X-Forwarded-* family — de-facto IP/host/proto assertion headers.
//    An agent injecting these could spoof its apparent source IP to the upstream.
//
// 3. Standardized and CDN IP-assertion headers — RFC 7239 `Forwarded`,
//    Nginx `X-Real-IP`, and Cloudflare/Akamai `True-Client-IP` all serve the
//    same spoofing purpose as X-Forwarded-For and must be stripped for the
//    same reason. Upstreams that use any of these for IP-based ACLs, rate
//    limiting, or geo-gating can be bypassed without this coverage.
//
// 4. URL override — rewrites the effective destination after our SSRF checks
//    have already evaluated the signed URL.
export const DANGEROUS_PROXY_HEADERS = new Set([
  // Method override
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  // X-Forwarded-* family
  'x-forwarded-host',
  'x-forwarded-port',
  'x-forwarded-proto',
  'x-forwarded-for',
  // Standardized and CDN IP-assertion headers
  'forwarded', // RFC 7239 — standardized replacement for X-Forwarded-For
  'x-real-ip', // Nginx convention
  'true-client-ip', // Cloudflare CDN / Akamai
  // URL override
  'x-original-url',
  'x-rewrite-url',
  'x-override-url',
]);

// Hostname pre-filter: catches the obvious cases before DNS resolution.
// isPrivateIp() on the resolved IP handles the rest (rebinding, CNAME tricks).
// Cloud IMDS hostname patterns are derived from CLOUD_METADATA_HOSTNAMES in src/lib/constants.ts —
// update that array to add a new cloud provider; add the corresponding regex here.
export const SSRF_HOSTNAME_RE = [
  /^localhost$/i,
  /\.local$/i,
  /^127\./,
  /^10\./,
  /^169\.254\./, // link-local / cloud metadata (AWS IMDS, GCP, Azure)
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^\[?::1\]?$/, // IPv6 loopback — matches both ::1 and [::1] (WHATWG bracket form)
  /^\[?fc00:/i, // IPv6 unique-local fc00::/8 sub-block (fd::/8 covered separately below) — bracket-safe
  /^\[?fe80:/i, // link-local fe80::/10 — bracket-safe
  /^100\.64\./, // CGNAT / shared address space (RFC 6598) — defence-in-depth; isPrivateIp catches this too
  /^\[?fd[0-9a-f][0-9a-f]?:/i, // IPv6 unique-local fd::/8 — bracket-safe; covers fd00:: through fdff::
  // Cloud IMDS hostnames (CLOUD_METADATA_HOSTNAMES in src/lib/constants.ts)
  /metadata\.google\.internal/i, // GCP
  /metadata\.aws\.com/i, // AWS (DNS variant)
  /metadata\.aws\.amazon\.com/i, // AWS (DNS variant)
  /metadata\.oracle\.com/i, // OCI
  /metadata\.packet\.net/i, // Equinix Metal
];
