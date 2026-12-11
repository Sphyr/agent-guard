// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Replaces the hostname in a URL with the DNS-resolved IP address.
 * IPv6 addresses are wrapped in brackets per RFC 2732 ([::1]).
 * The original URL's path, query string, and port are preserved.
 */
export function buildPinnedUrl(originalUrl: string, urlObj: URL, resolvedIp: string): string {
  const pinned = new URL(originalUrl);
  // IPv6 addresses must be bracketed in URLs
  pinned.hostname = resolvedIp.includes(':') ? `[${resolvedIp}]` : resolvedIp;
  return pinned.toString();
}
