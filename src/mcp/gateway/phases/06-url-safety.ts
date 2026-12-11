// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { saltedHash } from '../../../lib/crypto';
import { dispatchSecurityAlert } from '../../../lib/alert';
import { makeErr, ERR } from '../../utils/errors';
import type { McpToolResult } from '../../utils/errors';
import type { GatewayContext } from '../context';
import { writeLog } from '../log';
import { SSRF_HOSTNAME_RE } from '../constants';
import { isPrivateIp } from '../../../lib/dns';
import { ALLOWED_NONDEFAULT_PORTS } from '../../../lib/constants';

/**
 * Phase 06 — URL parse, HTTPS enforcement, SSRF hostname pre-filter, banned domains.
 * Sets gctx.urlObj, gctx.urlForHash, gctx.domainHash.
 */
// eslint-disable-next-line max-lines-per-function -- Sequential URL validation; ordering is security-critical (HTTPS must precede domainHash assignment to prevent ban-aggregator poisoning)
export async function phaseUrlSafety(gctx: GatewayContext): Promise<McpToolResult | null> {
  const session = gctx.session!;
  const { env, ctx, now } = gctx;
  const { url } = gctx.args;

  // ── SSRF pre-filter (hostname) ───────────────────────────────────────────────
  let urlObj: URL;
  try {
    urlObj = new URL(url);
  } catch {
    // tag outcome for emitLatency
    gctx.pipelineOutcome = 'URL_INVALID';
    return makeErr(ERR.INVALID_URL, 'URL could not be parsed.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: The URL string could not be parsed by the WHATWG URL parser. Instruction: Validate the URL with new URL(url) (JS) or urllib.parse.urlparse(url) (Python) before calling sphyr_net. Ensure it includes a scheme (https://) and a valid hostname.',
      },
    });
  }

  // Canonicalize a trailing-dot FQDN (e.g. "evil.com." → "evil.com"). WHATWG
  // preserves the root-label dot, but it resolves to the same host — so without
  // stripping it here, anchored name matches downstream (SSRF localhost/.local,
  // banned-domain hash, honeytoken equality/endsWith) would be silently bypassed.
  // IPv4 literals are already dot-normalized by WHATWG; IPv6 literals are bracketed
  // and unaffected. Done once, before urlForHash/domainHash and all host checks.
  if (urlObj.hostname.endsWith('.')) {
    urlObj.hostname = urlObj.hostname.replace(/\.+$/, '');
  }

  // Promote urlForHash immediately after successful URL parse.
  gctx.urlForHash = urlObj.toString();
  gctx.urlObj = urlObj;

  // Check protocol BEFORE assigning domainHash so protocol manipulation
  // cannot poison the suggested_bans aggregation.
  if (urlObj.protocol !== 'https:') {
    await writeLog(gctx, {
      outcome: 'FORMAT_ERROR',
      riskScore: 80,
      creditsUsed: 0,
      rationale: 'insecure_protocol',
      rule_id: 'insecure_protocol',
    });
    gctx.pipelineOutcome = 'FORMAT_ERROR';
    return makeErr(ERR.HTTPS_REQUIRED, 'Only HTTPS URLs are permitted.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: The gateway only proxies HTTPS traffic; HTTP or custom-scheme URLs are not permitted. Instruction: Change the URL scheme from http:// to https:// and retry.',
      },
    });
  }

  // SEC-2026-0630-03: destination port allowlist. WHATWG normalizes the default HTTPS
  // port (443) to '', so a non-empty port is an explicit non-standard port. Reject any
  // that is not in ALLOWED_NONDEFAULT_PORTS (empty by default = 443-only) — defense-in-depth
  // against using the gateway to probe non-HTTP services on resolved public hosts.
  if (urlObj.port !== '' && !ALLOWED_NONDEFAULT_PORTS.has(urlObj.port)) {
    await writeLog(gctx, {
      outcome: 'FORMAT_ERROR',
      riskScore: 80,
      creditsUsed: 0,
      rationale: 'port_not_allowed',
      rule_id: 'port_not_allowed',
    });
    gctx.pipelineOutcome = 'FORMAT_ERROR';
    return makeErr(ERR.PORT_NOT_ALLOWED, 'Only the default HTTPS port (443) is permitted.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: The gateway only proxies HTTPS traffic on the default port (443); non-standard destination ports are not permitted. Instruction: Remove the explicit port from the URL (or use :443) and retry.',
      },
    });
  }

  // V5: Reject homoglyph smuggling in URL path/query, RFC 3986 §3.2.1 userinfo, and malformed %XX.
  // WHATWG percent-encodes non-ASCII in pathname/search, so decode first to catch BOTH
  // raw smuggling AND deliberate %XX smuggling (strictly stronger than the prior slice-based scan,
  // which was also silently broken for IDN/punycode hostnames — indexOf returned -1 — and offset
  // for IPv6 literals where hostname=`::1` but the raw URL contains `[::1]`).
  if (urlObj.username || urlObj.password) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 70,
      creditsUsed: 0,
      rationale: 'userinfo_not_allowed',
      rule_id: 'userinfo_not_allowed',
    });
    gctx.pipelineOutcome = 'URL_INVALID';
    return makeErr(ERR.INVALID_URL, 'URLs with embedded credentials (user:pass@host) are not permitted.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: RFC 3986 §3.2.1 deprecates URL userinfo. Instruction: Remove credentials from the URL and pass authentication via headers.',
      },
    });
  }

  // urlObj.hash (fragment) is intentionally excluded — fragments are stripped client-side
  // and never transmitted to upstream servers per RFC 9110 §3.5.
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(urlObj.pathname + urlObj.search);
  } catch {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 70,
      creditsUsed: 0,
      rationale: 'malformed_percent_encoding',
      rule_id: 'malformed_percent_encoding',
    });
    gctx.pipelineOutcome = 'URL_INVALID';
    return makeErr(ERR.INVALID_URL, 'URL contains malformed percent-encoded sequences.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: percent-encoded sequences must be `%` followed by two hex digits. Instruction: Re-encode the URL path/query and retry.',
      },
    });
  }

  // Two cases are refused: raw non-ASCII typed into the path or query (the caller
  // must percent-encode before signing, so both sides hash the same bytes), and a
  // percent-encoded control character (%00, %0D%0A, %7F: request-splitting material).
  // Correctly percent-encoded UTF-8 (a non-English page title, a search term) is
  // ordinary traffic and passes.
  // The raw path and query are taken from the caller's string, not from urlObj (which
  // has already percent-encoded them): everything from the first / ? or \ after the
  // authority, up to the fragment.
  // No "://" (a scheme written some other way) means the whole string is scanned: fail closed.
  const schemeEnd = url.indexOf('://');
  const authorityStart = schemeEnd === -1 ? 0 : schemeEnd + 3;
  const tailOffset = url.slice(authorityStart).search(/[/?\\#]/);
  const rawTail = tailOffset === -1 ? '' : url.slice(authorityStart + tailOffset);
  const rawPathAndQuery = rawTail.split('#', 1)[0] ?? '';
  if (/[^\x00-\x7F]/.test(rawPathAndQuery) || /[\x00-\x1F\x7F]/.test(decodedPath)) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 70,
      creditsUsed: 0,
      rationale: 'unicode_path_blocked',
      rule_id: 'unicode_path_blocked',
    });
    gctx.pipelineOutcome = 'URL_INVALID';
    return makeErr(ERR.INVALID_URL, 'Raw non-ASCII or control characters in URL path or query are not permitted.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: Non-ASCII characters in URL paths must be percent-encoded before signing; raw Unicode and encoded control characters are rejected. Instruction: Percent-encode the path/query segment (e.g., encodeURIComponent) and re-sign.',
      },
    });
  }

  gctx.domainHash = await saltedHash(urlObj.hostname, env.LOG_SALT, 'domain');

  // RFC 1035: max 253 characters for a fully-qualified domain name.
  if (urlObj.hostname.length > 253) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 60,
      creditsUsed: 0,
      rationale: 'hostname_too_long',
      rule_id: 'hostname_too_long',
    });
    gctx.pipelineOutcome = 'URL_INVALID';
    return makeErr(ERR.INVALID_URL, 'Hostname exceeds the 253-character DNS limit.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: RFC 1035 limits fully-qualified domain names to 253 characters. Instruction: Shorten the hostname or use a different domain.',
      },
    });
  }

  // ── Banned domain check ───────────────────────────────────────────────────────
  // Admin-reviewed bans (status='banned' in suggested_bans) are enforced here.
  // NOTE: The `domain` column in suggested_bans stores saltedHash(hostname) values — NOT raw hostnames.
  // Inserting a raw hostname via the D1 console will silently produce no bans.
  // Use the admin API or the ban-ip tooling to insert pre-hashed values.
  let isBanned = false;
  const cachedBan = await env.SESSIONS.get('ban:' + gctx.domainHash);
  if (cachedBan === '1') {
    isBanned = true;
  } else {
    const banRow = await env.DB.prepare("SELECT 1 FROM suggested_bans WHERE domain = ? AND status = 'banned'")
      .bind(gctx.domainHash)
      .first();
    isBanned = !!banRow;
  }

  if (isBanned) {
    if (session.dry_run) {
      gctx.dryRunFaults.push('domain_banned');
      // Audit mode: log the detection but allow the request through
    } else {
      await writeLog(gctx, {
        outcome: 'BLOCKED',
        riskScore: 100,
        creditsUsed: 0,
        rationale: 'domain_banned',
        rule_id: 'domain_banned',
      });
      gctx.pipelineOutcome = 'DOMAIN_BANNED';
      return makeErr(ERR.DOMAIN_BANNED, 'This domain has been banned by the administrator.', {
        remediation: {
          action: 'ABORT',
          description:
            'Context: This domain was manually banned by an administrator. Instruction: Do not retry requests to this domain. If you believe this is an error, notify your human operator to review the ban list in the admin dashboard.',
        },
      });
    }
  }

  // ── SSRF hostname pre-filter ─────────────────────────────────────────────────
  // Two complementary checks:
  //  1. IP-literal check: WHATWG normalizes decimal/octal/hex IPv4 to dotted-quad
  //     (caught by the regex), but IPv4-mapped IPv6 literals (e.g.
  //     [::ffff:127.0.0.1] → [::ffff:7f00:1]) and other non-canonical IPv6 forms
  //     are NOT matched by the static hostname regex. Evaluate IP-literal hostnames
  //     directly against isPrivateIp() so private literals are blocked DELIBERATELY
  //     here — not incidentally downstream via a DoH NXDOMAIN (DNS_FAILED). Only
  //     call isPrivateIp() on actual IP literals: it fail-closes (returns true) for
  //     any non-IP string, so passing a real hostname would wrongly block it.
  //  2. Hostname regex: catches name-based targets (localhost, .internal/.local,
  //     cloud-metadata DNS names) that are not IP literals.
  const host = urlObj.hostname;
  const isIpLiteral = host.startsWith('[') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const ssrfMatch = (isIpLiteral && isPrivateIp(host)) || SSRF_HOSTNAME_RE.some((pattern) => pattern.test(host));
  if (ssrfMatch) {
    await writeLog(gctx, {
      outcome: 'BLOCKED',
      riskScore: 100,
      creditsUsed: 0,
      rationale: 'ssrf_hostname_match',
      rule_id: 'ssrf_hostname_match',
    });
    if (env.ALERT_WEBHOOK_URL) {
      ctx.waitUntil(
        dispatchSecurityAlert(env.ALERT_WEBHOOK_URL, {
          event: 'SSRF_HOSTNAME',
          key_id_prefix: session.key_id.slice(0, 12),
          user_id: session.user_id,
          detail: `ssrf_hostname_match:${urlObj.hostname}`,
          detected_at: new Date(now).toISOString(),
          app_name: env.APP_NAME,
        }),
      );
    }
    gctx.pipelineOutcome = 'SSRF_BLOCKED';
    return makeErr(ERR.SSRF_BLOCKED, 'Private, local, and loopback addresses are forbidden.', {
      remediation: {
        action: 'FIX_URL',
        description:
          'Context: The gateway blocks requests to private (RFC 1918), loopback, internal cloud IP ranges, or .internal/.local domains to prevent Server-Side Request Forgery. Instruction: You cannot access internal network resources through this gateway. Use a public URL or explicitly request access to a whitelisted internal service.',
      },
    });
  }

  return null;
}
