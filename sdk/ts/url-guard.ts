// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/url-guard.ts
 *
 * Credential-redirect guard (REVIEW.md W-10) for the SDK credential layer.
 *
 * resolveCredentials() reads SPHYR_MCP_URL / ~/.sphyr/config.json and hands the
 * URL to the transport that signs and sends credentialed traffic. A poisoned
 * value would redirect the credential to an attacker host. assertTrustedEndpoint
 * enforces the same https-or-local rule the CLI applies at login
 * (packages/cli/src/lib/url-guard.js) and that agent_guard_utils re-checks at the
 * transport layer — but here as a throwing library primitive (the SDK never
 * calls process.exit), failing fast at credential resolution rather than lazily
 * on the first call.
 */

import { SphyrConfigError } from './errors.js';

// Hosts exempt from the https requirement — local development only. URL.hostname
// keeps an IPv6 literal bracketed, so loopback arrives here as '[::1]'.
const LOCAL_HOSTNAMES: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Strip userinfo so a URL can appear in errors without leaking embedded credentials. */
export function safeUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return '<invalid url>';
  }
}

function configError(message: string): SphyrConfigError {
  return new SphyrConfigError(message, {
    code: 'CONFIG_ERROR',
    retryable: false,
    requestId: '',
    docsUrl: 'https://sphyr.io/docs/errors/CONFIG_ERROR',
  });
}

/**
 * Throw SphyrConfigError unless `value` is a trusted endpoint: it must parse as a
 * URL and either use https:// or target a local host. Mirrors the CLI W-10 rule.
 *
 * @param value   the endpoint URL in effect (env override, config file, or default)
 * @param envName the source name, for messages
 */
export function assertTrustedEndpoint(value: string, envName = 'SPHYR_MCP_URL'): void {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw configError(`${envName} is not a valid URL: ${safeUrl(value)}`);
  }
  if (parsed.protocol !== 'https:' && !LOCAL_HOSTNAMES.has(parsed.hostname)) {
    throw configError(
      `${envName} must use https:// for non-local hosts (got: ${safeUrl(value)}). ` +
        `Credentials will not be sent over an insecure or unexpected transport.`,
    );
  }
}
