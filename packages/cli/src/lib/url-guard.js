// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// packages/cli/src/lib/url-guard.js
//
// REVIEW.md W-10 (2026-06-09): SPHYR_API_URL / SPHYR_MCP_URL flow into the
// device flow and are persisted into ~/.sphyr/config.json, where the SDK reads
// them for credentialed traffic indefinitely. A poisoned env var at login time
// would silently redirect credentials to an attacker host. guard.js has always
// enforced HTTPS on its own env var; this helper ports the same rule (plus the
// SDK's local-host exception, matching sdk/ts/guard.ts) to the two commands
// that actually handle the credential.

const LOCAL_HOSTNAMES = ['localhost', '127.0.0.1', '[::1]'];

/** Strips userinfo so a URL can be printed in errors without leaking embedded credentials. */
export function safeUrl(raw) {
  try {
    const u = new URL(raw);
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return '<invalid url>';
  }
}

/**
 * Validates an endpoint URL sourced from an env var. Exits the process on a
 * non-HTTPS non-local URL; prints a loud notice when a non-default endpoint is
 * in effect so an unexpected override is visible at the moment credentials flow.
 *
 * @param {string} value        the URL in effect (env override or default)
 * @param {string} envName      the env var name, for messages
 * @param {string} defaultValue the built-in default endpoint
 * @returns {string} value, unchanged, for assignment convenience
 */
export function requireTrustedEndpoint(value, envName, defaultValue) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    process.stderr.write(`[sphyr] Fatal: ${envName} is not a valid URL: ${safeUrl(value)}\n`);
    process.exit(1);
  }
  if (parsed.protocol !== 'https:' && !LOCAL_HOSTNAMES.includes(parsed.hostname)) {
    process.stderr.write(
      `[sphyr] Fatal: ${envName} must use https:// for non-local hosts (got: ${safeUrl(value)}). ` +
        `Credentials will not be sent over an insecure or unexpected transport.\n`,
    );
    process.exit(1);
  }
  if (value !== defaultValue) {
    process.stderr.write(
      `[sphyr] NOTICE: ${envName} is overridden — credentials will flow to ${safeUrl(value)} (default: ${defaultValue}).\n`,
    );
  }
  return value;
}
