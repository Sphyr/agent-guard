// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/proxy-sanitize.ts
//
// Pure error-message sanitization helper for the MCP stdio proxy.
// Extracted as a separate module so it can be unit-tested without importing
// proxy.ts (which has module-level process.exit calls for env-var validation).

/**
 * Sanitize an error message before including it in an MCP error response.
 *
 * Rules (applied in order — first match wins):
 *   1. Non-Error values → "Network error" (never expose raw unknown throws)
 *   2. Message contains "://" → "Network error" (URL scheme present; internal URL leak)
 *   3. Message contains dotted-quad IP → "Network error" (e.g. 10.0.0.1)
 *   4. Message contains bare hostname pattern → "Network error" (ENOTFOUND internal-db.corp.example)
 *   5. Otherwise → pass message through verbatim
 *
 * @param err - The caught error value (unknown type).
 * @returns A sanitized string safe to include in MCP error text.
 */
export function sanitizeErrMsg(err: unknown): string {
  if (!(err instanceof Error)) return 'Network error';
  const msg = err.message;
  // Rule 2: strip any message containing a URL scheme (catches explicit URLs)
  if (msg.includes('://')) return 'Network error';
  // Rule 3: strip dotted-quad IP addresses (e.g. connect ECONNREFUSED 10.0.0.1:443)
  if (/\d+\.\d+\.\d+\.\d+/.test(msg)) return 'Network error';
  // Rule 4: strip bare hostnames — any token containing a dot followed by
  // an alphabetic TLD (e.g. internal-db.corp.example, db.internal, corp.local)
  if (/[a-z0-9\-]+\.[a-z]{2,}/i.test(msg)) return 'Network error';
  return msg;
}
