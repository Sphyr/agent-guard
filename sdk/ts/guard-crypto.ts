// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-crypto.ts
//
// Pure crypto helpers for sphyr-guard.
// Side-effect-free. No env-var reads. No process.exit.
// Safe to import in unit tests directly.
//
// Exported surface:
//   sha256Hex(message: string): Promise<string>
//   hmacSha256(message: string, secret: string): Promise<string>
//   byteLength(str: string): number
//   signRequest(...): Promise<string>
//   signToolCallLog(...): Promise<string>

// ─── SHA-256 / HMAC primitives ────────────────────────────────────────────────

export async function sha256Hex(message: string): Promise<string> {
  const enc = new TextEncoder();
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(message));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hmacSha256(message: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function byteLength(str: string): number {
  return new TextEncoder().encode(str).length;
}

// ─── signRequest (HTTP request signing) ──────────────────────────────────────

export async function signRequest(
  url: string,
  method: string,
  body: string | undefined,
  headers: Record<string, string> | undefined,
  nonce: string,
  ts: number,
  cat: string,
  traceId: string,
  secret: string,
): Promise<string> {
  const bodyHash = await sha256Hex(body ?? '');
  let headersHash = await sha256Hex('');
  if (headers && Object.keys(headers).length > 0) {
    const sortedKeys = Object.keys(headers).sort((a, b) => {
      const aL = a.toLowerCase();
      const bL = b.toLowerCase();
      return aL < bL ? -1 : aL > bL ? 1 : 0;
    });
    const canonical = sortedKeys
      .flatMap((k) => {
        const v = headers[k];
        if (v === undefined) return [];
        return [`${byteLength(k)}:${k.toLowerCase()}:${byteLength(v)}:${v}`];
      })
      .join('');
    headersHash = await sha256Hex(canonical);
  }
  // v2 canonical encoding: length-prefix every top-level field so the payload is
  // unambiguous by construction (no field validator is load-bearing). Each field
  // becomes `<utf-8 byteLen>:<value>`, segments abut (length prefix self-delimits),
  // mirroring the per-header sub-encoding above. The leading `sphyr-net-v2:` literal
  // versions the format and domain-separates it from the handshake / signToolCallLog
  // payloads. MUST match sdk/python/sphyr_sdk/_signing.py, sdk/agent_guard_utils.js,
  // and src/mcp/gateway/phases/02-hmac.ts byte-for-byte.
  const lp = (f: string): string => `${byteLength(f)}:${f}`;
  const payload =
    'sphyr-net-v2:' +
    lp(nonce) +
    lp(String(ts)) +
    lp(url) +
    lp(method.toUpperCase()) +
    lp(bodyHash) +
    lp(headersHash) +
    lp(cat) +
    lp(traceId);
  return hmacSha256(payload, secret);
}

// ─── signToolCallLog (tool-call audit signing) ────────────────────────────────
//
// Payload is JSON-serialized (not colon-delimited) for unambiguity when
// tool names or server names may contain colons. Structurally distinct from
// signRequest's colon-delimited string.
//
// `nonce` binds the signature to a specific session — a captured POST cannot
// be replayed against a different session token because the nonce differs.
// This mirrors signRequest, which includes nonce as its first signed field.
//
// Field insertion order is part of the contract — JSON.stringify preserves
// object literal insertion order in Node 22. Test E in guard.test.ts locks
// this serialization so any drift in field names or order fails the test.
//
// `hashFieldName` selects the JSON key for the hash field: 'args_hash' for call
// events, 'result_hash' for result events, and 'detail_hash' for security events
// (tool_poisoning_detected / tool_arg_entropy_detected — REVIEW.md W-6, where the
// hash is sha256Hex of the canonical detail JSON). The server reconstructs the same
// canonical JSON to verify HMAC, so the field name in the signed payload MUST
// match the field name in the POST body — a mismatch causes verification to fail.

export async function signToolCallLog(
  toolName: string,
  hash: string,
  hashFieldName: 'args_hash' | 'result_hash' | 'detail_hash',
  serverName: string,
  ts: number,
  traceId: string,
  nonce: string,
  secret: string,
): Promise<string> {
  const payload = JSON.stringify({
    tool_name: toolName,
    [hashFieldName]: hash,
    server_name: serverName,
    ts,
    trace_id: traceId,
    nonce,
  });
  return hmacSha256(payload, secret);
}
