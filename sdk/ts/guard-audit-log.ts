// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-audit-log.ts
//
// Pure audit-logging helpers for sphyr-guard. Side-effect-free at module scope
// (no env reads, no exit calls, no fetch at module level). Accepts explicit
// sess and hmacSecret parameters so the module is independently testable without
// importing the guard.ts binary. The fire-and-forget wrapping happens in the
// caller (guard.ts dispatches these inside async IIFEs — see fireAndForgetLogCall).
//
// Exported surface:
//   logCallToSphyr(toolName, argsHash, serverName, sess, hmacSecret, auditLogUrl?): Promise<void>
//   logResultToSphyr(toolName, resultHash, serverName, sess, hmacSecret, auditLogUrl?): Promise<void>

import { signToolCallLog } from './guard-crypto.js';

// ─── Audit POST helpers ──────────────────────────────────────────
//
// (1) The endpoint is hard-coded https:// — cannot be downgraded by env tampering.
// (2) Thrown errors are absorbed silently — the forwarding path never
//     sees logging failures. AMENDED 2026-06-09 (REVIEW.md C-1): non-2xx responses
//     now emit a ONE-TIME stderr warning per process. fetch resolves on HTTP error
//     statuses, so without this check a missing/broken ingest endpoint is
//     undetectable — exactly what let /v1/tool-log 404 silently from
//     until the endpoint shipped. One-time (not per-event) because these helpers
//     fire twice per tool call and stderr spam would drown the signal.
// (3) The caller dispatches these as fire-and-forget (guard.ts wraps each call in an async IIFE).

let warnedAuditFailure = false;

function warnAuditFailureOnce(status: number, auditLogUrl: string): void {
  if (warnedAuditFailure) return;
  warnedAuditFailure = true;
  process.stderr.write(
    `[sphyr-guard] WARNING: tool-call audit POST to ${auditLogUrl} rejected with HTTP ${status}. ` +
      `Audit events are NOT being recorded. Further failures will not be re-reported this session.\n`,
  );
}

/** @internal test-only — resets the one-time warning latch between test cases. */
export function _resetAuditFailureWarningForTest(): void {
  warnedAuditFailure = false;
}

export async function logCallToSphyr(
  toolName: string,
  argsHash: string,
  serverName: string,
  sess: { token: string; nonce: string },
  hmacSecret: string,
  auditLogUrl: string = 'https://api.sphyr.io/v1/tool-log',
): Promise<void> {
  try {
    const ts = Math.floor(Date.now() / 1000);
    const traceId = crypto.randomUUID();
    const sig = await signToolCallLog(toolName, argsHash, 'args_hash', serverName, ts, traceId, sess.nonce, hmacSecret);
    const res = await fetch(auditLogUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: 'call',
        tool_name: toolName,
        args_hash: argsHash,
        server_name: serverName,
        ts,
        trace_id: traceId,
        sig,
        sess_token: sess.token,
        sess_nonce: sess.nonce,
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) warnAuditFailureOnce(res.status, auditLogUrl);
  } catch {
    // absorb all errors — never crash the forwarding path
  }
}

export async function logResultToSphyr(
  toolName: string,
  resultHash: string,
  serverName: string,
  sess: { token: string; nonce: string },
  hmacSecret: string,
  auditLogUrl: string = 'https://api.sphyr.io/v1/tool-log',
): Promise<void> {
  try {
    const ts = Math.floor(Date.now() / 1000);
    const traceId = crypto.randomUUID();
    const sig = await signToolCallLog(
      toolName,
      resultHash,
      'result_hash',
      serverName,
      ts,
      traceId,
      sess.nonce,
      hmacSecret,
    );
    const res = await fetch(auditLogUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: 'result',
        tool_name: toolName,
        result_hash: resultHash,
        server_name: serverName,
        ts,
        trace_id: traceId,
        sig,
        sess_token: sess.token,
        sess_nonce: sess.nonce,
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) warnAuditFailureOnce(res.status, auditLogUrl);
  } catch {
    // absorb all errors — never crash the forwarding path
  }
}
