// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// POST /v1/tool-log — sphyr-guard tool-call audit ingest.
//
// Closes: the sphyr-guard SDK has emitted
// HMAC-signed tool-call audit POSTs to this URL since; until this
// route existed they hit the worker's 404 catch-all and the guard's audit
// trail was silently lost (2026-06-09 REVIEW.md finding C-1).
//
// Contract: the SDK signs each event with
// signToolCallLog — HMAC-SHA256 hex over the canonical JSON
//   JSON.stringify({ tool_name, [hashFieldName]: hash, server_name, ts, trace_id, nonce })
// where hashFieldName is 'args_hash' (call), 'result_hash' (result), or
// 'detail_hash' (security events — REVIEW.md W-6: tool_poisoning_detected,
// tool_arg_entropy_detected, tool_not_allowed). The server reconstructs the
// identical canonical JSON and verifies with the session key's HMAC secret.
// Field order here MUST match sdk/ts/guard-crypto.ts signToolCallLog.

import { Hono } from 'hono';
import type { Env, SessionData } from '../types';
import { parseSession } from '../types';
import { errorResponse } from '../lib/errors';
import { checkWindowRateLimit } from '../lib/rate-limit';
import { constantTimeEqual, getHmacSecret, saltedHash, sha256, verifyHmac, buildKeyring } from '../lib/crypto';
import { DEFAULTS } from '../lib/constants';

// ─── Validation caps  ──────────────────────────────────────────────
// requires a length cap before this endpoint goes live: tool_name is
// unbounded at the SDK layer, so the server is the enforcement point.
const MAX_BODY_BYTES = 8192;
const MAX_NAME_LEN = 256;
const MAX_FIELD_LEN = 128;
const MAX_PATTERNS = 20;
const MAX_PATTERN_LEN = 200;
const TS_TOLERANCE_SEC = 300; // same ±300s window as Stripe webhook verification
const HEX64_RE = /^[0-9a-f]{64}$/;
const TRACE_ID_RE = /^[a-zA-Z0-9\-_:.]{1,128}$/; // matches request_logs trace_id contract
const TOKEN_RE = /^[A-Za-z0-9-]{8,64}$/; // generateId() output (UUID v4)

// Rate limit: 600 events / 60 s per key ≈ 5 tool calls/sec sustained (2 events
// per call). Fail-closed: an unavailable limiter drops audit writes rather than
// letting a flood amplify into D1.
const RATE_WINDOW_SEC = 60;
const RATE_MAX = 600;

const EVENTS = ['call', 'result', 'tool_poisoning_detected', 'tool_arg_entropy_detected', 'tool_not_allowed'] as const;
type ToolLogEvent = (typeof EVENTS)[number];

interface ParsedEvent {
  event: ToolLogEvent;
  toolName: string;
  serverName: string;
  ts: number;
  traceId: string;
  sig: string;
  sessToken: string;
  sessNonce: string;
  hashFieldName: 'args_hash' | 'result_hash' | 'detail_hash';
  hash: string; // payload_hash for call/result, detail_hash for security events
  detail: string | null; // canonical JSON detail for security events
  mode: 'BLOCK' | 'LOG' | null;
}

function isNonEmptyString(v: unknown, max: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= max;
}

function parseBody(body: Record<string, unknown>): ParsedEvent | string {
  const { event, tool_name, server_name, ts, trace_id, sig, sess_token, sess_nonce } = body;

  if (typeof event !== 'string' || !(EVENTS as readonly string[]).includes(event)) return 'unknown event type';
  if (!isNonEmptyString(tool_name, MAX_NAME_LEN)) return 'tool_name must be 1-256 chars';
  if (!isNonEmptyString(server_name, MAX_NAME_LEN)) return 'server_name must be 1-256 chars';
  if (typeof ts !== 'number' || !Number.isInteger(ts)) return 'ts must be an integer unix timestamp';
  if (typeof trace_id !== 'string' || !TRACE_ID_RE.test(trace_id)) return 'trace_id format invalid';
  if (typeof sig !== 'string' || !HEX64_RE.test(sig)) return 'sig must be 64 hex chars';
  if (typeof sess_token !== 'string' || !TOKEN_RE.test(sess_token)) return 'sess_token format invalid';
  if (typeof sess_nonce !== 'string' || !TOKEN_RE.test(sess_nonce)) return 'sess_nonce format invalid';

  const common = {
    event: event as ToolLogEvent,
    toolName: tool_name,
    serverName: server_name,
    ts,
    traceId: trace_id,
    sig,
    sessToken: sess_token,
    sessNonce: sess_nonce,
  };

  if (event === 'call' || event === 'result') {
    const hashField = event === 'call' ? 'args_hash' : 'result_hash';
    const hash = body[hashField];
    // args_hash === '' is valid wire format: deployed SDKs send an empty hash for
    // sphyr_pause / sphyr_resume control events (fireAndForgetLogControl). The
    // empty string is still HMAC-bound via the canonical JSON, so this is not a
    // verification bypass.
    if (typeof hash !== 'string' || !(HEX64_RE.test(hash) || (event === 'call' && hash === ''))) {
      return `${hashField} must be 64 lowercase hex chars`;
    }
    return { ...common, hashFieldName: hashField, hash, detail: null, mode: null };
  }

  // Security events (W-6): detail fields are bound to the sig via detail_hash.
  const { detail_hash, mode } = body;
  if (typeof detail_hash !== 'string' || !HEX64_RE.test(detail_hash)) return 'detail_hash must be 64 hex chars';
  if (mode !== 'BLOCK' && mode !== 'LOG') return 'mode must be BLOCK or LOG';

  if (event === 'tool_poisoning_detected') {
    const { patterns } = body;
    if (
      !Array.isArray(patterns) ||
      patterns.length === 0 ||
      patterns.length > MAX_PATTERNS ||
      !patterns.every((p) => isNonEmptyString(p, MAX_PATTERN_LEN))
    ) {
      return 'patterns must be 1-20 strings of 1-200 chars';
    }
    // Canonical detail JSON — field order MUST match the SDK's detail_hash input.
    const detail = JSON.stringify({ patterns, mode });
    return { ...common, hashFieldName: 'detail_hash', hash: detail_hash, detail, mode };
  }

  if (event === 'tool_not_allowed') {
    // Tool grant refusal (guard SPHYR_ALLOWED_TOOLS). The only mode the guard emits is BLOCK:
    // a refused call is never "logged and allowed". allowlist_hash ties the entry to the list
    // that refused it (sha256 of the sorted allowed names as JSON) without storing the list.
    const { reason, allowlist_hash } = body;
    if (mode !== 'BLOCK') return 'mode must be BLOCK for tool_not_allowed';
    if (!isNonEmptyString(reason, MAX_FIELD_LEN)) return 'reason must be 1-128 chars';
    if (typeof allowlist_hash !== 'string' || !HEX64_RE.test(allowlist_hash))
      return 'allowlist_hash must be 64 hex chars';
    // Canonical detail JSON — field order MUST match the SDK's detail_hash input.
    const detail = JSON.stringify({ reason, allowlist_hash, mode });
    return { ...common, hashFieldName: 'detail_hash', hash: detail_hash, detail, mode };
  }

  // tool_arg_entropy_detected
  const { field, entropy } = body;
  if (!isNonEmptyString(field, MAX_FIELD_LEN)) return 'field must be 1-128 chars';
  if (typeof entropy !== 'number' || !Number.isFinite(entropy) || entropy < 0 || entropy > 8) {
    return 'entropy must be a finite number in [0, 8]';
  }
  const detail = JSON.stringify({ field, entropy, mode });
  return { ...common, hashFieldName: 'detail_hash', hash: detail_hash, detail, mode };
}

const toolLogRouter = new Hono<{ Bindings: Env; Variables: { request_id: string } }>();

toolLogRouter.post('/', async (c) => {
  const request_id = c.get('request_id');
  const env = c.env;

  // ── 1. Body size cap before parsing  ─────────────────────────────
  const text = await c.req.text();
  if (text.length > MAX_BODY_BYTES) {
    return c.json(errorResponse('PAYLOAD_TOO_LARGE', `Body exceeds ${MAX_BODY_BYTES} bytes.`, request_id), 413);
  }

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return c.json(errorResponse('INVALID_BODY', 'Body must be valid JSON.', request_id), 400);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return c.json(errorResponse('INVALID_BODY', 'Body must be a JSON object.', request_id), 400);
  }

  // ── 2. Field validation ──────────────────────────────────────────────────────
  const parsed = parseBody(raw as Record<string, unknown>);
  if (typeof parsed === 'string') {
    return c.json(errorResponse('INVALID_BODY', parsed, request_id), 400);
  }

  // ── 3. Timestamp freshness (replay window bound) ────────────────────────────
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - parsed.ts) > TS_TOLERANCE_SEC) {
    return c.json(
      errorResponse('TS_OUT_OF_RANGE', `ts must be within ±${TS_TOLERANCE_SEC}s of server time.`, request_id),
      400,
    );
  }

  // ── 4. Session resolution (KV) ───────────────────────────────────────────────
  const session: SessionData | null = parseSession(await env.SESSIONS.get(`sess:${parsed.sessToken}`));
  if (!session) {
    return c.json(errorResponse('SESS_INVALID', 'Session not found or expired.', request_id), 401);
  }

  // ── 5. Nonce binding — the posted nonce must be the session's nonce ─────────
  if (!constantTimeEqual(parsed.sessNonce, session.nonce)) {
    return c.json(errorResponse('SESS_INVALID', 'Session nonce mismatch.', request_id), 401);
  }

  // ── 6. Per-key rate limit (fail-closed) ─────────────────────────────────────
  const rl = await checkWindowRateLimit(
    env.SESSION_GUARD,
    `tool_log:${session.key_id}`,
    RATE_WINDOW_SEC,
    RATE_MAX,
    request_id,
    true,
  );
  if (!rl.allowed) {
    return c.json(
      {
        ...errorResponse('RATE_LIMITED', 'Tool-log ingest rate limit exceeded.', request_id),
        retry_after_ms: rl.resetInMs,
      },
      429,
    );
  }

  // ── 7. HMAC verification (signToolCallLog contract) ─────────────────────────
  // getHmacSecret never throws and never returns an empty string — on a missing row
  // or decrypt failure it returns the random unresolvable-secret dummy
  // (getUnresolvableSecret), a per-isolate value an attacker cannot guess and therefore
  // cannot forge a signature against. The verifyHmac step below fails closed
  // (401 SIG_INVALID) for those cases, so no try/catch or empty-check is needed (WR-04,
  // SEC-2026-0630-01). NOTE: this path has no constant-time pad — its key-existence
  // timing oracle is a SEPARATE pre-existing item, not addressed here.
  const secret = await getHmacSecret(session.key_id, env.DB, buildKeyring(env), request_id);

  // Reconstruct the canonical signed payload — field order MUST match
  // sdk/ts/guard-crypto.ts signToolCallLog exactly.
  const canonical = JSON.stringify({
    tool_name: parsed.toolName,
    [parsed.hashFieldName]: parsed.hash,
    server_name: parsed.serverName,
    ts: parsed.ts,
    trace_id: parsed.traceId,
    nonce: parsed.sessNonce,
  });
  if (!(await verifyHmac(canonical, parsed.sig, secret))) {
    return c.json(errorResponse('SIG_INVALID', 'Signature verification failed.', request_id), 401);
  }

  // ── 8. Detail-hash binding for security events (W-6) ────────────────────────
  // The sig covers detail_hash; recomputing detail_hash from the posted fields
  // binds the actual patterns / entropy values to the signature.
  if (parsed.detail !== null && (await sha256(parsed.detail)) !== parsed.hash) {
    return c.json(
      errorResponse('DETAIL_HASH_MISMATCH', 'detail_hash does not match the posted detail fields.', request_id),
      400,
    );
  }

  // ── 9. Persist (INSERT OR IGNORE — replay of the same key/trace/event dedupes) ─
  const now = Date.now();
  const [userIdHash, sessTokenHash] = await Promise.all([
    saltedHash(session.user_id, env.LOG_SALT, 'user_id'),
    saltedHash(parsed.sessToken, env.LOG_SALT, 'sess_token'),
  ]);
  await env.DB.prepare(
    `INSERT OR IGNORE INTO tool_call_logs
       (id, key_id, user_id_hash, agent_id, event, tool_name, server_name,
        payload_hash, detail, mode, trace_id, sess_token_hash, client_ts, created_at, retain_until)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      crypto.randomUUID(),
      session.key_id,
      userIdHash,
      session.agent_id ?? null,
      parsed.event,
      parsed.toolName,
      parsed.serverName,
      parsed.detail === null ? parsed.hash : null,
      parsed.detail,
      parsed.mode,
      parsed.traceId,
      sessTokenHash,
      parsed.ts,
      now,
      now + DEFAULTS.LOG_RETAIN_DAYS * 24 * 60 * 60 * 1000,
    )
    .run();

  return c.body(null, 204);
});

export default toolLogRouter;
