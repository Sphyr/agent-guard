// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// POST /v1/tool-log — sphyr-guard tool-call audit ingest (closes ).
//
// Contract: the SDK signs each event with
// signToolCallLog — HMAC-SHA256 hex over the canonical JSON
//   JSON.stringify({ tool_name, [hashFieldName]: hash, server_name, ts, trace_id, nonce })
// where hashFieldName is 'args_hash' (call), 'result_hash' (result), or
// 'detail_hash' (tool_poisoning_detected / tool_arg_entropy_detected / tool_not_allowed — W-6).
// The server reconstructs the same canonical JSON to verify.

import { describe, expect, it, beforeAll, beforeEach, vi, afterEach } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { applySchema, seedUser, seedConsoleKeyWithHmac } from '../helpers/db';
import {
  TEST_KEY_ID,
  TEST_USER_ID,
  TEST_HMAC_SECRET,
  TEST_SESS_TOKEN,
  TEST_NONCE,
  TEST_IP,
  seedSession,
} from '../helpers/fixtures';
import { fixtureNowMs, fixtureNowSec } from '../helpers/clock';

const enc = new TextEncoder();

async function hmacHex(message: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(message: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(message));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Mirrors sdk/ts/guard-crypto.ts signToolCallLog exactly. */
async function signToolCallLog(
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
  return hmacHex(payload, secret);
}

const FAKE_HASH = 'a'.repeat(64);

async function buildCallEvent(overrides: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const ts = fixtureNowSec();
  const traceId = crypto.randomUUID();
  const sig = await signToolCallLog(
    'files__read_file',
    FAKE_HASH,
    'args_hash',
    'files',
    ts,
    traceId,
    TEST_NONCE,
    TEST_HMAC_SECRET,
  );
  return {
    event: 'call',
    tool_name: 'files__read_file',
    args_hash: FAKE_HASH,
    server_name: 'files',
    ts,
    trace_id: traceId,
    sig,
    sess_token: TEST_SESS_TOKEN,
    sess_nonce: TEST_NONCE,
    ...overrides,
  };
}

async function buildPoisoningEvent(overrides: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const ts = fixtureNowSec();
  const traceId = crypto.randomUUID();
  const patterns = ['ignore previous instructions'];
  const mode = 'BLOCK';
  const detailHash = await sha256Hex(JSON.stringify({ patterns, mode }));
  const sig = await signToolCallLog(
    'evil__tool',
    detailHash,
    'detail_hash',
    'evil',
    ts,
    traceId,
    TEST_NONCE,
    TEST_HMAC_SECRET,
  );
  return {
    event: 'tool_poisoning_detected',
    tool_name: 'evil__tool',
    server_name: 'evil',
    patterns,
    mode,
    detail_hash: detailHash,
    ts,
    trace_id: traceId,
    sig,
    sess_token: TEST_SESS_TOKEN,
    sess_nonce: TEST_NONCE,
    ...overrides,
  };
}

async function buildEntropyEvent(overrides: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const ts = fixtureNowSec();
  const traceId = crypto.randomUUID();
  const field = 'api_key';
  const entropy = 4.7;
  const mode = 'LOG';
  const detailHash = await sha256Hex(JSON.stringify({ field, entropy, mode }));
  const sig = await signToolCallLog(
    'files__read_file',
    detailHash,
    'detail_hash',
    'files',
    ts,
    traceId,
    TEST_NONCE,
    TEST_HMAC_SECRET,
  );
  return {
    event: 'tool_arg_entropy_detected',
    tool_name: 'files__read_file',
    server_name: 'files',
    field,
    entropy,
    mode,
    detail_hash: detailHash,
    ts,
    trace_id: traceId,
    sig,
    sess_token: TEST_SESS_TOKEN,
    sess_nonce: TEST_NONCE,
    ...overrides,
  };
}

async function buildToolNotAllowedEvent(overrides: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const ts = fixtureNowSec();
  const traceId = crypto.randomUUID();
  const reason = 'not_on_allowlist';
  const allowlistHash = await sha256Hex(JSON.stringify(['files__read_file']));
  const mode = 'BLOCK';
  const detailHash = await sha256Hex(JSON.stringify({ reason, allowlist_hash: allowlistHash, mode }));
  const sig = await signToolCallLog(
    'files__delete_file',
    detailHash,
    'detail_hash',
    'files',
    ts,
    traceId,
    TEST_NONCE,
    TEST_HMAC_SECRET,
  );
  return {
    event: 'tool_not_allowed',
    tool_name: 'files__delete_file',
    server_name: 'files',
    reason,
    allowlist_hash: allowlistHash,
    mode,
    detail_hash: detailHash,
    ts,
    trace_id: traceId,
    sig,
    sess_token: TEST_SESS_TOKEN,
    sess_nonce: TEST_NONCE,
    ...overrides,
  };
}

async function callToolLog(body: unknown): Promise<Response> {
  const req = new Request('http://localhost/v1/tool-log', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': TEST_IP },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const ctx = createExecutionContext();
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

async function countRows(): Promise<number> {
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM tool_call_logs').first<{ n: number }>();
  return row?.n ?? 0;
}

describe('POST /v1/tool-log [@security]', () => {
  beforeAll(async () => {
    await applySchema();
  });

  beforeEach(async () => {
    await env.DB.prepare('DELETE FROM tool_call_logs').run();
    await seedUser(TEST_USER_ID);
    await seedConsoleKeyWithHmac(TEST_KEY_ID, TEST_USER_ID, TEST_HMAC_SECRET);
    await seedSession();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // ── Happy paths ──────────────────────────────────────────────────────────────

  it('accepts a signed call event with 204 and persists the row', async () => {
    const body = await buildCallEvent();
    const res = await callToolLog(body);
    expect(res.status).toBe(204);

    const row = await env.DB.prepare('SELECT * FROM tool_call_logs WHERE trace_id = ?')
      .bind(body.trace_id)
      .first<Record<string, unknown>>();
    expect(row).toBeTruthy();
    expect(row!.event).toBe('call');
    expect(row!.key_id).toBe(TEST_KEY_ID);
    expect(row!.tool_name).toBe('files__read_file');
    expect(row!.server_name).toBe('files');
    expect(row!.payload_hash).toBe(FAKE_HASH);
    // user_id is pseudonymized — the raw id must never land in the row
    expect(row!.user_id_hash).not.toBe(TEST_USER_ID);
    expect(String(row!.user_id_hash)).toMatch(/^[0-9a-f]{64}$/);
    expect(Number(row!.retain_until)).toBeGreaterThan(fixtureNowMs());
  });

  it('accepts a pause/resume control event with empty args_hash (deployed SDK wire format)', async () => {
    const ts = fixtureNowSec();
    const traceId = crypto.randomUUID();
    const sig = await signToolCallLog(
      'sphyr_pause',
      '',
      'args_hash',
      'sphyr-guard',
      ts,
      traceId,
      TEST_NONCE,
      TEST_HMAC_SECRET,
    );
    const res = await callToolLog({
      event: 'call',
      tool_name: 'sphyr_pause',
      args_hash: '',
      server_name: 'sphyr-guard',
      ts,
      trace_id: traceId,
      sig,
      sess_token: TEST_SESS_TOKEN,
      sess_nonce: TEST_NONCE,
    });
    expect(res.status).toBe(204);
    const row = await env.DB.prepare('SELECT tool_name, payload_hash FROM tool_call_logs WHERE trace_id = ?')
      .bind(traceId)
      .first<{ tool_name: string; payload_hash: string }>();
    expect(row?.tool_name).toBe('sphyr_pause');
    expect(row?.payload_hash).toBe('');
  });

  it('accepts a signed result event (result_hash field name bound into sig)', async () => {
    const ts = fixtureNowSec();
    const traceId = crypto.randomUUID();
    const sig = await signToolCallLog(
      'files__read_file',
      FAKE_HASH,
      'result_hash',
      'files',
      ts,
      traceId,
      TEST_NONCE,
      TEST_HMAC_SECRET,
    );
    const res = await callToolLog({
      event: 'result',
      tool_name: 'files__read_file',
      result_hash: FAKE_HASH,
      server_name: 'files',
      ts,
      trace_id: traceId,
      sig,
      sess_token: TEST_SESS_TOKEN,
      sess_nonce: TEST_NONCE,
    });
    expect(res.status).toBe(204);
    const row = await env.DB.prepare('SELECT event, payload_hash FROM tool_call_logs WHERE trace_id = ?')
      .bind(traceId)
      .first<{ event: string; payload_hash: string }>();
    expect(row?.event).toBe('result');
    expect(row?.payload_hash).toBe(FAKE_HASH);
  });

  it('accepts a signed tool_poisoning_detected event and stores patterns + mode', async () => {
    const body = await buildPoisoningEvent();
    const res = await callToolLog(body);
    expect(res.status).toBe(204);
    const row = await env.DB.prepare('SELECT * FROM tool_call_logs WHERE trace_id = ?')
      .bind(body.trace_id)
      .first<Record<string, unknown>>();
    expect(row?.event).toBe('tool_poisoning_detected');
    expect(row?.mode).toBe('BLOCK');
    expect(JSON.parse(String(row?.detail))).toEqual({ patterns: ['ignore previous instructions'], mode: 'BLOCK' });
  });

  it('accepts a signed tool_arg_entropy_detected event', async () => {
    const body = await buildEntropyEvent();
    const res = await callToolLog(body);
    expect(res.status).toBe(204);
    const row = await env.DB.prepare('SELECT * FROM tool_call_logs WHERE trace_id = ?')
      .bind(body.trace_id)
      .first<Record<string, unknown>>();
    expect(row?.event).toBe('tool_arg_entropy_detected');
    expect(row?.mode).toBe('LOG');
    expect(JSON.parse(String(row?.detail))).toEqual({ field: 'api_key', entropy: 4.7, mode: 'LOG' });
  });

  it('accepts a signed tool_not_allowed event and stores reason, allowlist hash and mode (WP7 tool grants)', async () => {
    const body = await buildToolNotAllowedEvent();
    const res = await callToolLog(body);
    expect(res.status).toBe(204);
    const row = await env.DB.prepare('SELECT * FROM tool_call_logs WHERE trace_id = ?')
      .bind(body.trace_id)
      .first<Record<string, unknown>>();
    expect(row?.event).toBe('tool_not_allowed');
    expect(row?.tool_name).toBe('files__delete_file');
    expect(row?.mode).toBe('BLOCK');
    expect(JSON.parse(String(row?.detail))).toEqual({
      reason: 'not_on_allowlist',
      allowlist_hash: body.allowlist_hash,
      mode: 'BLOCK',
    });
  });

  it('rejects a tool_not_allowed event with mode LOG with 400 (a refusal is never log-only)', async () => {
    const detailHash = await sha256Hex(
      JSON.stringify({ reason: 'not_on_allowlist', allowlist_hash: 'a'.repeat(64), mode: 'LOG' }),
    );
    const body = await buildToolNotAllowedEvent({ mode: 'LOG', allowlist_hash: 'a'.repeat(64), detail_hash: detailHash });
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects a tool_not_allowed event with a malformed allowlist_hash with 400', async () => {
    const res = await callToolLog(await buildToolNotAllowedEvent({ allowlist_hash: 'not-hex' }));
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects a tool_not_allowed event whose detail was changed after signing with 400', async () => {
    const res = await callToolLog(await buildToolNotAllowedEvent({ reason: 'tampered_reason' }));
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  // ── Auth failures ────────────────────────────────────────────────────────────

  it('rejects an unknown sess_token with 401 and writes nothing', async () => {
    const body = await buildCallEvent({ sess_token: '00000000-0000-4000-a000-00000000dead' });
    const res = await callToolLog(body);
    expect(res.status).toBe(401);
    expect(await countRows()).toBe(0);
  });

  it('rejects a sess_nonce that does not match the session with 401', async () => {
    const body = await buildCallEvent({ sess_nonce: '00000000-0000-4000-a000-00000000beef' });
    const res = await callToolLog(body);
    expect(res.status).toBe(401);
    expect(await countRows()).toBe(0);
  });

  it('rejects a tampered sig with 401', async () => {
    const body = await buildCallEvent();
    body.sig = (body.sig as string).replace(/^./, (c) => (c === 'a' ? 'b' : 'a'));
    const res = await callToolLog(body);
    expect(res.status).toBe(401);
    expect(await countRows()).toBe(0);
  });

  it('rejects a sig made for a different tool_name (payload binding) with 401', async () => {
    const body = await buildCallEvent();
    body.tool_name = 'files__write_file'; // sig was computed over files__read_file
    const res = await callToolLog(body);
    expect(res.status).toBe(401);
    expect(await countRows()).toBe(0);
  });

  it('rejects an unsigned poisoning event (missing sig) with 400', async () => {
    const body = await buildPoisoningEvent();
    delete body.sig;
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects a poisoning event whose detail fields were tampered post-signing with 400', async () => {
    const body = await buildPoisoningEvent();
    body.patterns = ['benign pattern']; // detail_hash + sig no longer match
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  // ── Freshness + replay ───────────────────────────────────────────────────────

  it('rejects a stale ts (> 300s old) with 400', async () => {
    const ts = fixtureNowSec() - 400;
    const traceId = crypto.randomUUID();
    const sig = await signToolCallLog(
      'files__read_file',
      FAKE_HASH,
      'args_hash',
      'files',
      ts,
      traceId,
      TEST_NONCE,
      TEST_HMAC_SECRET,
    );
    const res = await callToolLog({
      event: 'call',
      tool_name: 'files__read_file',
      args_hash: FAKE_HASH,
      server_name: 'files',
      ts,
      trace_id: traceId,
      sig,
      sess_token: TEST_SESS_TOKEN,
      sess_nonce: TEST_NONCE,
    });
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('deduplicates a replayed event: second identical POST returns 204 but only one row exists', async () => {
    const body = await buildCallEvent();
    expect((await callToolLog(body)).status).toBe(204);
    expect((await callToolLog(body)).status).toBe(204);
    const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM tool_call_logs WHERE trace_id = ?')
      .bind(body.trace_id)
      .first<{ n: number }>();
    expect(row?.n).toBe(1);
  });

  // ── Input validation (length caps) ─────────────────────────────────

  it('rejects a tool_name longer than 256 chars with 400', async () => {
    const body = await buildCallEvent({ tool_name: 'x'.repeat(257) });
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects a body larger than 8 KB with 413', async () => {
    const body = await buildCallEvent({ server_name: 'y'.repeat(9000) });
    const res = await callToolLog(body);
    expect(res.status).toBe(413);
    expect(await countRows()).toBe(0);
  });

  it('rejects an unknown event type with 400', async () => {
    const body = await buildCallEvent({ event: 'exfiltrate' });
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects a malformed args_hash (non-hex) with 400', async () => {
    const body = await buildCallEvent({ args_hash: 'Z'.repeat(64) });
    const res = await callToolLog(body);
    expect(res.status).toBe(400);
    expect(await countRows()).toBe(0);
  });

  it('rejects unparseable JSON with 400', async () => {
    const res = await callToolLog('{not json');
    expect(res.status).toBe(400);
  });

  // ── Rate limiting ────────────────────────────────────────────────────────────

  it('returns 429 when the per-key rate limit window is exhausted', async () => {
    const stub = {
      checkWindow: async () => ({ allowed: false, remaining: 0, current: 601, resetInMs: 30_000 }),
    };
    vi.spyOn(env.SESSION_GUARD, 'get').mockReturnValue(stub as never);
    const body = await buildCallEvent();
    const res = await callToolLog(body);
    expect(res.status).toBe(429);
    expect(await countRows()).toBe(0);
  });
});
