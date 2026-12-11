// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard.test.ts
//
// Unit tests for guard-crypto.ts — TOOL-06 coverage.
// Tests are kept free of McpServer, process, and child_process imports.
//
// Integration tests for guard.ts session enrichment (Task 1 — Plan 137-03):
// guard.ts validates audit_sess responses with auditSessResponseSchema and
// stores sessBalance, sessAgentId, sessExpiresAt. These are tested via the
// built binary (spawn + mock upstream), consistent with proxy.test.ts.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { signRequest, signToolCallLog, hmacSha256, sha256Hex, byteLength } from '../guard-crypto.js';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { resolve } from 'node:path';
import { existsSync } from 'node:fs';

describe('sha256Hex — produces deterministic 64-char lowercase hex digest', () => {
  it('returns a 64-character lowercase hex string for an ASCII input', async () => {
    const result = await sha256Hex('hello world');
    expect(result).toMatch(/^[0-9a-f]{64}$/);
  });

  it('produces an identical digest for two calls with the same input', async () => {
    const first = await sha256Hex('determinism-test');
    const second = await sha256Hex('determinism-test');
    expect(first).toBe(second);
  });

  it('produces a different digest when the input changes by one character', async () => {
    const a = await sha256Hex('hello world');
    const b = await sha256Hex('hello worle');
    expect(a).not.toBe(b);
  });

  it('returns the well-known SHA-256 digest for the empty string', async () => {
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    const result = await sha256Hex('');
    expect(result).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });
});

describe('byteLength — returns UTF-8 byte length, not character count', () => {
  it('returns the same value as string.length for pure ASCII strings', () => {
    const s = 'hello';
    expect(byteLength(s)).toBe(s.length);
  });

  it('returns a byte length strictly greater than string.length for multi-byte characters', () => {
    // "é" is U+00E9, encoded as 2 bytes in UTF-8
    const s = 'café';
    expect(byteLength(s)).toBeGreaterThan(s.length);
    expect(byteLength(s)).toBe(5); // c=1, a=1, f=1, é=2
  });

  it('returns 0 for the empty string', () => {
    expect(byteLength('')).toBe(0);
  });
});

describe('signToolCallLog — payload schema', () => {
  it('produces a 64-character lowercase hex string', async () => {
    const result = await signToolCallLog(
      'my_tool',
      'abc123',
      'args_hash',
      'my-server',
      1716000000,
      'aaaaaaaa-0000-0000-0000-000000000000',
      'test-nonce',
      'test-hmac-secret',
    );
    expect(result).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('signToolCallLog — determinism', () => {
  it('produces identical HMAC for two calls with identical inputs', async () => {
    const args = [
      'my_tool',
      'abc123',
      'args_hash',
      'my-server',
      1716000000,
      'aaaaaaaa-0000-0000-0000-000000000000',
      'test-nonce',
      'test-hmac-secret',
    ] as const;
    const first = await signToolCallLog(...args);
    const second = await signToolCallLog(...args);
    expect(first).toBe(second);
  });
});

describe('signToolCallLog — input sensitivity', () => {
  it('produces a different HMAC when argsHash changes by one character', async () => {
    const base = await signToolCallLog(
      'my_tool',
      'abc123',
      'args_hash',
      'my-server',
      1716000000,
      'aaaaaaaa-0000-0000-0000-000000000000',
      'test-nonce',
      'test-hmac-secret',
    );
    const changed = await signToolCallLog(
      'my_tool',
      'abc124',
      'args_hash',
      'my-server',
      1716000000,
      'aaaaaaaa-0000-0000-0000-000000000000',
      'test-nonce',
      'test-hmac-secret',
    );
    expect(changed).not.toBe(base);
  });
});

describe('signToolCallLog — HMAC distinctness vs signRequest', () => {
  it('produces a different HMAC than signRequest given the same secret, ts, and traceId', async () => {
    const secret = 'test-hmac-secret';
    const ts = 1716000000;
    const traceId = 'aaaaaaaa-0000-0000-0000-000000000000';

    const reqSig = await signRequest(
      'https://api.example.com/v1/test',
      'POST',
      '{"x":1}',
      undefined,
      'test-nonce',
      ts,
      'test-cat',
      traceId,
      secret,
    );
    const logSig = await signToolCallLog('my_tool', 'abc123', 'args_hash', 'my-server', ts, traceId, 'test-nonce', secret);

    expect(logSig).not.toBe(reqSig);
  });
});

describe('signToolCallLog — JSON payload format', () => {
  it('uses args_hash field name when hashFieldName is args_hash (call events)', async () => {
    const toolName = 'my_tool';
    const argsHash = 'abc123';
    const serverName = 'my-server';
    const ts = 1716000000;
    const traceId = 'aaaaaaaa-0000-0000-0000-000000000000';
    const secret = 'test-hmac-secret';

    const nonce = 'test-nonce';
    // Manually compute the expected HMAC using the canonical payload (field order is the contract)
    const expectedPayload = JSON.stringify({
      tool_name: toolName,
      args_hash: argsHash,
      server_name: serverName,
      ts,
      trace_id: traceId,
      nonce,
    });
    const expected = await hmacSha256(expectedPayload, secret);

    const actual = await signToolCallLog(toolName, argsHash, 'args_hash', serverName, ts, traceId, nonce, secret);

    expect(actual).toBe(expected);
  });

  it('uses result_hash field name when hashFieldName is result_hash (result events)', async () => {
    const toolName = 'my_tool';
    const resultHash = 'def456';
    const serverName = 'my-server';
    const ts = 1716000000;
    const traceId = 'aaaaaaaa-0000-0000-0000-000000000000';
    const secret = 'test-hmac-secret';

    const nonce = 'test-nonce';
    // Manually compute the expected HMAC using the canonical payload with result_hash
    const expectedPayload = JSON.stringify({
      tool_name: toolName,
      result_hash: resultHash,
      server_name: serverName,
      ts,
      trace_id: traceId,
      nonce,
    });
    const expected = await hmacSha256(expectedPayload, secret);

    const actual = await signToolCallLog(toolName, resultHash, 'result_hash', serverName, ts, traceId, nonce, secret);

    expect(actual).toBe(expected);
  });

  it('produces different signatures for args_hash vs result_hash with same hash value', async () => {
    const toolName = 'my_tool';
    const hash = 'abc123';
    const serverName = 'my-server';
    const ts = 1716000000;
    const traceId = 'aaaaaaaa-0000-0000-0000-000000000000';
    const nonce = 'test-nonce';
    const secret = 'test-hmac-secret';

    const callSig = await signToolCallLog(toolName, hash, 'args_hash', serverName, ts, traceId, nonce, secret);
    const resultSig = await signToolCallLog(toolName, hash, 'result_hash', serverName, ts, traceId, nonce, secret);

    // The field name is part of the signed payload — different field names produce different HMACs
    expect(callSig).not.toBe(resultSig);
  });
});

// ─── Integration tests: guard.ts session enrichment ────
//
// These tests spawn the built guard binary and drive it with a mock HTTP upstream
// that scripts audit_sess responses. They verify that:
// 1. A full enriched audit_sess response (with balance/expires_at/agent_id/key_id/issued_at)
//    is accepted by the strict auditSessResponseSchema parse — binary operates normally.
// 2. A partial audit_sess response (missing required fields) causes refreshSession to throw
//    so the binary surfaces an error rather than silently storing undefined values.
//
// This integration approach mirrors proxy.test.ts and is necessary because
// sessBalance/sessAgentId/sessExpiresAt are module-level vars not exported by the binary.

const GUARD_BIN = resolve(__dirname, '..', 'dist', 'guard.cjs');
const ENRICHED_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
const ENRICHED_HMAC_SECRET = ENRICHED_CREDENTIAL.slice('sphyr_v1_'.length).split('.')[1] ?? '';

async function hmacSha256Binary(message: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function startMockUpstreamEnriched(
  auditSessBody: Record<string, unknown>,
): Promise<{ url: string; close: () => Promise<void> }> {
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      let envelope: { params?: { name?: string; arguments?: Record<string, unknown> }; id?: unknown };
      try { envelope = JSON.parse(body); } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'parse error' }, id: null }));
        return;
      }
      const name = envelope.params?.name ?? '';
      let result: Record<string, unknown>;
      if (name === 'audit_sess') {
        result = { content: [{ type: 'text', text: JSON.stringify(auditSessBody) }] };
      } else if (name === 'sphyr_net') {
        result = { content: [{ type: 'text', text: JSON.stringify({ status: 'ok' }) }] };
      } else {
        result = { content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }], isError: true };
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', result, id: envelope.id ?? null }));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

function spawnGuardBinary(env: Record<string, string>): {
  proc: ChildProcessWithoutNullStreams;
  stdoutLines: string[];
  send: (msg: object) => void;
  waitForResponse: (id: number, timeoutMs?: number) => Promise<Record<string, unknown>>;
  close: () => Promise<{ code: number | null; stderr: string }>;
} {
  const proc = spawn('node', [GUARD_BIN], {
    env: { PATH: process.env.PATH ?? '', ...env } as unknown as NodeJS.ProcessEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const stdoutLines: string[] = [];
  let stdoutBuf = '';
  proc.stdout.on('data', (chunk: Buffer) => {
    stdoutBuf += chunk.toString('utf8');
    const lines = stdoutBuf.split('\n');
    stdoutBuf = lines.pop() ?? '';
    for (const line of lines) if (line.trim()) stdoutLines.push(line);
  });
  let stderr = '';
  proc.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });

  return {
    proc,
    stdoutLines,
    send(msg) { proc.stdin.write(JSON.stringify(msg) + '\n'); },
    async waitForResponse(id, timeoutMs = 8000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        for (let i = 0; i < stdoutLines.length; i++) {
          try {
            const parsed = JSON.parse(stdoutLines[i]!) as { id?: unknown };
            if (parsed.id === id) { stdoutLines.splice(i, 1); return parsed as Record<string, unknown>; }
          } catch { /* skip */ }
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      throw new Error(`Timeout waiting for response id=${id}. stderr: ${stderr}`);
    },
    close() {
      return new Promise((resolveClose) => {
        let killTimer: ReturnType<typeof setTimeout> | undefined;
        proc.once('exit', (code) => { clearTimeout(killTimer); resolveClose({ code, stderr }); });
        try { proc.stdin.end(); } catch { /* gone */ }
        killTimer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch { /* gone */ } }, 3000);
      });
    },
  };
}

describe('guard.ts — auditSessResponseSchema strict parse (Plan 137-03, Task 1)', () => {
  // Verify dist/guard.cjs exists before running integration tests.
  beforeAll(() => {
    if (!existsSync(GUARD_BIN)) {
      throw new Error(`dist/guard.cjs not found at ${GUARD_BIN}. Run 'npm run build' in sdk/ts/ first.`);
    }
  });

  it('accepts a full enriched audit_sess response and completes a sphyr_net call successfully', async () => {
    // Full 9-field shape matching auditSessResponseSchema (tool_drift_mode optional)
    const fullEnrichedResponse = {
      sess_token: '00000000-0000-0000-0000-000000000099',
      nonce: 'test-nonce-enriched-aaaaaaaaaaaaa',
      expires_in_sec: 1800,
      expires_at: '2026-05-31T12:30:00.000Z',
      key_id: 'test-key',
      issued_at: '2026-05-31T10:30:00.000Z',
      balance: 10.0,
      agent_id: 'test-agent-01',
    };

    const upstream = await startMockUpstreamEnriched(fullEnrichedResponse);
    const handle = spawnGuardBinary({ SPHYR_CREDENTIAL: ENRICHED_CREDENTIAL, SPHYR_MCP_URL: upstream.url });

    try {
      // MCP initialize handshake
      handle.send({ jsonrpc: '2.0', method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0.0.0' } }, id: 1 });
      const initResp = await handle.waitForResponse(1);
      expect(initResp).toBeDefined();
      handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });

      // A sphyr_net call triggers audit_sess refresh; enriched schema parse must succeed.
      handle.send({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } }, id: 100 });
      const resp = await handle.waitForResponse(100);
      const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
      // Must NOT be an error — the enriched parse must succeed
      expect(result.isError).not.toBe(true);
    } finally {
      await handle.close();
      await upstream.close();
    }
  });

  it('rejects a partial audit_sess response (missing required fields) — parse throws, sphyr_net returns error', async () => {
    // Partial body: missing balance, expires_at, agent_id, key_id, issued_at
    // auditSessResponseSchema.parse() must reject this, surfacing as a NETWORK_ERROR to the caller
    const partialResponse = {
      sess_token: '00000000-0000-0000-0000-000000000099',
      nonce: 'test-nonce-partial-aaaaaaaaaaaaa',
      expires_in_sec: 1800,
      // missing: expires_at, key_id, issued_at, balance, agent_id
    };

    const upstream = await startMockUpstreamEnriched(partialResponse);
    const handle = spawnGuardBinary({ SPHYR_CREDENTIAL: ENRICHED_CREDENTIAL, SPHYR_MCP_URL: upstream.url });

    try {
      handle.send({ jsonrpc: '2.0', method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0.0.0' } }, id: 1 });
      const initResp = await handle.waitForResponse(1);
      expect(initResp).toBeDefined();
      handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });

      // sphyr_net triggers audit_sess refresh; strict parse should throw
      handle.send({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } }, id: 101 });
      const resp = await handle.waitForResponse(101, 10_000);
      // Parse failure surfaces as an error response (NETWORK_ERROR or similar)
      const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
      expect(result.isError).toBe(true);
    } finally {
      await handle.close();
      await upstream.close();
    }
  });

  it('accepts a null balance (graceful D1 degradation path) and completes successfully', async () => {
    // balance: null is explicitly valid per auditSessResponseSchema (nullable)
    const nullBalanceResponse = {
      sess_token: '00000000-0000-0000-0000-000000000099',
      nonce: 'test-nonce-null-balance-aaaaaaaaa',
      expires_in_sec: 1800,
      expires_at: '2026-05-31T12:30:00.000Z',
      key_id: 'test-key',
      issued_at: '2026-05-31T10:30:00.000Z',
      balance: null,
      agent_id: 'test-agent-01',
    };

    const upstream = await startMockUpstreamEnriched(nullBalanceResponse);
    const handle = spawnGuardBinary({ SPHYR_CREDENTIAL: ENRICHED_CREDENTIAL, SPHYR_MCP_URL: upstream.url });

    try {
      handle.send({ jsonrpc: '2.0', method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0.0.0' } }, id: 1 });
      await handle.waitForResponse(1);
      handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });

      handle.send({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } }, id: 102 });
      const resp = await handle.waitForResponse(102);
      const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
      // null balance is valid — parse must succeed
      expect(result.isError).not.toBe(true);
    } finally {
      await handle.close();
      await upstream.close();
    }
  });
});
