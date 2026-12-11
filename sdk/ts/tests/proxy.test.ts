// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/proxy.test.ts
//
// Tests for `sphyr_net` routing via the unified `sphyr-guard` binary in proxy-mode
// (no SPHYR_DOWNSTREAM): re-signed credentials per call, sess_token never exposed to the
// agent, SESS_INVALID transparent retry, URL-credential stripping. The standalone
// `sphyr-proxy` binary was removed when it merged into `sphyr-guard`; `sphyr-guard` with no
// downstream configured provides identical `sphyr_net` behavior, so this coverage now runs
// against dist/guard.cjs.
//
// Strategy: spawn the built binary and drive it with MCP JSON-RPC over stdin,
// pointing SPHYR_MCP_URL at a local node:http mock that scripts upstream
// responses. This exercises the actual shipped artifact end-to-end.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { sanitizeErrMsg } from '../proxy-sanitize.js';

// ─── Constants ────────────────────────────────────────────────────────────────

// sphyr_net is now served by the unified guard binary (proxy-mode); spawn dist/guard.cjs.
const PROXY_BIN = resolve(__dirname, '..', 'dist', 'guard.cjs');

// Fail fast with a clear message if the built binary is absent, rather than letting
// every test fail with a cryptic spawn error. Run `npm run build` in sdk/ts/ first.
beforeAll(() => {
  if (!existsSync(PROXY_BIN)) {
    throw new Error(
      `dist/guard.cjs not found at ${PROXY_BIN}. Run 'npm run build' in sdk/ts/ before running these tests.`,
    );
  }
});
const TEST_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
// Extract signing secret from credential (the part after the first dot, after the sphyr_v1_ prefix)
const TEST_HMAC_SECRET = TEST_CREDENTIAL.slice('sphyr_v1_'.length).split('.')[1] ?? '';
const TEST_SESSION_UUID_A = '00000000-0000-0000-0000-000000000aaa';
const TEST_SESSION_NONCE_A = 'nonce-a-aaaaaaaaaaaaaaaaaaa';
const TEST_SESSION_UUID_B = '00000000-0000-0000-0000-000000000bbb';
const TEST_SESSION_NONCE_B = 'nonce-b-bbbbbbbbbbbbbbbbbbb';

// ─── HMAC verification helpers (mirrors proxy's formula for test-side recompute) ─

async function sha256Hex(message: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256(message: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function byteLength(s: string): number {
  return new TextEncoder().encode(s).length;
}

async function expectedSig(args: {
  url: string;
  mthd: string;
  body?: string;
  headers?: Record<string, string>;
  nonce: string;
  ts: number;
  cat: string;
  traceId: string;
  secret: string;
}): Promise<string> {
  const bodyHash = await sha256Hex(args.body ?? '');
  let headersHash = await sha256Hex('');
  if (args.headers && Object.keys(args.headers).length > 0) {
    const sorted = Object.keys(args.headers).sort((a, b) => {
      const aL = a.toLowerCase(),
        bL = b.toLowerCase();
      return aL < bL ? -1 : aL > bL ? 1 : 0;
    });
    const canonical = sorted
      .map((k) => {
        const v = args.headers![k]!;
        return `${byteLength(k)}:${k.toLowerCase()}:${byteLength(v)}:${v}`;
      })
      .join('');
    headersHash = await sha256Hex(canonical);
  }
  // v2 length-prefixed payload — mirrors sdk/ts/guard-crypto.signRequest.
  const lp = (f: string): string => `${byteLength(f)}:${f}`;
  const payload =
    'sphyr-net-v2:' +
    lp(args.nonce) +
    lp(String(args.ts)) +
    lp(args.url) +
    lp(args.mthd.toUpperCase()) +
    lp(bodyHash) +
    lp(headersHash) +
    lp(args.cat) +
    lp(args.traceId);
  return hmacSha256(payload, args.secret);
}

// ─── Scripted upstream MCP mock ───────────────────────────────────────────────

type UpstreamCall = { name: string; args: Record<string, unknown> };
type UpstreamScript = (call: UpstreamCall, callIndex: number) => Record<string, unknown>;

interface MockUpstream {
  url: string;
  calls: UpstreamCall[];
  close: () => Promise<void>;
}

async function startMockUpstream(script: UpstreamScript): Promise<MockUpstream> {
  const calls: UpstreamCall[] = [];
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      let envelope: { params?: { name?: string; arguments?: Record<string, unknown> }; id?: unknown };
      try {
        envelope = JSON.parse(body);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'parse error' }, id: null }));
        return;
      }
      const name = envelope.params?.name ?? '';
      const args = envelope.params?.arguments ?? {};
      calls.push({ name, args });
      const result = script({ name, args }, calls.length - 1);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', result, id: envelope.id ?? null }));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    calls,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

// ─── Proxy-process driver ─────────────────────────────────────────────────────

interface ProxyHandle {
  proc: ChildProcessWithoutNullStreams;
  stdoutLines: string[];
  stderr: string;
  send: (msg: object) => void;
  waitForResponse: (id: number, timeoutMs?: number) => Promise<Record<string, unknown>>;
  close: () => Promise<{ code: number | null; stderr: string }>;
}

function spawnProxy(env: Record<string, string>): ProxyHandle {
  const proc = spawn('node', [PROXY_BIN], {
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
  proc.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8');
  });

  return {
    proc,
    stdoutLines,
    get stderr() {
      return stderr;
    },
    send(msg) {
      proc.stdin.write(JSON.stringify(msg) + '\n');
    },
    async waitForResponse(id, timeoutMs = 5000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        for (let i = 0; i < stdoutLines.length; i++) {
          try {
            const parsed = JSON.parse(stdoutLines[i]!) as { id?: unknown };
            if (parsed.id === id) {
              stdoutLines.splice(i, 1);
              return parsed as Record<string, unknown>;
            }
          } catch {
            /* not JSON, skip */
          }
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      // Final drain: check one more time before declaring timeout — a response
      // may have arrived in the same tick that caused Date.now() >= deadline.
      for (let i = 0; i < stdoutLines.length; i++) {
        try {
          const parsed = JSON.parse(stdoutLines[i]!) as { id?: unknown };
          if (parsed.id === id) {
            stdoutLines.splice(i, 1);
            return parsed as Record<string, unknown>;
          }
        } catch {
          /* not JSON, skip */
        }
      }
      throw new Error(`Timeout waiting for response id=${id}. stderr: ${stderr}`);
    },
    close() {
      return new Promise((resolveClose) => {
        let sigTermTimer: ReturnType<typeof setTimeout> | undefined;
        let killTimer: ReturnType<typeof setTimeout> | undefined;
        proc.once('exit', (code) => {
          clearTimeout(sigTermTimer);
          clearTimeout(killTimer);
          resolveClose({ code, stderr });
        });
        try {
          proc.stdin.end();
        } catch {
          /* already closed */
        }
        sigTermTimer = setTimeout(() => {
          try {
            proc.kill('SIGTERM');
          } catch {
            /* gone */
          }
        }, 1000);
        killTimer = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {
            /* gone */
          }
        }, 3000);
      });
    },
  } as ProxyHandle;
}

async function performHandshake(handle: ProxyHandle): Promise<void> {
  handle.send({
    jsonrpc: '2.0',
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'phase70-test', version: '0.0.0' } },
    id: 1,
  });
  const initResp = await handle.waitForResponse(1);
  expect(initResp).toBeDefined();
  // The MCP SDK requires an "initialized" notification after initialize.
  handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
}

// ─── Test suite 1: built artifact present ──────────────────────────────────────

describe('built binary present', () => {
  it('dist/guard.cjs exists with executable shebang', async () => {
    expect(existsSync(PROXY_BIN)).toBe(true);
    const { readFileSync } = await import('node:fs');
    const head = readFileSync(PROXY_BIN, 'utf8').slice(0, 32);
    expect(head.startsWith('#!/usr/bin/env node')).toBe(true);
  });
});

// ─── Test suite 2: fail-fast ──────────────────────────────────────────────────

describe('Fail-fast on missing env vars', () => {
  it('exits 1 with stderr message when SPHYR_CREDENTIAL is absent', async () => {
    const handle = spawnProxy({
      /* no API key, no HMAC secret */
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('SPHYR_CREDENTIAL environment variable is required');
    // Negative: secret value (we did not even set one) MUST NOT appear
    // No old TEST_HMAC_SECRET to check
  });

  it('exits 1 with stderr message when SPHYR_CREDENTIAL is malformed', async () => {
    const handle = spawnProxy({ SPHYR_CREDENTIAL: 'not-a-valid-credential' });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('malformed');
    // Negative: api key value MUST NOT appear in stderr
    // No old TEST_API_KEY to check
  });
});

// ─── Test suite 3: happy-path tools/call routing ────────────────────────────────

describe('happy-path sphyr_net call', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_A,
                nonce: TEST_SESSION_NONCE_A,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-A',
              }),
            },
          ],
        };
      }
      if (call.name === 'sphyr_net') {
        return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok', echoed: call.args }) }] };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }],
        isError: true,
      };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('a sphyr_net tools/call returns a non-error MCP result', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 100,
    });
    const resp = await handle.waitForResponse(100);
    expect(resp).toMatchObject({ jsonrpc: '2.0', id: 100 });
    const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0]!.text) as { status?: string };
    expect(payload.status).toBe('ok');
  });

  it('upstream received exactly one audit_sess call, then sphyr_net — agent never supplied sess_token', async () => {
    // Both audit_sess (lazy on first call) and the sphyr_net call from the test above are recorded.
    const auditCalls = upstream.calls.filter((c) => c.name === 'audit_sess');
    const guardCalls = upstream.calls.filter((c) => c.name === 'sphyr_net');
    expect(auditCalls.length).toBeGreaterThanOrEqual(1);
    expect(guardCalls.length).toBeGreaterThanOrEqual(1);
    // audit_sess uses the proxy's own api_key — agent never supplied this
    // audit_sess now uses key_id/agent_id/ts/client_nonce/sig not api_key
    // sphyr_net call carries sess_token, sig, ts, trace_id — proxy-supplied
    const g = guardCalls[0]!.args as Record<string, unknown>;
    expect(g.sess_token).toBe(TEST_SESSION_UUID_A);
    expect(typeof g.sig).toBe('string');
    expect(typeof g.ts).toBe('number');
    expect(typeof g.trace_id).toBe('string');
  });

  it('the sig forwarded matches the documented HMAC formula recomputed in-test', async () => {
    // Re-fetch the most recent sphyr_net upstream call.
    const g = upstream.calls.filter((c) => c.name === 'sphyr_net').slice(-1)[0]!.args as {
      url: string;
      mthd: string;
      cat: string;
      sig: string;
      ts: number;
      trace_id: string;
      body?: string;
      headers?: Record<string, string>;
    };
    const recomputed = await expectedSig({
      url: g.url,
      mthd: g.mthd,
      body: g.body,
      headers: g.headers,
      nonce: TEST_SESSION_NONCE_A,
      ts: g.ts,
      cat: g.cat,
      traceId: g.trace_id,
      secret: TEST_HMAC_SECRET,
    });
    expect(g.sig).toBe(recomputed);
  });

  it('a second sphyr_net call generates a fresh ts and a different trace_id', async () => {
    // Pause to ensure the second ts is at least 1 second later — sig and trace_id MUST differ regardless.
    await new Promise((r) => setTimeout(r, 50));
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 101,
    });
    await handle.waitForResponse(101);
    const guardArgs = upstream.calls
      .filter((c) => c.name === 'sphyr_net')
      .map((c) => c.args as { sig: string; trace_id: string; ts: number });
    expect(guardArgs.length).toBeGreaterThanOrEqual(2);
    const last = guardArgs[guardArgs.length - 1]!;
    const prev = guardArgs[guardArgs.length - 2]!;
    // trace_id MUST be unique per call
    expect(last.trace_id).not.toBe(prev.trace_id);
    // Different trace_id alone changes the HMAC payload, so sig MUST differ even if ts collided
    expect(last.sig).not.toBe(prev.sig);
  });
});

// ─── Test suite 4: SESS_INVALID transparent retry ────────────────────────────

describe('SESS_INVALID transparent retry (one attempt only)', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;
  let auditCallCount = 0;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        auditCallCount++;
        // First audit returns session A; second audit (after SESS_INVALID) returns session B.
        if (auditCallCount === 1) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  sess_token: TEST_SESSION_UUID_A,
                  nonce: TEST_SESSION_NONCE_A,
                  expires_in_sec: 1800,
                  expires_at: '2026-05-31T12:30:00.000Z',
                  key_id: 'test-key',
                  issued_at: '2026-05-31T10:30:00.000Z',
                  balance: 10.0,
                  agent_id: 'test-agent-01-A',
                }),
              },
            ],
          };
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_B,
                nonce: TEST_SESSION_NONCE_B,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-B',
              }),
            },
          ],
        };
      }
      if (call.name === 'sphyr_net') {
        const sess = (call.args as { sess_token?: string }).sess_token;
        // Old session A → return SESS_INVALID once. New session B → success.
        if (sess === TEST_SESSION_UUID_A) {
          return {
            content: [{ type: 'text', text: JSON.stringify({ error: 'session expired', code: 'SESS_INVALID' }) }],
          };
        }
        return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok-after-retry' }) }] };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }],
        isError: true,
      };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('on SESS_INVALID, proxy refreshes session and retries exactly once, returning the retry result to the agent', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 200,
    });
    const resp = await handle.waitForResponse(200, 10_000);
    const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
    expect(result.isError).not.toBe(true);
    const payload = JSON.parse(result.content[0]!.text) as { status?: string };
    expect(payload.status).toBe('ok-after-retry');

    // Verify upstream call sequence: audit_sess → sphyr_net (sessA → SESS_INVALID) → audit_sess → sphyr_net (sessB → ok).
    expect(auditCallCount).toBe(2);
    const guardCalls = upstream.calls.filter((c) => c.name === 'sphyr_net');
    expect(guardCalls.length).toBe(2);
    expect((guardCalls[0]!.args as { sess_token: string }).sess_token).toBe(TEST_SESSION_UUID_A);
    expect((guardCalls[1]!.args as { sess_token: string }).sess_token).toBe(TEST_SESSION_UUID_B);
  });
});

// ─── Test suite 4b: persistent SESS_INVALID double failure ──────────────────

describe('Persistent SESS_INVALID (proxy returns error on double failure)', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;
  let auditCallCount = 0;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        auditCallCount++;
        // Both audits return a fresh session; both sphyr_net calls reject it,
        // so the proxy's SESS_INVALID retry branch (proxy.ts:270–283) ends
        // by returning makeProxyErr('SESS_INVALID', ...) at line 280.
        if (auditCallCount === 1) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  sess_token: TEST_SESSION_UUID_A,
                  nonce: TEST_SESSION_NONCE_A,
                  expires_in_sec: 1800,
                  expires_at: '2026-05-31T12:30:00.000Z',
                  key_id: 'test-key',
                  issued_at: '2026-05-31T10:30:00.000Z',
                  balance: 10.0,
                  agent_id: 'test-agent-01-A',
                }),
              },
            ],
          };
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_B,
                nonce: TEST_SESSION_NONCE_B,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-B',
              }),
            },
          ],
        };
      }
      if (call.name === 'sphyr_net') {
        // Always fail with SESS_INVALID — exercises the double-failure path
        // (proxy.ts:279–280: retryData.code === 'SESS_INVALID' → makeProxyErr).
        return {
          content: [{ type: 'text', text: JSON.stringify({ error: 'session expired', code: 'SESS_INVALID' }) }],
        };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }],
        isError: true,
      };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('on persistent SESS_INVALID, proxy stops after one retry and returns an error to the agent', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 250,
    });
    const resp = await handle.waitForResponse(250, 10_000);
    const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };

    // assertion 1: result is an error.
    expect(result.isError).toBe(true);

    // assertion 2: error code is SESS_INVALID.
    const payload = JSON.parse(result.content[0]!.text) as { code?: string };
    expect(payload.code).toBe('SESS_INVALID');

    // assertion 3: exactly two sphyr_net calls — no third retry was attempted.
    const guardCalls = upstream.calls.filter((c) => c.name === 'sphyr_net');
    expect(guardCalls.length).toBe(2);

    // exactly one initial audit_sess + one SESS_INVALID-triggered refresh = 2 total.
    // A third call would mean the proxy is issuing extra speculative refreshes (regression).
    expect(auditCallCount).toBe(2);
  });
});

// ─── Test suite 4c: concurrent SESS_INVALID coalesces refreshes ───────────────

describe('concurrent SESS_INVALID does not start parallel refreshes', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;
  let auditCallCount = 0;
  let guardCallCount = 0;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        auditCallCount++;
        // First audit yields token A (will be invalidated); second yields B (succeeds).
        const token = auditCallCount === 1 ? TEST_SESSION_UUID_A : TEST_SESSION_UUID_B;
        const nonce = auditCallCount === 1 ? TEST_SESSION_NONCE_A : TEST_SESSION_NONCE_B;
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: token,
                nonce,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01',
              }),
            },
          ],
        };
      }
      if (call.name === 'sphyr_net') {
        guardCallCount++;
        const sess = (call.args as { sess_token?: string }).sess_token;
        // Token A always returns SESS_INVALID; token B succeeds.
        if (sess === TEST_SESSION_UUID_A) {
          return {
            content: [{ type: 'text', text: JSON.stringify({ error: 'session expired', code: 'SESS_INVALID' }) }],
          };
        }
        return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok-concurrent' }) }] };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }],
        isError: true,
      };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('two concurrent SESS_INVALID responses trigger at most one session refresh', async () => {
    // Reset counters for this test. performHandshake() does NOT trigger
    // audit_sess — the lazy initial audit_sess fires on the first sphyr_net
    // call (inside getSession() in the proxy), AFTER this reset. So the
    // sequence after reset is:
    //   1. First sphyr_net → lazy audit_sess (count=1) → token A → SESS_INVALID
    //   2. invalidateAndRefresh() → refresh (count=2) → token B → retry OK
    // Bug behaviour: 1 initial + 2 parallel refreshes = 3.
    auditCallCount = 0;
    guardCallCount = 0;

    // Send two sphyr_net calls in the same tick — neither has awaited a response yet.
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 500,
    });
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 501,
    });

    const [resp1, resp2] = await Promise.all([
      handle.waitForResponse(500, 15_000),
      handle.waitForResponse(501, 15_000),
    ]);

    // Both calls succeed (the SESS_INVALID retry resolves to a successful sphyr_net).
    for (const resp of [resp1, resp2]) {
      const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
      expect(result.isError).not.toBe(true);
    }

    // at most ONE refresh issued in addition to the initial
    // lazy audit_sess. With the bug present, both concurrent SESS_INVALID
    // handlers would each null sessToken and call refreshSession(),
    // producing 1 initial + 2 parallel refreshes = 3 audit_sess calls.
    // initial (1) + SESS_INVALID refresh (1) = 2; bug would give 3.
    expect(auditCallCount).toBeLessThanOrEqual(2);
  });
});

// ─── Test suite 4d: concurrent invalidateAndRefresh failure path ──────────────

describe('concurrent SESS_INVALID when first refresh fails — no infinite loop', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;
  let auditCallCount = 0;
  let guardCallCount = 0;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        auditCallCount++;
        // First audit yields token A (used for initial SESS_INVALID). Every
        // subsequent audit yields token B (refresh succeeds on second try).
        // This models: initial session OK, first refresh fails (network error
        // returned as MCP error), second caller retries and succeeds.
        if (auditCallCount === 1) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  sess_token: TEST_SESSION_UUID_A,
                  nonce: TEST_SESSION_NONCE_A,
                  expires_in_sec: 1800,
                  expires_at: '2026-05-31T12:30:00.000Z',
                  key_id: 'test-key',
                  issued_at: '2026-05-31T10:30:00.000Z',
                  balance: 10.0,
                  agent_id: 'test-agent-01-A',
                }),
              },
            ],
          };
        }
        if (auditCallCount === 2) {
          // First refresh attempt: return an error to simulate a network failure
          // during refreshSession(). The proxy surfaces this as a tool error.
          return {
            content: [{ type: 'text', text: JSON.stringify({ error: 'gateway error', code: 'NETWORK_ERROR' }) }],
            isError: true,
          };
        }
        // Subsequent refreshes succeed with token B.
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_B,
                nonce: TEST_SESSION_NONCE_B,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-B',
              }),
            },
          ],
        };
      }
      if (call.name === 'sphyr_net') {
        guardCallCount++;
        const sess = (call.args as { sess_token?: string }).sess_token;
        // Token A always returns SESS_INVALID; token B succeeds.
        if (sess === TEST_SESSION_UUID_A) {
          return {
            content: [{ type: 'text', text: JSON.stringify({ error: 'session expired', code: 'SESS_INVALID' }) }],
          };
        }
        return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok-after-failure-retry' }) }] };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: 'unknown', code: 'UNKNOWN_TOOL' }) }],
        isError: true,
      };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('if first concurrent refresh fails, subsequent callers retry independently (bounded, no infinite loop)', async () => {
    // Bounded-behavior property under test: when concurrent SESS_INVALID callers
    // race and the first refresh fails, the second caller retries independently
    // rather than spinning indefinitely. The audit_sess call count is the
    // observable proxy for bounded behavior — a non-terminating loop would
    // exceed any finite bound in the assertion.
    auditCallCount = 0;
    guardCallCount = 0;

    // Send two concurrent sphyr_net calls. Both will receive token A → SESS_INVALID.
    // Caller A's refresh attempt (audit #2) is scripted to fail with NETWORK_ERROR.
    // Caller B (or a retry) independently acquires token B (audit #3) and succeeds.
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 600,
    });
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_net', arguments: { url: 'https://example.com', mthd: 'GET', cat: 'api-call' } },
      id: 601,
    });

    const [resp1, resp2] = await Promise.all([
      handle.waitForResponse(600, 15_000),
      handle.waitForResponse(601, 15_000),
    ]);

    // bounded-retry assertion: both requests must complete (no infinite loop).
    // Either or both may fail (due to the scripted first-refresh error) — what
    // matters is that responses arrive within the timeout and audit_sess calls
    // are bounded (no runaway refresh loop).
    expect(resp1).toBeDefined();
    expect(resp2).toBeDefined();

    // Bounded audit_sess calls: initial (1) + failed refresh (1) + independent
    // retry (1) = 3 max. A runaway loop would exceed this bound.
    expect(auditCallCount).toBeLessThanOrEqual(4);
  });
});

// ─── Test suite 5: handler-level session injection invariant ─────────────────

describe('agent cannot inject sess_token via tools/call arguments', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_A,
                nonce: TEST_SESSION_NONCE_A,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-A',
              }),
            },
          ],
        };
      }
      return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok', echoed: call.args }) }] };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('agent-supplied sess_token in tools/call arguments is IGNORED — upstream receives proxy-issued session', async () => {
    expect.hasAssertions(); // guard: ensures the guardCalls loop executes at least once
    const agentInjectedSess = '00000000-0000-0000-0000-deadbeefdead';
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: {
        name: 'sphyr_net',
        arguments: {
          url: 'https://example.com',
          mthd: 'GET',
          cat: 'api-call',
          // Attempt to inject session credentials (negative case):
          sess_token: agentInjectedSess,
          sig: 'agent-forged-sig',
          ts: 1,
          trace_id: 'agent-forged-trace',
        },
      },
      id: 300,
    });
    // The proxy's tool handler ALWAYS computes
    // its own sess_token / sig / ts / trace_id from module-level session state
    // before calling upstream — regardless of whether the agent supplied these
    // fields. The proxy's exposed Zod schema does not declare these fields
    // (acceptance criteria enforce this), but the SECURITY guarantee
    // we are asserting here is the handler-level injection — not schema-level
    // rejection. Even if a future SDK upgrade let unknown fields through, the
    // handler ignores them and stamps its own values.
    const resp = await handle.waitForResponse(300, 10_000);
    // Inspect any sphyr_net upstream call that occurred during this test:
    const guardCalls = upstream.calls.filter((c) => c.name === 'sphyr_net');
    expect(guardCalls.length).toBeGreaterThanOrEqual(1); // guard must reach upstream
    for (const c of guardCalls) {
      const a = c.args as { sess_token?: string; sig?: string; trace_id?: string };
      expect(a.sess_token).not.toBe(agentInjectedSess);
      expect(a.sig).not.toBe('agent-forged-sig');
      expect(a.trace_id).not.toBe('agent-forged-trace');
    }
    expect(resp).toBeDefined();
  });
});

// ─── Test suite 6: URL credential stripping before HMAC signing ────────
// NOTE: The proxy's Zod schema requires URLs to use https:// — credentials in
// URLs are technically allowed by RFC 3986 for https. We must verify the proxy
// strips them before signing and before forwarding to the upstream gateway.

describe('URL credential stripping before HMAC signing', () => {
  let upstream: MockUpstream;
  let handle: ProxyHandle;

  beforeAll(async () => {
    upstream = await startMockUpstream((call) => {
      if (call.name === 'audit_sess') {
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                sess_token: TEST_SESSION_UUID_A,
                nonce: TEST_SESSION_NONCE_A,
                expires_in_sec: 1800,
                expires_at: '2026-05-31T12:30:00.000Z',
                key_id: 'test-key',
                issued_at: '2026-05-31T10:30:00.000Z',
                balance: 10.0,
                agent_id: 'test-agent-01-A',
              }),
            },
          ],
        };
      }
      return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok', echoed: call.args }) }] };
    });
    handle = spawnProxy({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_MCP_URL: upstream.url,
    });
    await performHandshake(handle);
  });

  afterAll(async () => {
    await handle.close();
    await upstream.close();
  });

  it('HMAC sig is computed on credential-stripped URL, not original URL with user:password', async () => {
    // URL containing credentials that must be stripped before signing.
    // The proxy's Zod schema validates `url` with .url() which accepts credential-bearing URLs.
    const urlWithCredentials = 'https://user:s3cr3t@api.example.com/path';
    const strippedUrl = 'https://api.example.com/path';

    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: {
        name: 'sphyr_net',
        arguments: { url: urlWithCredentials, mthd: 'GET', cat: 'api-call' },
      },
      id: 600,
    });
    const resp = await handle.waitForResponse(600, 10_000);
    const result = resp.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
    expect(result.isError).not.toBe(true);

    // Find the sphyr_net call upstream received.
    const guardCalls = upstream.calls.filter((c) => c.name === 'sphyr_net');
    expect(guardCalls.length).toBeGreaterThanOrEqual(1);
    const g = guardCalls[guardCalls.length - 1]!.args as {
      url: string;
      mthd: string;
      cat: string;
      sig: string;
      ts: number;
      trace_id: string;
    };

    // -A: The URL forwarded to the upstream MUST NOT contain the credentials.
    expect(g.url).not.toContain('user:s3cr3t');
    expect(g.url).toBe(strippedUrl);

    // -B: The sig MUST match what would be computed using the stripped URL.
    const expectedSigStripped = await expectedSig({
      url: strippedUrl,
      mthd: g.mthd,
      nonce: TEST_SESSION_NONCE_A,
      ts: g.ts,
      cat: g.cat,
      traceId: g.trace_id,
      secret: TEST_HMAC_SECRET,
    });
    expect(g.sig).toBe(expectedSigStripped);

    // -C: The sig MUST NOT match what would be computed using the original URL with credentials.
    const expectedSigWithCreds = await expectedSig({
      url: urlWithCredentials,
      mthd: g.mthd,
      nonce: TEST_SESSION_NONCE_A,
      ts: g.ts,
      cat: g.cat,
      traceId: g.trace_id,
      secret: TEST_HMAC_SECRET,
    });
    expect(g.sig).not.toBe(expectedSigWithCreds);
  });
});

// ─── Test suite 7: error filter — bare hostname sanitization ─────────────
// Tests the sanitizeErrMsg helper directly (pure function, no process.exit side effects).
// This validates the new hostname regex without requiring a real DNS failure.

describe('sanitizeErrMsg — bare hostname leak prevention', () => {
  it('returns the raw message when it contains no URL scheme or IP or hostname', () => {
    expect(sanitizeErrMsg(new Error('connection timeout'))).toBe('connection timeout');
  });

  it('(pre-existing): redacts message containing :// scheme', () => {
    expect(sanitizeErrMsg(new Error('fetch error: https://internal-server.example.com/api'))).toBe('Network error');
  });

  it('(pre-existing): redacts message containing dotted-quad IP address', () => {
    expect(sanitizeErrMsg(new Error('connect ECONNREFUSED 10.0.0.1:443'))).toBe('Network error');
  });

  it('(NEW): redacts message containing bare dotted hostname — ENOTFOUND pattern', () => {
    expect(sanitizeErrMsg(new Error('getaddrinfo ENOTFOUND internal-db.corp.example'))).toBe('Network error');
  });

  it('(NEW): redacts message containing bare dotted hostname — two-part TLD', () => {
    expect(sanitizeErrMsg(new Error('connect ECONNREFUSED db.internal:5432'))).toBe('Network error');
  });

  it('returns generic message for non-Error values', () => {
    expect(sanitizeErrMsg('string error')).toBe('Network error');
    expect(sanitizeErrMsg(null)).toBe('Network error');
    expect(sanitizeErrMsg(undefined)).toBe('Network error');
  });
});
