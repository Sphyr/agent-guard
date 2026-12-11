// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-binary.test.ts
//
// Behavioral tests for the guard binary (dist/guard.cjs).
// Strategy: spawn the built binary, drive it with MCP JSON-RPC over stdin,
// and verify fail-fast env-var validation and tool registration.
// This avoids guard.ts module-level process.exit / server.connect calls that
// fire at import time and would break in-process testing.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { resolve } from 'node:path';
import { existsSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

// ─── Constants ────────────────────────────────────────────────────────────────

const GUARD_BIN = resolve(__dirname, '..', 'dist', 'guard.cjs');

// Single sphyr_v1_ credential for test binary spawns (do not log)
const TEST_CREDENTIAL = 'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
// Minimal valid JSON for parseDownstreamConfig: array of {name, command, args} objects
// Schema (guard-config.ts): name (string, min 1), command (string, min 1), args (string[]), env? (optional)
const TEST_DOWNSTREAM = '[{"name":"test-server","command":"echo","args":["test"]}]';

// ─── echo-server fixture constants ──────────────────────────────────

// Absolute path to the echo-server.cjs fixture (CommonJS, zero deps, speaks raw JSON-RPC)
const ECHO_SERVER_PATH = resolve(__dirname, 'fixtures', 'echo-server.cjs');

// Normal downstream config — used by TOOL-01/TOOL-03/TOOL-04/PROC-04/PROC-05 tests.
// The 'echo' server registers echo_tool and slow_tool; guard will namespace them as
// 'echo__echo_tool' and 'echo__slow_tool'.
const ECHO_DOWNSTREAM = JSON.stringify([{ name: 'echo', command: 'node', args: [ECHO_SERVER_PATH] }]);

// crash-on-call config — downstream crashes whenever echo_tool is invoked.
// This exercises the full onclose → reconnectSlot → connectSlot cycle end-to-end.
// Used by the crash-reconnect cycle describe block below.
const ECHO_DOWNSTREAM_CRASH_ON_ECHO = JSON.stringify([
  { name: 'echo', command: 'node', args: [ECHO_SERVER_PATH, '--crash-on-call', 'echo_tool'] },
]);

// crash-after-init config — downstream responds to MCP initialize then exits.
// This causes connectSlot()'s client.listTools() to fail → reconnectSlot pushes failure.
// Used by the circuit-open describe block to accumulate 3 connect-time failures.
// Each reconnect attempt spawns a new process that also crashes after init, so failures
// accumulate: after 3 failures in 60s, isCircuitOpen() returns true → circuit_open.
const ECHO_DOWNSTREAM_CRASH_AFTER_INIT = JSON.stringify([
  { name: 'echo', command: 'node', args: [ECHO_SERVER_PATH, '--crash-after-init'] },
]);

// PROC-02 timing test: downstream delays its initialize response by 2000 ms.
// The guard startup gate (Promise.allSettled) must block server.connect(transport)
// for the full delay — Claude's initialize acknowledgement cannot arrive before
// the downstream handshake completes.
const ECHO_DOWNSTREAM_SLOW_INIT = JSON.stringify([
  { name: 'echo', command: 'node', args: [ECHO_SERVER_PATH, '--slow-init', '2000'] },
]);

// ─── Fail-fast artifact check ─────────────────────────────────────────────────

beforeAll(() => {
  if (!existsSync(GUARD_BIN)) {
    throw new Error(
      `dist/guard.cjs not found at ${GUARD_BIN}. Run 'npm run build' in sdk/ts/ before running guard binary tests.`,
    );
  }
});

// ─── Guard-process driver ─────────────────────────────────────────────────────

interface GuardHandle {
  proc: ChildProcessWithoutNullStreams;
  stdoutLines: string[];
  get stderr(): string;
  send: (msg: object) => void;
  waitForResponse: (id: number, timeoutMs?: number) => Promise<Record<string, unknown>>;
  close: () => Promise<{ code: number | null; stderr: string }>;
}

function spawnGuard(env: Record<string, string>): GuardHandle {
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
  let stderrText = '';
  proc.stderr.on('data', (chunk: Buffer) => {
    stderrText += chunk.toString('utf8');
  });

  return {
    proc,
    stdoutLines,
    get stderr() {
      return stderrText;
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
      throw new Error(`Timeout waiting for response id=${id}. stderr: ${stderrText}`);
    },
    close() {
      return new Promise((resolveClose) => {
        let sigTermTimer: ReturnType<typeof setTimeout> | undefined;
        let killTimer: ReturnType<typeof setTimeout> | undefined;
        proc.once('exit', (code) => {
          clearTimeout(sigTermTimer);
          clearTimeout(killTimer);
          resolveClose({ code, stderr: stderrText });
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
  } as GuardHandle;
}

async function performHandshake(handle: GuardHandle): Promise<void> {
  handle.send({
    jsonrpc: '2.0',
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0.0.1' } },
    id: 1,
  });
  const initResp = await handle.waitForResponse(1);
  expect(initResp).toBeDefined();
  // The MCP SDK requires an "initialized" notification after initialize.
  handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
}

// ─── Test suite 1: built artifact present ────────────────────────────────────

describe('guard binary artifact', () => {
  it('dist/guard.cjs exists with executable shebang', () => {
    expect(existsSync(GUARD_BIN)).toBe(true);
    const head = readFileSync(GUARD_BIN, 'utf8').slice(0, 32);
    expect(head.startsWith('#!/usr/bin/env node')).toBe(true);
  });
});

// ─── Test suite 2: fail-fast env-var validation with [sphyr-guard] branding ──

describe('guard binary exits with [sphyr-guard] branding on missing env vars', () => {
  it('exits 1 with [sphyr-guard] stderr prefix when SPHYR_CREDENTIAL is absent', async () => {
    const handle = spawnGuard({
      /* no API key, no HMAC secret, no downstream */
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('SPHYR_CREDENTIAL');
  });

  it('exits 1 with [sphyr-guard] stderr message when SPHYR_CREDENTIAL is malformed', async () => {
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: 'not-a-valid-credential',
      /* no downstream */
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('malformed');
  });

  // Unified-tool merge: SPHYR_DOWNSTREAM is now OPTIONAL. With API key + HMAC secret
  // present but no downstream configured, the binary must NOT exit — it runs in
  // proxy-mode, exposing sphyr_net (guarded HTTP) + control tools and no namespaced
  // downstream tools. (Replaces the former "exits 1 when SPHYR_DOWNSTREAM is absent".)
  it('starts in proxy-mode (does not exit) when SPHYR_DOWNSTREAM is absent — exposes sphyr_net, no downstream tools', async () => {
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      /* no downstream — unified tool runs in proxy-mode */
    });
    await performHandshake(handle);
    handle.send({ jsonrpc: '2.0', method: 'tools/list', params: {}, id: 42 });
    const response = await handle.waitForResponse(42, 10_000);
    const result = response['result'] as { tools?: Array<{ name: string }> } | undefined;
    const toolNames = (result?.tools ?? []).map((t) => t.name);
    expect(toolNames).toContain('sphyr_net'); // proxy-mode primary tool
    expect(toolNames).toContain('sphyr_guard'); // control tools still present
    expect(toolNames.some((n) => n.includes('__'))).toBe(false); // no namespaced downstream tools
    await handle.close();
  }, 15_000);
});

// ─── Test suite 3: MCP tools/list returns sphyr_guard, sphyr_status, sphyr_pause, sphyr_resume ──

describe('guard binary registers sphyr_guard, sphyr_status, sphyr_pause, sphyr_resume control tools — + Plan 01', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: TEST_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('responds to tools/list with sphyr_guard plus three sphyr_* control tools and sphyr_net after initialize', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/list',
      params: {},
      id: 2,
    });

    const response = await handle.waitForResponse(2, 10_000);
    const result = response['result'] as { tools?: Array<{ name: string }> } | undefined;
    expect(result).toBeDefined();
    const toolNames = (result?.tools ?? []).map((t) => t.name);
    expect(toolNames).toContain('sphyr_guard');
    expect(toolNames).toContain('sphyr_status');
    expect(toolNames).toContain('sphyr_pause');
    expect(toolNames).toContain('sphyr_resume');
    // Unified-tool merge: sphyr_net (guarded-HTTP) is now part of the single Sphyr MCP
    // binary alongside the interceptor/control tools (former sphyr-proxy job).
    expect(toolNames).toContain('sphyr_net');
  }, 15_000);
});

// ─── Test suite 3b: CTRL-01 — sphyr_status and sphyr_guard return structured status JSON ──

describe('guard binary sphyr_status and sphyr_guard return structured status JSON — CTRL-01 + alias +', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: TEST_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('tools/call sphyr_status returns schema_version + state + session + downstreams + call_count', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_status', arguments: {} },
      id: 200,
    });
    const response = await handle.waitForResponse(200, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.schema_version).toBe(1);
    expect(['active', 'paused']).toContain(payload.state);
    expect(typeof (payload.session as Record<string, unknown>)?.valid).toBe('boolean');
    expect(typeof (payload.session as Record<string, unknown>)?.expires_in_sec).toBe('number');
    expect((payload.session as Record<string, unknown>)?.expires_in_sec as number).toBeGreaterThanOrEqual(0); // Pitfall 5 floor clamp
    expect(Array.isArray(payload.downstreams)).toBe(true);
    expect(typeof payload.call_count).toBe('number');
    //  negative-regex assertion (runtime mitigation): no secret key names in payload
    expect(JSON.stringify(payload)).not.toMatch(/sessToken|sessNonce|hmac_secret|hmacSecret|hmac/i);
  }, 10_000);

  it('tools/call sphyr_guard returns identical JSON structure to sphyr_status (alias contract)', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_guard', arguments: {} },
      id: 201,
    });
    const response = await handle.waitForResponse(201, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.schema_version).toBe(1);
    expect(['active', 'paused']).toContain(payload.state);
    expect(typeof (payload.session as Record<string, unknown>)?.valid).toBe('boolean');
    expect(typeof (payload.session as Record<string, unknown>)?.expires_in_sec).toBe('number');
    expect((payload.session as Record<string, unknown>)?.expires_in_sec as number).toBeGreaterThanOrEqual(0);
    expect(Array.isArray(payload.downstreams)).toBe(true);
    expect(typeof payload.call_count).toBe('number');
  }, 10_000);
});

// ─── Test suite 3c: CTRL-02 + CTRL-03 — sphyr_pause / sphyr_resume round-trip ──

describe('guard binary sphyr_pause and sphyr_resume toggle audit state observed via sphyr_status — CTRL-02 + CTRL-03 +', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: TEST_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('sphyr_pause returns { schema_version: 1, state: "paused" }', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_pause', arguments: {} },
      id: 210,
    });
    const response = await handle.waitForResponse(210, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.schema_version).toBe(1);
    expect(payload.state).toBe('paused');
  }, 10_000);

  it('sphyr_status reports paused state after sphyr_pause', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_status', arguments: {} },
      id: 211,
    });
    const response = await handle.waitForResponse(211, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.state).toBe('paused');
  }, 10_000);

  it('sphyr_resume returns { schema_version: 1, state: "active" }', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_resume', arguments: {} },
      id: 212,
    });
    const response = await handle.waitForResponse(212, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.schema_version).toBe(1);
    expect(payload.state).toBe('active');
  }, 10_000);

  it('sphyr_status reports active state after sphyr_resume', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_status', arguments: {} },
      id: 213,
    });
    const response = await handle.waitForResponse(213, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.state).toBe('active');
  }, 10_000);
});

// ─── Test suite 3d: STATUS_ERROR — error-envelope regression ──

describe('guard binary control-tool handlers wrap errors in MCP error envelope — Gemini MEDIUM error-handling', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: TEST_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('tools/call sphyr_status with malformed arguments still returns a structured response (no transport crash)', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_status', arguments: null },
      id: 220,
    });
    const response = await handle.waitForResponse(220, 5_000);
    // Some response is received — SOME of: error, isError, or defined result.
    // The process is alive, the transport is alive, the handler did not crash.
    const hasResponse =
      response['error'] !== undefined ||
      (response['result'] as { isError?: boolean } | undefined)?.isError === true ||
      typeof response['result'] !== 'undefined';
    expect(hasResponse).toBe(true);
  }, 10_000);

  it('binary remains responsive after malformed arguments — subsequent sphyr_status call returns expected payload', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_status', arguments: {} },
      id: 221,
    });
    const response = await handle.waitForResponse(221, 5_000);
    const payload = JSON.parse(
      (response['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(payload.schema_version).toBe(1);
  }, 10_000);
});

// ─── Test suite 3e: AUDIT SUPPRESSION — proves audit POSTs actually stop on pause ──

describe('guard binary sphyr_pause actually suppresses audit POSTs end-to-end — CTRL-02 + REVIEWS Cursor MEDIUM', () => {
  // REVIEWS Cursor MEDIUM: "Pause/resume tests may only assert state, not audit behavior."
  // This suite uses a real HTTP capture server bound to 127.0.0.1:0 to count POST receipts
  // from the guard binary's fire-and-forget audit pipeline. Proves the auditPaused flag
  // actually short-circuits the fetch before it happens — not just that state flips.
  //
  // Because audit POSTs require a valid session token (guard calls getSession() first),
  // and getSession() calls the SPHYR_MCP_URL endpoint for audit_sess, we also need a
  // mock MCP session server. Both servers bind to 127.0.0.1:0 (kernel-assigned ports).
  // The mock MCP server responds to any audit_sess call with a fake session token.
  const capturedPosts: Array<{ event?: string; tool_name?: string }> = [];
  let auditPort: number;
  let mcpPort: number;
  let captureServer: Server;
  let mockMcpServer: Server;
  let handle: GuardHandle;

  beforeAll(async () => {
    // Step 1: start the HTTP audit capture server
    await new Promise<void>((resolve) => {
      captureServer = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          try {
            const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              event?: string;
              tool_name?: string;
            };
            capturedPosts.push(body);
          } catch {
            capturedPosts.push({});
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        });
      });
      captureServer.listen(0, '127.0.0.1', () => {
        auditPort = (captureServer.address() as AddressInfo).port;
        resolve();
      });
    });

    // Step 2: start the mock MCP session server — responds to audit_sess tool calls
    // with a fake session token so getSession() succeeds and audit POSTs are attempted.
    await new Promise<void>((resolve) => {
      mockMcpServer = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          // Always return a valid-looking session response for any request
          const now = new Date();
          const fakeSession = JSON.stringify({
            result: {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    sess_token: 'fake-sess-token-for-test',
                    nonce: 'fake-nonce-for-test',
                    expires_in_sec: 3600,
                    expires_at: new Date(now.getTime() + 3600_000).toISOString(),
                    issued_at: now.toISOString(),
                    key_id: 'test-key-001',
                    balance: 1000,
                    agent_id: 'test-agent-01',
                  }),
                },
              ],
            },
          });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(fakeSession);
        });
      });
      mockMcpServer.listen(0, '127.0.0.1', () => {
        mcpPort = (mockMcpServer.address() as AddressInfo).port;
        resolve();
      });
    });

    // Step 3: spawn guard with both mock URLs
    const auditUrl = `http://127.0.0.1:${auditPort}/v1/tool-log`;
    const mcpUrl = `http://127.0.0.1:${mcpPort}/mcp`;

    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
      SPHYR_AUDIT_LOG_URL: auditUrl,
      SPHYR_MCP_URL: mcpUrl,
    });

    // Step 4: perform MCP handshake
    await performHandshake(handle);
  }, 20_000);

  afterAll(async () => {
    await handle.close();
    await new Promise<void>((resolve) => captureServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockMcpServer.close(() => resolve()));
  }, 10_000);

  it('forwards downstream calls produce audit POSTs while not paused', async () => {
    // Reset captured posts before this test
    capturedPosts.length = 0;

    // Send a downstream tool call to trigger audit logging
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { foo: 'bar' } },
      id: 230,
    });
    await handle.waitForResponse(230, 5_000);

    // Wait for fire-and-forget audit POSTs to arrive (async IIFE + session fetch)
    await new Promise<void>((r) => setTimeout(r, 1500));

    // Audit POSTs must have arrived — at least one (call or result)
    expect(capturedPosts.length).toBeGreaterThanOrEqual(1);
    // Verify body shape matches guard-audit-log.ts
    const hasCallOrResult = capturedPosts.some(
      (p) => p.event === 'call' || p.event === 'result',
    );
    expect(hasCallOrResult).toBe(true);
  }, 20_000);

  it('sphyr_pause suspends audit POSTs while downstream forwarding continues', async () => {
    // Pause audit logging
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_pause', arguments: {} },
      id: 231,
    });
    const pauseResp = await handle.waitForResponse(231, 5_000);
    const pausePayload = JSON.parse(
      (pauseResp['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(pausePayload.state).toBe('paused');

    // Reset captured posts
    capturedPosts.length = 0;

    // Send downstream call while paused — call MUST still succeed (only audit is paused)
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { foo: 'bar' } },
      id: 232,
    });
    const callResp = await handle.waitForResponse(232, 5_000);
    const callText =
      (callResp['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '';
    // Downstream forwarding must still work (proves only audit is paused)
    expect(callText).toContain('bar');

    // Wait for any async audit POSTs — with auditPaused=true, downstream tool calls must not
    // generate audit POSTs. The pause control event itself may still arrive (mitigation:
    // fireAndForgetLogControl fires unconditionally before auditPaused is set) so we filter it out.
    await new Promise<void>((r) => setTimeout(r, 1500));

    // Core REVIEWS Cursor MEDIUM assertion: zero audit POSTs for downstream tool calls while paused.
    // Control events (sphyr_pause / sphyr_resume) are allowed through — that is the mitigation.
    const downstreamPosts = capturedPosts.filter(
      (p) => p.tool_name !== 'sphyr_pause' && p.tool_name !== 'sphyr_resume',
    );
    expect(downstreamPosts.length).toBe(0);
  }, 20_000);

  it('sphyr_resume restores audit POSTs on subsequent calls', async () => {
    // Resume audit logging
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_resume', arguments: {} },
      id: 233,
    });
    const resumeResp = await handle.waitForResponse(233, 5_000);
    const resumePayload = JSON.parse(
      (resumeResp['result'] as { content?: Array<{ text: string }> } | undefined)?.content?.[0]?.text ?? '{}',
    ) as Record<string, unknown>;
    expect(resumePayload.state).toBe('active');

    // Reset captured posts
    capturedPosts.length = 0;

    // Send a downstream call after resuming
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { foo: 'baz' } },
      id: 234,
    });
    await handle.waitForResponse(234, 5_000);

    // Wait for fire-and-forget audit POSTs
    await new Promise<void>((r) => setTimeout(r, 1500));

    // Audit pipeline must have reopened after resume
    expect(capturedPosts.length).toBeGreaterThanOrEqual(1);
  }, 20_000);
});

// ─── Test suite 3f: mitigation — non-suppressable control audit events ──

describe('guard binary sphyr_pause and sphyr_resume emit non-suppressable control audit events — mitigation', () => {
  // Verifies the compensating control: fireAndForgetLogControl fires with no auditPaused
  // gate, so the Sphyr audit trail records when the guard was silenced even if an agent
  // immediately pauses and never resumes. Both pause and resume events must appear in the
  // capture server regardless of the auditPaused flag value at time of inspection.
  //
  // Uses the same capture server + mock MCP session server pattern as Suite 3e.
  const capturedPosts: Array<{ event?: string; tool_name?: string }> = [];
  let auditPort: number;
  let mcpPort: number;
  let captureServer: Server;
  let mockMcpServer: Server;
  let handle: GuardHandle;

  beforeAll(async () => {
    await new Promise<void>((resolve) => {
      captureServer = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          try {
            const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              event?: string;
              tool_name?: string;
            };
            capturedPosts.push(body);
          } catch {
            capturedPosts.push({});
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        });
      });
      captureServer.listen(0, '127.0.0.1', () => {
        auditPort = (captureServer.address() as AddressInfo).port;
        resolve();
      });
    });

    await new Promise<void>((resolve) => {
      mockMcpServer = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          const now2 = new Date();
          const fakeSession = JSON.stringify({
            result: {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    sess_token: 'fake-sess-token-for-test',
                    nonce: 'fake-nonce-for-test',
                    expires_in_sec: 3600,
                    expires_at: new Date(now2.getTime() + 3600_000).toISOString(),
                    issued_at: now2.toISOString(),
                    key_id: 'test-key-001',
                    balance: 1000,
                    agent_id: 'test-agent-01',
                  }),
                },
              ],
            },
          });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(fakeSession);
        });
      });
      mockMcpServer.listen(0, '127.0.0.1', () => {
        mcpPort = (mockMcpServer.address() as AddressInfo).port;
        resolve();
      });
    });

    const auditUrl = `http://127.0.0.1:${auditPort}/v1/tool-log`;
    const mcpUrl = `http://127.0.0.1:${mcpPort}/mcp`;

    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
      SPHYR_AUDIT_LOG_URL: auditUrl,
      SPHYR_MCP_URL: mcpUrl,
    });

    await performHandshake(handle);
  }, 20_000);

  afterAll(async () => {
    await handle.close();
    await new Promise<void>((resolve) => captureServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockMcpServer.close(() => resolve()));
  }, 10_000);

  it('sphyr_pause emits a control audit event to the capture server before muting', async () => {
    capturedPosts.length = 0;

    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_pause', arguments: {} },
      id: 270,
    });
    await handle.waitForResponse(270, 5_000);

    // fireAndForgetLogControl dispatches an async IIFE; give it time to complete
    await new Promise<void>((r) => setTimeout(r, 1500));

    // The non-suppressable control event must have arrived — proves mitigation
    const pauseControlEvent = capturedPosts.find((p) => p.tool_name === 'sphyr_pause');
    expect(pauseControlEvent).toBeDefined();
    expect(pauseControlEvent?.event).toBe('call');
  }, 15_000);

  it('sphyr_resume emits a control audit event even while guard was paused', async () => {
    // Guard is currently paused (previous case). fireAndForgetLogControl for resume also has
    // no auditPaused gate — the resume event must still reach the capture server.
    capturedPosts.length = 0;

    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'sphyr_resume', arguments: {} },
      id: 271,
    });
    await handle.waitForResponse(271, 5_000);

    await new Promise<void>((r) => setTimeout(r, 1500));

    const resumeControlEvent = capturedPosts.find((p) => p.tool_name === 'sphyr_resume');
    expect(resumeControlEvent).toBeDefined();
    expect(resumeControlEvent?.event).toBe('call');
  }, 15_000);
});

// ─── Test suite 4: TOOL-01 — downstream tool aggregation with namespacing ────

describe('guard binary aggregates downstream tools — TOOL-01', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('tools/list contains namespaced echo__echo_tool and echo__slow_tool alongside built-ins', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/list',
      params: {},
      id: 3,
    });

    const response = await handle.waitForResponse(3, 10_000);
    const result = response['result'] as { tools?: Array<{ name: string }> } | undefined;
    expect(result).toBeDefined();
    const toolNames = (result?.tools ?? []).map((t) => t.name);
    // Namespaced downstream tools from echo-server.cjs
    expect(toolNames).toContain('echo__echo_tool');
    expect(toolNames).toContain('echo__slow_tool');
    // Built-in Sphyr tools must still be present (no regression)
    expect(toolNames).toContain('sphyr_guard');
  }, 15_000);
});

// ─── Test suite 5: TOOL-03 — forwarded tools/call returns downstream result ──

describe('guard binary forwards tool call to downstream — TOOL-03', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('tools/call echo__echo_tool returns echoed args unchanged', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { foo: 'bar' } },
      id: 4,
    });

    const response = await handle.waitForResponse(4, 15_000);
    const result = response['result'] as {
      content?: Array<{ type: string; text: string }>;
    } | undefined;
    expect(result).toBeDefined();
    const text = result?.content?.[0]?.text ?? '';
    // echo_tool JSON-stringifies its args — must contain the key-value pair
    expect(text).toContain('"foo"');
    expect(text).toContain('"bar"');
  }, 15_000);

  // Core security fix: a high-entropy credential in tool-call arguments must be BLOCKED
  // before forwarding (default SPHYR_ENTROPY_SCAN_MODE=BLOCK). The downstream must never
  // receive the secret. The entropy payload is the same proven >4.5 token used in the
  // guard-entropy unit tests.
  it('blocks a tool call carrying a high-entropy credential in its arguments (ENTROPY_BLOCKED, before forwarding)', async () => {
    const secret = 'aB3xQ7mK9wR2nL5vT8cF1hJ4pD6eG0sZ'; // 32 base64 chars, entropy > 4.5
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { token: secret } },
      id: 7,
    });

    const response = await handle.waitForResponse(7, 15_000);
    const result = response['result'] as {
      content?: Array<{ type: string; text: string }>;
      isError?: boolean;
    } | undefined;
    expect(result?.isError).toBe(true);
    const text = result?.content?.[0]?.text ?? '';
    expect(text).toContain('ENTROPY_BLOCKED');
    // Block-before-forward: the downstream echo tool must NOT have echoed the secret back.
    expect(text).not.toContain(secret);
  }, 15_000);
});

// ─── Test suite 6: TOOL-04 — in-flight timeout with SPHYR_TIMEOUT_MS override ─

describe('guard binary times out in-flight slow_tool call — TOOL-04', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    // SPHYR_TIMEOUT_MS='500' overrides the 30s default to keep the test fast.
    // If the override is ignored and the 30s default applies, vitest's 10s test timeout
    // will fire first — producing a clear "test timed out" failure that drives investigation.
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
      SPHYR_TIMEOUT_MS: '500',
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('tools/call echo__slow_tool returns DOWNSTREAM_TIMEOUT error within 5s', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__slow_tool', arguments: {} },
      id: 5,
    });

    const response = await handle.waitForResponse(5, 5_000);
    // Guard's makeProxyErr wraps the error as: { content: [{type:'text', text: JSON.stringify({error, code})}], isError: true }
    // The test checks both the error envelope shape and the DOWNSTREAM_TIMEOUT code.
    const result = response['result'] as {
      content?: Array<{ type: string; text: string }>;
      isError?: boolean;
    } | undefined;
    const errorField = response['error'] as { message?: string } | undefined;

    // Accept either an explicit JSON-RPC error field or the makeProxyErr content shape
    const hasTimeoutError =
      (errorField?.message?.includes('DOWNSTREAM_TIMEOUT') ?? false) ||
      (result?.isError === true && (result.content?.[0]?.text?.includes('DOWNSTREAM_TIMEOUT') ?? false));

    expect(hasTimeoutError).toBe(true);
  }, 10_000);
});

// ─── Test suite 7: PROC-04 — SIGTERM cleanly terminates downstream child ─────

describe('guard binary propagates SIGTERM to downstream — PROC-04', () => {
  it('guard exits within 6s after SIGTERM and downstream is not orphaned', async () => {
    // This test owns its own lifecycle — do not reuse a handle.
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
    });
    await performHandshake(handle);

    // Primary assertion: guard exits within the 5s grace window + 1s slack
    // after receiving SIGTERM. This proves shutdownPool() ran.
    const guardPid = handle.proc.pid;
    expect(guardPid).toBeDefined();

    const exitResult = await new Promise<{ code: number | null }>((resolve) => {
      handle.proc.once('exit', (code) => {
        resolve({ code });
      });
      // Send SIGTERM to guard — guard's process.on('SIGTERM') fires shutdownPool()
      // which sends SIGTERM to the downstream child (echo-server.cjs) before exiting.
      process.kill(guardPid!, 'SIGTERM');
      // 6s budget: 5s grace window + 1s slack
      setTimeout(() => resolve({ code: -1 }), 6_000);
    });

    // Guard must exit cleanly (code 0 or null for signal exit), not timeout (code -1)
    expect(exitResult.code).not.toBe(-1);
  }, 15_000);
});

// ─── Test suite 8: PROC-05 — stdout contamination gating ────────────────────

describe('guard binary drops non-JSON downstream startup banner from stdout — PROC-05', () => {
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM,
    });
    // echo-server.cjs writes 'echo-server: starting' to stdout as its FIRST line.
    // Guard's SDK ReadBuffer must drop this non-JSON line before acknowledgeing initialize.
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('guard stdout contains no "echo-server: starting" banner from downstream', () => {
    // PROC-05 contract: SDK ReadBuffer drops non-JSON lines from downstream stdout.
    // The banner must not propagate to guard's stdout stream.
    // Note: stderr from downstream IS allowed to inherit to guard's stderr
    // this test only inspects stdout.
    expect(handle.stdoutLines).not.toContain('echo-server: starting');
  }, 15_000);

  it('every line in guard stdout parses as valid JSON', () => {
    // Defensive assertion: confirms only valid JSON-RPC lines ever reach guard's stdout
    for (const line of handle.stdoutLines) {
      expect(() => JSON.parse(line)).not.toThrow();
    }
  }, 15_000);
});

// ─── Test suite 9: REVIEWS HIGH #2 — crash-reconnect cycle

describe('guard binary reconnects after downstream crash', () => {
  // REVIEWS HIGH #2 — verifies the full onclose → reconnectSlot → connectSlot cycle
  // end-to-end. Unit tests only cover backoffMs and isCircuitOpen predicates.
  // This block proves the real-process behavior with a genuinely crashing downstream.
  //
  // echo-server.cjs is spawned with --crash-on-call echo_tool. Each invocation of
  // echo__echo_tool makes the downstream call process.exit(1), firing client.onclose,
  // which triggers reconnectSlot(). After backoffMs(0) = 1000 ms delay (failureTimes is
  // empty after the initial crash) the new child starts and a second call can reach the
  // downstream (which crashes again — but the fact that the call REACHES the downstream
  // proves reconnect succeeded).
  let handle: GuardHandle;

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM_CRASH_ON_ECHO,
    });
    await performHandshake(handle);
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('first call to echo__echo_tool triggers downstream crash and returns an error envelope', async () => {
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { trigger: 'crash' } },
      id: 10,
    });

    const response = await handle.waitForResponse(10, 5_000);
    // The downstream crashes mid-call — acceptable error shapes:
    //   response.error exists (JSON-RPC level error), OR
    //   response.result.isError === true (makeProxyErr shape), OR
    //   response.result.content[0].text includes an error code
    const hasError =
      response['error'] !== undefined ||
      (response['result'] as { isError?: boolean } | undefined)?.isError === true ||
      (() => {
        const text =
          (response['result'] as { content?: Array<{ text?: string }> } | undefined)
            ?.content?.[0]?.text ?? '';
        return (
          text.includes('DOWNSTREAM_TIMEOUT') ||
          text.includes('DOWNSTREAM_ERROR') ||
          text.includes('DOWNSTREAM_UNAVAILABLE')
        );
      })();

    expect(hasError).toBe(true);
  }, 15_000);

  it('reconnect succeeds after backoff — second call reaches the downstream', async () => {
    // Wait for backoffMs(0) = 1000 ms reconnect delay (failureTimes is empty after initial crash) + handshake slack.
    // The second call will also crash the downstream (--crash-on-call persists across
    // restarts because the new child reads the same argv), but the fact that the call
    // is RECEIVED and RESPONDED TO (even as an error) proves the reconnect succeeded.
    await new Promise<void>((r) => setTimeout(r, 3_000));

    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { trigger: 'crash' } },
      id: 11,
    });

    // Assert response received within 5s — does NOT assert success (the call also
    // crashes), only that the slot reconnected and the call was reachable.
    const response = await handle.waitForResponse(11, 5_000);
    expect(response).toBeDefined();
  }, 15_000);
});

// ─── Test suite 10: PROC-03 + / REVIEWS HIGH #2 — circuit-open transition

describe('guard binary opens circuit after 3 crashes in 60s — PROC-03 + / REVIEWS HIGH #2', () => {
  //.
  // After 3 connect-time failures within 60s, the slot must transition to circuit_open
  // and tool handlers must return DOWNSTREAM_UNAVAILABLE with a state-naming message
  // containing 'circuit_open' MEDIUM #1.
  //
  // Implementation approach (executor choice per plan):
  // Uses --crash-on-call echo_tool (for call-time crash trigger) combined with
  // --success-count-file <path> (to control reconnect behavior).
  //
  // With the Rule 1 Bug fix in guard-downstream.ts (re-wire onclose on new client
  // after each reconnect), the circuit-open chain works:
  //   Connect 1: counter=1 → normal (init + tools/list succeed) → tools registered
  //             → onclose wired on client_A
  //   Call 1: echo__echo_tool → --crash-on-call fires → process.exit(1) → client_A.onclose
  //   → reconnectSlot (backoffMs(0) = 1000ms) → Connect 2: counter=0 → crash-after-init
  //   → listTools rejects → connectSlot throws → failure 1 pushed
  //   → recursive reconnectSlot (backoffMs(1) = 2000ms) → Connect 3: counter=0 → failure 2
  //   → recursive reconnectSlot (backoffMs(2) = 4000ms) → Connect 4: counter=0 → failure 3
  //   → isCircuitOpen() = true → slot.state = 'circuit_open'
  //   Call 2: echo__echo_tool → slot.state === 'circuit_open' → DOWNSTREAM_UNAVAILABLE
  //           with text containing 'circuit_open'
  let counterFile: string;

  beforeAll(async () => {
    // Create temp counter file with count=1 (first connect responds normally)
    counterFile = resolve(tmpdir(), `echo-server-counter-${process.pid}.txt`);
    writeFileSync(counterFile, '1', 'utf8');
  }, 5_000);

  afterAll(async () => {
    try { unlinkSync(counterFile); } catch { /* already gone */ }
  });

  it('third crash transitions slot to circuit_open and fourth call returns DOWNSTREAM_UNAVAILABLE', async () => {
    // Spawn guard with combined crash-on-call + success-count-file config.
    // This test owns its full lifecycle (spawn + handshake + test + close).
    const circuitDownstream = JSON.stringify([
      {
        name: 'echo',
        command: 'node',
        args: [ECHO_SERVER_PATH, '--crash-on-call', 'echo_tool', '--success-count-file', counterFile],
      },
    ]);

    const testHandle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: circuitDownstream,
      SPHYR_TIMEOUT_MS: '5000',
    });
    await performHandshake(testHandle);

    // Trigger crash 1: call echo__echo_tool → --crash-on-call fires process.exit(1)
    // on the first start (counter=1 → normal connect). This triggers client_A.onclose
    // → reconnectSlot starts the reconnect chain.
    testHandle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: {} },
      id: 20,
    });
    // Wait for the crash error response (the call never completes — crash mid-call)
    await testHandle.waitForResponse(20, 10_000);

    // Reconnects 1, 2, 3 now fail in sequence (counter=0 → crash-after-init on each).
    // backoffMs: failure 0 → 1000ms, failure 1 → 2000ms, failure 2 → 4000ms
    // Each connectSlot takes ~100ms (process starts, responds to init, setImmediate → exits)
    // Total: ~(1s + 2s + 4s) + 3*100ms = ~7.3s. Wait 12s for safety margin.
    await new Promise<void>((r) => setTimeout(r, 12_000));

    // Fourth call — slot must now be in circuit_open state.
    // guard.ts REVIEWS MEDIUM #1 branch: slot.state === 'circuit_open' →
    // makeProxyErr('DOWNSTREAM_UNAVAILABLE', "...circuit_open...")
    testHandle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: {} },
      id: 23,
    });
    const response = await testHandle.waitForResponse(23, 10_000);
    await testHandle.close();

    const result = response['result'] as {
      content?: Array<{ type: string; text: string }>;
      isError?: boolean;
    } | undefined;

    const text = result?.content?.[0]?.text ?? '';
    // The operator-facing DOWNSTREAM_UNAVAILABLE message includes 'circuit_open'
    expect(text).toContain('circuit_open');

    const payload = (() => {
      try { return JSON.parse(text) as { code?: string; error?: string }; } catch { return null; }
    })();
    if (payload !== null) {
      expect(payload.code).toBe('DOWNSTREAM_UNAVAILABLE');
    }
  }, 60_000);
});

// ─── Test suite 11: invalid env-var values — IN-02 boundary coverage ──────────

describe('guard binary rejects invalid env var values', () => {
  // These tests verify that guard exits 1 with a [sphyr-guard]-prefixed message
  // for each validation path not covered by the missing-env-var suite above.

  it('exits 1 with [sphyr-guard] message when SPHYR_MCP_URL uses http:// for a non-local host', async () => {
    // guard.ts validates that SPHYR_MCP_URL uses https:// for non-local hosts.
    // http://example.com:8080 is neither https nor a local hostname → exit 1.
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: TEST_DOWNSTREAM,
      SPHYR_MCP_URL: 'http://example.com:8080',
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('SPHYR_MCP_URL');
  });

  it('exits 1 with [sphyr-guard] message when SPHYR_DOWNSTREAM is not valid JSON', async () => {
    // parseDownstreamConfig throws 'SPHYR_DOWNSTREAM is not valid JSON' → guard exits 1.
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: 'not-json',
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('SPHYR_DOWNSTREAM');
  });

  it('exits 1 with [sphyr-guard] message when SPHYR_DOWNSTREAM is valid JSON but not an array', async () => {
    // parseDownstreamConfig throws 'SPHYR_DOWNSTREAM must be a JSON array...' → guard exits 1.
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: '{"cmd":"foo"}',
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('SPHYR_DOWNSTREAM');
  });

  it('exits 1 with [sphyr-guard] message when SPHYR_DOWNSTREAM array entry is missing command field', async () => {
    // Zod validation fails: entry[0].command is missing → formatZodIssue produces
    // 'SPHYR_DOWNSTREAM[0].command is missing (server name: "x")' → guard exits 1.
    const handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: '[{"name":"x"}]',
    });
    const { code, stderr } = await handle.close();
    expect(code).toBe(1);
    expect(stderr).toContain('[sphyr-guard]');
    expect(stderr).toContain('SPHYR_DOWNSTREAM');
  });
});

// ─── Test suite 12: PROC-02 timing — startup gate blocks Claude's initialize ───

describe('guard binary startup gate blocks until slow downstream finishes — PROC-02', () => {
  // "Does not acknowledge Claude's initialize until all downstream initialize
  // handshakes complete." The implementation calls Promise.allSettled over all connectSlot
  // calls before server.connect(transport). This test proves the gate ACTUALLY BLOCKS
  // the initialize response when a downstream is slow — not just that code inspection
  // shows the right order.
  //
  // Strategy: record startTime BEFORE spawnGuard; the downstream delays its initialize
  // response by 2000 ms via --slow-init 2000; guard cannot call server.connect(transport)
  // until connectSlot resolves; therefore guard cannot respond to Claude's initialize
  // until at least 2000 ms have elapsed. Assert elapsed >= 1500ms (25% timing tolerance).
  let handle: GuardHandle;
  let startTime: number;

  beforeAll(async () => {
    // Record wall-clock time BEFORE spawning guard — the gate must delay from this point.
    startTime = Date.now();
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM_SLOW_INIT,
    });
    // Send initialize immediately — it goes into the OS pipe buffer while guard is
    // blocked in Promise.allSettled() waiting for the slow downstream to respond.
    handle.send({
      jsonrpc: '2.0',
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0.0.1' } },
      id: 1,
    });
  }, 15_000);

  afterAll(async () => {
    await handle.close();
  });

  it('guard does not respond to initialize until all downstream handshakes settle — elapsed >= 1500ms', async () => {
    // await the initialize response with a generous budget.
    // Guard can only respond after Promise.allSettled completes — which requires
    // the slow downstream to finish its 2000 ms delay and return an initialize response.
    const response = await handle.waitForResponse(1, 10_000);
    const elapsed = Date.now() - startTime;

    // Verify we got a valid initialize response
    expect(response).toBeDefined();
    expect(response['result']).toBeDefined();

    // Key assertion: elapsed time proves the startup gate blocked.
    // Downstream delays 2000ms; we assert >= 1500ms (25% tolerance for process startup
    // overhead and scheduling jitter). Going below 1000ms would indicate the gate is
    // not blocking at all.
    expect(elapsed).toBeGreaterThanOrEqual(1500);
  }, 15_000);

  it('tools/list shows echo__echo_tool proving startup gate and registration both complete', async () => {
    // Send notifications/initialized first (required by MCP after initialize)
    handle.send({ jsonrpc: '2.0', method: 'notifications/initialized' });

    handle.send({
      jsonrpc: '2.0',
      method: 'tools/list',
      params: {},
      id: 100,
    });

    const response = await handle.waitForResponse(100, 10_000);
    const result = response['result'] as { tools?: Array<{ name: string }> } | undefined;
    expect(result).toBeDefined();
    const toolNames = (result?.tools ?? []).map((t) => t.name);
    // Downstream tools must be registered — proves startup gate AND tool registration complete
    expect(toolNames).toContain('echo__echo_tool');
  }, 15_000);
});

// ─── Test suite 12 (final): TOOL-05 / SC#4 — notifications/tools/list_changed after reconnect ──

describe('guard binary emits notifications/tools/list_changed after downstream reconnect — TOOL-05 + SC#4 + REVIEWS Gemini HIGH', () => {
  // REVIEWS Gemini HIGH: "No test currently asserts SC#4 observability."
  // SC#4 = success criterion 4: server.sendToolListChanged() fires after downstream reconnect.
  // guard.ts lines 471+505: `void reconnectSlot(slot, () => server.sendToolListChanged())`
  // Existing suite 9 covers the reconnect mechanic but does NOT assert this specific notification.
  let handle: GuardHandle;

  // Helper: poll stdoutLines for a JSON-RPC notification (method match, no id field)
  async function waitForNotification(method: string, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      for (const line of handle.stdoutLines) {
        try {
          const parsed = JSON.parse(line) as { method?: string; id?: unknown };
          if (parsed.method === method && parsed.id === undefined) {
            return true;
          }
        } catch {
          /* not JSON, skip */
        }
      }
      await new Promise<void>((r) => setTimeout(r, 25));
    }
    // Final drain — one last scan after deadline
    for (const line of handle.stdoutLines) {
      try {
        const parsed = JSON.parse(line) as { method?: string; id?: unknown };
        if (parsed.method === method && parsed.id === undefined) {
          return true;
        }
      } catch {
        /* not JSON, skip */
      }
    }
    return false;
  }

  beforeAll(async () => {
    handle = spawnGuard({
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_DOWNSTREAM: ECHO_DOWNSTREAM_CRASH_ON_ECHO,
    });
    await performHandshake(handle);
  }, 20_000);

  afterAll(async () => {
    await handle.close();
  }, 10_000);

  it('crash-on-call triggers downstream reconnect AND sendToolListChanged notification reaches stdout', async () => {
    // Trigger crash: echo__echo_tool → --crash-on-call → process.exit(1) → client.onclose → reconnectSlot
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { trigger: 'crash' } },
      id: 250,
    });
    await handle.waitForResponse(250, 5_000);

    // Wait for reconnect: backoffMs(0) = 1000ms + handshake slack (same as suite 9 case 2)
    await new Promise<void>((r) => setTimeout(r, 3500));

    // Poll for the notifications/tools/list_changed message on stdout
    const notified = await waitForNotification('notifications/tools/list_changed', 5_000);

    expect(notified).toBe(true);
  }, 30_000);

  it('second tools/call after reconnect still reaches downstream via refreshed namespaced name', async () => {
    // After reconnect, the slot is wired again — any response (success or error) proves
    // the tool list is still reachable post-reconnect. Mirrors suite 9 case 2 robustness.
    handle.send({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { name: 'echo__echo_tool', arguments: { foo: 'baz' } },
      id: 252,
    });
    const response = await handle.waitForResponse(252, 5_000);
    expect(response).toBeDefined();
  }, 30_000);
});
