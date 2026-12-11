// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-allowed-tools.test.ts
//
// Tool grants in the MCP proxy (WP7): SPHYR_ALLOWED_TOOLS limits which downstream tools an
// agent may call. Strategy matches guard-binary.test.ts: spawn the built binary (dist/guard.cjs)
// against the echo-server fixture and a capture server standing in for the audit endpoint.
//
// What is proven, and how it can fail:
//   - the downstream server received ZERO calls for a refused tool: the fixture appends every
//     tools/call it receives to a file, and the test reads that file (--call-log-file);
//   - a listed tool passes and DID reach the downstream (the file proves it);
//   - an empty list refuses every downstream tool;
//   - unset behaves as before;
//   - the refusal is audited with an HMAC signature the server could verify.

import { describe, it, expect, afterEach } from 'vitest';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { sha256Hex, signToolCallLog } from '../guard-crypto.js';

const GUARD_BIN = resolve(__dirname, '..', 'dist', 'guard.cjs');
const ECHO_SERVER_PATH = resolve(__dirname, 'fixtures', 'echo-server.cjs');

// Key-shaped values are generated at run time from a seeded generator (plan rule 9): nothing
// credential-looking is written in this file.
function seededHex(seed: number, length: number): string {
  let a = seed >>> 0;
  let out = '';
  while (out.length < length) {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    out += (((t ^ (t >>> 14)) >>> 0) % 0xffffffff).toString(16).padStart(8, '0');
  }
  return out.slice(0, length);
}
const SIGNING_SECRET = seededHex(7, 64);
const TEST_CREDENTIAL = `sphyr_v1_550e8400-e29b-41d4-a716-446655440000.${SIGNING_SECRET}`;
const SESSION_NONCE = 'nonce-for-grant-test';
const SESSION_TOKEN = 'sess-for-grant-test';

interface AuditPost {
  event?: string;
  tool_name?: string;
  server_name?: string;
  reason?: string;
  allowlist_hash?: string;
  mode?: string;
  detail_hash?: string;
  ts?: number;
  trace_id?: string;
  sig?: string;
  sess_nonce?: string;
}

interface Rig {
  proc: ChildProcessWithoutNullStreams;
  stdoutLines: string[];
  stderr: () => string;
  posts: AuditPost[];
  callLog: () => string[]; // every tools/call the downstream received, in order
  request: (method: string, params: object) => Promise<Record<string, any>>;
  stop: () => Promise<void>;
}

const rigs: Rig[] = [];

async function listen(server: Server): Promise<number> {
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return (server.address() as AddressInfo).port;
}

/** Start guard with the echo downstream. `allowed` undefined leaves SPHYR_ALLOWED_TOOLS unset. */
async function startGuard(allowed: string | undefined, extraEnv: Record<string, string> = {}): Promise<Rig> {
  const dir = mkdtempSync(join(tmpdir(), 'sphyr-grants-'));
  const callLogFile = join(dir, 'downstream-calls.log');
  const posts: AuditPost[] = [];

  const auditServer = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      try {
        posts.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as AuditPost);
      } catch {
        posts.push({});
      }
      res.writeHead(204);
      res.end();
    });
  });
  const mcpServer = createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const now = Date.now();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  sess_token: SESSION_TOKEN,
                  nonce: SESSION_NONCE,
                  expires_in_sec: 3600,
                  expires_at: new Date(now + 3600_000).toISOString(),
                  issued_at: new Date(now).toISOString(),
                  key_id: 'test-key-001',
                  balance: 1000,
                  agent_id: 'test-agent-01',
                }),
              },
            ],
          },
        }),
      );
    });
  });
  const auditPort = await listen(auditServer);
  const mcpPort = await listen(mcpServer);

  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    SPHYR_CREDENTIAL: TEST_CREDENTIAL,
    SPHYR_DOWNSTREAM: JSON.stringify([
      { name: 'echo', command: 'node', args: [ECHO_SERVER_PATH, '--call-log-file', callLogFile] },
    ]),
    SPHYR_AUDIT_LOG_URL: `http://127.0.0.1:${auditPort}/v1/tool-log`,
    SPHYR_MCP_URL: `http://127.0.0.1:${mcpPort}/mcp`,
    ...extraEnv,
  };
  if (allowed !== undefined) env.SPHYR_ALLOWED_TOOLS = allowed;

  const proc = spawn('node', [GUARD_BIN], { env: env as unknown as NodeJS.ProcessEnv, stdio: ['pipe', 'pipe', 'pipe'] });
  const stdoutLines: string[] = [];
  let buf = '';
  proc.stdout.on('data', (c: Buffer) => {
    buf += c.toString('utf8');
    const lines = buf.split('\n');
    buf = lines.pop() ?? '';
    for (const l of lines) if (l.trim()) stdoutLines.push(l);
  });
  let err = '';
  proc.stderr.on('data', (c: Buffer) => {
    err += c.toString('utf8');
  });

  let nextId = 100;
  const waitFor = async (id: number): Promise<Record<string, any>> => {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      for (let i = 0; i < stdoutLines.length; i++) {
        const parsed = JSON.parse(stdoutLines[i]!) as { id?: number };
        if (parsed.id === id) {
          stdoutLines.splice(i, 1);
          return parsed as Record<string, any>;
        }
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(`timeout waiting for response ${id}; stderr: ${err}`);
  };
  const request = async (method: string, params: object): Promise<Record<string, any>> => {
    const id = nextId++;
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params, id }) + '\n');
    return waitFor(id);
  };

  const rig: Rig = {
    proc,
    stdoutLines,
    stderr: () => err,
    posts,
    callLog: () =>
      existsSync(callLogFile)
        ? readFileSync(callLogFile, 'utf8')
            .split('\n')
            .filter((l) => l !== '')
        : [],
    request,
    stop: async () => {
      await new Promise<void>((resolveStop) => {
        const kill = setTimeout(() => proc.kill('SIGKILL'), 3000);
        proc.once('exit', () => {
          clearTimeout(kill);
          resolveStop();
        });
        proc.stdin.end();
        proc.kill('SIGTERM');
      });
      await new Promise<void>((r) => auditServer.close(() => r()));
      await new Promise<void>((r) => mcpServer.close(() => r()));
      rmSync(dir, { recursive: true, force: true });
    },
  };
  rigs.push(rig);

  // MCP handshake
  const init = await request('initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'test', version: '0.0.1' },
  });
  expect(init.result).toBeDefined();
  proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  return rig;
}

afterEach(async () => {
  while (rigs.length > 0) await rigs.pop()!.stop();
});

async function toolNames(rig: Rig): Promise<string[]> {
  const res = await rig.request('tools/list', {});
  return (res.result.tools as Array<{ name: string }>).map((t) => t.name);
}

async function callTool(rig: Rig, name: string, args: object = {}): Promise<{ isError?: boolean; text: string }> {
  const res = await rig.request('tools/call', { name, arguments: args });
  // Either a JSON-RPC error (tool unknown to McpServer) or a tool result.
  if (res.error) return { isError: true, text: String(res.error.message) };
  return { isError: res.result.isError, text: String(res.result.content?.[0]?.text ?? '') };
}

async function waitForPosts(rig: Rig, n: number): Promise<void> {
  const deadline = Date.now() + 5000;
  while (rig.posts.filter((p) => p.event === 'tool_not_allowed').length < n && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
}

const PASSTHROUGH_TOOL = 'echo__echo_tool';
const HIDDEN_TOOL = 'echo__slow_tool';

describe('tool grants: SPHYR_ALLOWED_TOOLS unset behaves as before', () => {
  it('lists and forwards every downstream tool, and writes no tool_not_allowed audit entry', async () => {
    const rig = await startGuard(undefined);
    const names = await toolNames(rig);
    expect(names).toContain(PASSTHROUGH_TOOL);
    expect(names).toContain(HIDDEN_TOOL);
    const r = await callTool(rig, PASSTHROUGH_TOOL, { foo: 'bar' });
    expect(r.isError).toBeFalsy();
    expect(r.text).toContain('"foo"');
    expect(rig.callLog()).toEqual(['echo_tool']);
    await new Promise((res) => setTimeout(res, 300));
    expect(rig.posts.filter((p) => p.event === 'tool_not_allowed')).toHaveLength(0);
    expect(rig.stderr()).not.toContain('Tool grants on');
  }, 30_000);
});

describe('tool grants: a list that names one tool', () => {
  it('lists only the allowed tool plus guard built-ins', async () => {
    const rig = await startGuard(PASSTHROUGH_TOOL);
    const names = await toolNames(rig);
    expect(names).toContain(PASSTHROUGH_TOOL);
    expect(names).not.toContain(HIDDEN_TOOL);
    for (const builtin of ['sphyr_guard', 'sphyr_status', 'sphyr_pause', 'sphyr_resume', 'sphyr_net']) {
      expect(names).toContain(builtin);
    }
  }, 30_000);

  it('refuses unlisted, mis-cased, prefix-only and unknown names before the downstream, with a signed audit entry; a listed call still passes', async () => {
    const rig = await startGuard(PASSTHROUGH_TOOL);

    const refusedNames = [HIDDEN_TOOL, 'ECHO__ECHO_TOOL', 'echo__echo', 'echo__does_not_exist'];
    for (const name of refusedNames) {
      const r = await callTool(rig, name, { a: 1 });
      expect(r.isError).toBe(true);
      const body = JSON.parse(r.text) as { code: string; error: string };
      expect(body.code).toBe('TOOL_NOT_ALLOWED');
      expect(body.error).toContain('SPHYR_ALLOWED_TOOLS');
    }

    // Zero calls reached the downstream server for any refused name.
    expect(rig.callLog()).toEqual([]);

    // The listed tool still passes and is the ONLY call the downstream has seen.
    const ok = await callTool(rig, PASSTHROUGH_TOOL, { hello: 'world' });
    expect(ok.isError).toBeFalsy();
    expect(ok.text).toContain('"hello"');
    expect(rig.callLog()).toEqual(['echo_tool']);

    // One audit entry per refusal.
    await waitForPosts(rig, refusedNames.length);
    const entries = rig.posts.filter((p) => p.event === 'tool_not_allowed');
    expect(entries).toHaveLength(refusedNames.length);
    expect(entries.map((e) => e.tool_name).sort()).toEqual([...refusedNames].sort());

    // The entry for a hidden-but-real tool names its server; an unknown name falls back to guard.
    const hidden = entries.find((e) => e.tool_name === HIDDEN_TOOL)!;
    expect(hidden.server_name).toBe('echo');
    expect(entries.find((e) => e.tool_name === 'echo__does_not_exist')!.server_name).toBe('sphyr-guard');

    // Signed like every other audit entry: HMAC over signToolCallLog with detail_hash, session nonce.
    const expectedAllowlistHash = await sha256Hex(JSON.stringify([PASSTHROUGH_TOOL]));
    for (const e of entries) {
      expect(e.mode).toBe('BLOCK');
      expect(e.reason).toBe('not_on_allowlist');
      expect(e.allowlist_hash).toBe(expectedAllowlistHash);
      expect(e.detail_hash).toBe(
        await sha256Hex(JSON.stringify({ reason: e.reason, allowlist_hash: e.allowlist_hash, mode: e.mode })),
      );
      expect(e.sess_nonce).toBe(SESSION_NONCE);
      const expectedSig = await signToolCallLog(
        e.tool_name!,
        e.detail_hash!,
        'detail_hash',
        e.server_name!,
        e.ts!,
        e.trace_id!,
        SESSION_NONCE,
        SIGNING_SECRET,
      );
      expect(e.sig).toBe(expectedSig);
    }
  }, 40_000);

  it('audits a refusal even while audit logging is paused (security event, like entropy and poisoning)', async () => {
    const rig = await startGuard(PASSTHROUGH_TOOL);
    await callTool(rig, 'sphyr_pause');
    await callTool(rig, HIDDEN_TOOL);
    await waitForPosts(rig, 1);
    expect(rig.posts.filter((p) => p.event === 'tool_not_allowed')).toHaveLength(1);
    expect(rig.callLog()).toEqual([]);
  }, 30_000);

  it('warns at startup about a listed name that matches no downstream tool', async () => {
    const rig = await startGuard(`${PASSTHROUGH_TOOL},echo__typo_tool`);
    await toolNames(rig);
    expect(rig.stderr()).toContain('names no connected downstream tool: echo__typo_tool');
    expect(rig.stderr()).toContain('1 of 2 allowed names match');
  }, 30_000);

  it('accepts the JSON-array spelling of the same list', async () => {
    const rig = await startGuard(JSON.stringify([HIDDEN_TOOL]));
    const names = await toolNames(rig);
    expect(names).toContain(HIDDEN_TOOL);
    expect(names).not.toContain(PASSTHROUGH_TOOL);
    const r = await callTool(rig, PASSTHROUGH_TOOL);
    expect(JSON.parse(r.text).code).toBe('TOOL_NOT_ALLOWED');
    expect(rig.callLog()).toEqual([]);
  }, 30_000);
});

describe('tool grants: an empty list refuses every downstream tool', () => {
  it.each([
    ['an empty value', ''],
    ['an empty JSON array', '[]'],
    ['only separators', ' , '],
  ])('%s', async (_label, value) => {
    const rig = await startGuard(value);
    const names = await toolNames(rig);
    expect(names).not.toContain(PASSTHROUGH_TOOL);
    expect(names).not.toContain(HIDDEN_TOOL);
    expect(names).toContain('sphyr_guard'); // guard's own tools stay

    const calls = [PASSTHROUGH_TOOL, HIDDEN_TOOL];
    expect(calls).toHaveLength(2);
    for (const name of calls) {
      const r = await callTool(rig, name);
      expect(r.isError).toBe(true);
      expect(JSON.parse(r.text).code).toBe('TOOL_NOT_ALLOWED');
    }
    expect(rig.callLog()).toEqual([]);
    await waitForPosts(rig, 2);
    expect(rig.posts.filter((p) => p.event === 'tool_not_allowed')).toHaveLength(2);
  }, 30_000);
});

describe('tool grants: a malformed value is fatal at startup', () => {
  it('exits 1 with the parse message instead of widening the grant', async () => {
    const env = {
      PATH: process.env.PATH ?? '',
      SPHYR_CREDENTIAL: TEST_CREDENTIAL,
      SPHYR_ALLOWED_TOOLS: '["unterminated"',
    };
    const result = await new Promise<{ code: number | null; stderr: string }>((res) => {
      const p = spawn('node', [GUARD_BIN], { env: env as unknown as NodeJS.ProcessEnv, stdio: ['pipe', 'pipe', 'pipe'] });
      let stderr = '';
      p.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')));
      p.on('exit', (code) => res({ code, stderr }));
      setTimeout(() => p.kill('SIGKILL'), 10_000);
    });
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('[sphyr-guard] Fatal: SPHYR_ALLOWED_TOOLS is not valid JSON');
  }, 20_000);
});
