// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// tests/sdk/sphyr_utils.test.ts
//
// Tests for agent_guard_utils.js legacy single-file SDK.
// single sphyr_v1_ credential parse + AUTH-08 handshake in legacy SDK.

import { describe, it, expect, vi } from 'vitest';
import { AgentGuardClient as SphyrClient } from '../../sdk/agent_guard_utils.js';
import { fixtureNowMs } from '../helpers/clock';

// Valid sphyr_v1_ credential for tests (key_id = 550e8400-..., secret = abcdef...)
const TEST_CREDENTIAL =
  'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
const TEST_KEY_ID = '550e8400-e29b-41d4-a716-446655440000';
const TEST_SECRET = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

describe('Legacy AgentGuardClient — sphyr_v1_ credential parse', () => {
  it('accepts a single credential string and does not throw', () => {
    expect(() => new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' })).not.toThrow();
  });

  it('raises a descriptive error when credential is missing sphyr_v1_ prefix', () => {
    expect(() => new SphyrClient({ credential: '550e8400.secret', mcpUrl: 'http://localhost' })).toThrow(/sphyr_v1_/i);
  });

  it('raises a descriptive error when credential has no dot separator', () => {
    expect(() => new SphyrClient({ credential: 'sphyr_v1_noseparator', mcpUrl: 'http://localhost' })).toThrow(
      /malformed|invalid|format/i,
    );
  });

  it('raises a descriptive error when key_id is empty', () => {
    expect(() => new SphyrClient({ credential: 'sphyr_v1_.abcdef', mcpUrl: 'http://localhost' })).toThrow(
      /empty|malformed/i,
    );
  });

  it('raises a descriptive error when signing_secret is empty', () => {
    expect(() => new SphyrClient({ credential: 'sphyr_v1_550e8400.', mcpUrl: 'http://localhost' })).toThrow(
      /empty|malformed/i,
    );
  });
});

describe('Legacy AgentGuardClient — AUTH-08 handshake', () => {
  const url = 'https://api.openai.com/v1/chat/completions';
  const method = 'POST';

  it('_refreshSession sends AUTH-08 fields (key_id, agent_id, ts, client_nonce, sig) not api_key', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });

    // Mock _callTool to inspect what audit_sess receives
    const callToolMock = vi.fn().mockResolvedValue({
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            sess_token: 'test-sess-token',
            nonce: 'test-nonce',
            expires_in_sec: 1800,
          }),
        },
      ],
    });
    client._callTool = callToolMock;

    await client._refreshSession();

    expect(callToolMock).toHaveBeenCalledWith(
      'audit_sess',
      expect.objectContaining({
        key_id: TEST_KEY_ID,
        agent_id: expect.stringMatching(/^[0-9a-f-]{36}$/), // UUIDv4
        ts: expect.any(String),
        client_nonce: expect.stringMatching(/^[0-9a-f-]{36}$/), // UUIDv4
        sig: expect.any(String),
      }),
    );

    // Must NOT contain api_key (old wire format)
    const auditSessArgs = callToolMock.mock.calls[0]![1];
    expect(auditSessArgs).not.toHaveProperty('api_key');
  });

  it('AUTH-08 sig is HMAC-SHA256 of key_id:agent_id:ts:client_nonce', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });

    const callToolMock = vi.fn().mockResolvedValue({
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            sess_token: 'test-sess-token',
            nonce: 'test-nonce',
            expires_in_sec: 1800,
          }),
        },
      ],
    });
    client._callTool = callToolMock;

    await client._refreshSession();

    const args = callToolMock.mock.calls[0]![1] as {
      key_id: string;
      agent_id: string;
      ts: string;
      client_nonce: string;
      sig: string;
    };

    // Recompute expected sig and verify it matches
    const payload = `${args.key_id}:${args.agent_id}:${args.ts}:${args.client_nonce}`;
    const expectedSig = await hmacSha256Hex(payload, TEST_SECRET);
    expect(args.sig).toBe(expectedSig);
  });

  it('agent_id is a UUIDv4 and is consistent across calls in the same process', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });
    const callToolMock = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: JSON.stringify({ sess_token: 'tok', nonce: 'n', expires_in_sec: 1800 }) }],
    });
    client._callTool = callToolMock;

    // Two refreshes from the same client instance should use the SAME agent_id
    await client._refreshSession();
    const firstAgentId = callToolMock.mock.calls[0]![1].agent_id;

    // Force another refresh
    client._sessToken = null;
    client._sessExpiry = 0;
    await client._refreshSession();
    const secondAgentId = callToolMock.mock.calls[1]![1].agent_id;

    // Same client → same per-process agent_id
    expect(firstAgentId).toBe(secondAgentId);
    // Must be a UUID format
    expect(firstAgentId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });

  it('should include ts argument in sphyrNet setup calls', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });

    client.getSession = vi.fn().mockResolvedValue('sess_token_123');
    client._sessNonce = 'nonce_abc';

    const callToolMock = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: '{}' }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'POST', body: '{}' });

    expect(callToolMock).toHaveBeenCalled();
    const args = callToolMock.mock.calls[0]![1];

    expect(args).toHaveProperty('ts');
    expect(args).toHaveProperty('sig');
    expect(typeof args.ts).toBe('number');
  });

  it('should map upstream_response_body back to body in sphyrNet() result', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });
    client.getSession = vi.fn().mockResolvedValue('sess_token_123');
    client._sessNonce = 'nonce_abc';

    const mockResponse = {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify({
            status: 200,
            ok: true,
            upstream_response_body: 'mocked content',
          }),
        },
      ],
    };
    client._callTool = vi.fn().mockResolvedValue(mockResponse);

    const result = await client.sphyrNet({ url, method: 'POST', body: '{}' });

    expect(result).toHaveProperty('body');
    expect(result.body).toBe('mocked content');
    expect(result).toHaveProperty('upstream_response_body');
  });

  it('should compute 8-part HMAC signature accurately matching server rules', async () => {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });

    client._sessToken = 'sess_token_123';
    client._sessNonce = 'nonce_abc';
    client._sessExpiry = fixtureNowMs() + 1800000;

    const ts = 1711111111;
    const body = JSON.stringify({ model: 'gpt-4' });
    const headers = { 'Content-Type': 'application/json' };

    const sig = await client.sign(url, method, body, headers, client._sessNonce, ts);

    const bodyHash = await sha256Hex(body);
    const encoder = new TextEncoder();
    const k = 'Content-Type';
    const v = headers['Content-Type'];
    const canonical = `${encoder.encode(k).length}:${k.toLowerCase()}:${encoder.encode(v).length}:${v}`;
    const headersHash = await sha256Hex(canonical);

    // v2 length-prefixed payload; cat and trace_id default to '' → '0:' each.
    const lp = (f: string): string => `${encoder.encode(f).length}:${f}`;
    const payload =
      'sphyr-net-v2:' +
      lp(client._sessNonce) +
      lp(String(ts)) +
      lp(url) +
      lp(method.toUpperCase()) +
      lp(bodyHash) +
      lp(headersHash) +
      lp('') +
      lp('');
    const expectedSig = await hmacSha256Hex(payload, TEST_SECRET);

    expect(sig).toBe(expectedSig);
  });
});

// ─── Per-request traceId auto-generation (Feature A) ─────────────────────────
//
// The v2 signature's only per-call entropy besides `ts` (seconds) is the traceId.
// sphyrNet() now auto-generates a fresh UUIDv4 traceId when none is supplied, so
// byte-identical same-second requests produce distinct sigs and never collide in
// the gateway's replay cache. The traceId is both signed AND transmitted.

const UUID4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Recompute the v2 sphyr_net signature exactly as agent_guard_utils.js sign() does. */
async function computeSphyrNetSig(
  url: string,
  method: string,
  body: string | undefined,
  headers: Record<string, string> | undefined,
  nonce: string,
  ts: number | string,
  cat: string,
  traceId: string,
  secret: string,
): Promise<string> {
  const enc = new TextEncoder();
  const lp = (f: string): string => `${enc.encode(f).length}:${f}`;
  const bodyHash = await sha256Hex(body ?? '');
  let headersHash = await sha256Hex('');
  if (headers && Object.keys(headers).length > 0) {
    const sortedKeys = Object.keys(headers).sort((a, b) => {
      const al = a.toLowerCase();
      const bl = b.toLowerCase();
      return al < bl ? -1 : al > bl ? 1 : 0;
    });
    const canonical = sortedKeys
      .map((k) => `${enc.encode(k).length}:${k.toLowerCase()}:${enc.encode(headers[k]!).length}:${headers[k]}`)
      .join('');
    headersHash = await sha256Hex(canonical);
  }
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
  return hmacSha256Hex(payload, secret);
}

describe('sphyrNet per-request traceId auto-generation (Feature A)', () => {
  const url = 'https://api.openai.com/v1/chat/completions';

  function newClient(): InstanceType<typeof SphyrClient> {
    const client = new SphyrClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost' });
    client.getSession = vi.fn().mockResolvedValue('sess_token_123');
    client._sessNonce = 'nonce_abc';
    return client;
  }

  it('(a) two no-traceId calls generate distinct UUIDv4 trace_ids and distinct sigs', async () => {
    const client = newClient();
    const callToolMock = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: '{}' }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'GET', category: 'api-call' });
    await client.sphyrNet({ url, method: 'GET', category: 'api-call' });

    expect(callToolMock.mock.calls).toHaveLength(2);
    const args = callToolMock.mock.calls.map((c) => c[1] as { trace_id: string; sig: string });
    const first = args[0]!;
    const second = args[1]!;
    expect(first.trace_id).toMatch(UUID4_RE);
    expect(second.trace_id).toMatch(UUID4_RE);
    expect(first.trace_id).not.toBe(second.trace_id);
    expect(first.sig).not.toBe(second.sig);
  });

  it('(b) sig commits the auto-generated trace_id', async () => {
    const client = newClient();
    const callToolMock = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: '{}' }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'GET', category: 'api-call' });

    const args = callToolMock.mock.calls[0]![1] as { trace_id: string; sig: string; ts: number; cat: string };
    expect(args.trace_id).toMatch(UUID4_RE);
    const expectedSig = await computeSphyrNetSig(
      url,
      'GET',
      undefined,
      undefined,
      'nonce_abc',
      args.ts,
      args.cat,
      args.trace_id,
      TEST_SECRET,
    );
    expect(args.sig).toBe(expectedSig);
  });

  it('(c) an explicit traceId is respected (not regenerated)', async () => {
    const client = newClient();
    const callToolMock = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: '{}' }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'GET', category: 'api-call', traceId: 'user-trace' });

    const args = callToolMock.mock.calls[0]![1] as { trace_id: string; sig: string; ts: number; cat: string };
    expect(args.trace_id).toBe('user-trace');
    const expectedSig = await computeSphyrNetSig(
      url,
      'GET',
      undefined,
      undefined,
      'nonce_abc',
      args.ts,
      args.cat,
      'user-trace',
      TEST_SECRET,
    );
    expect(args.sig).toBe(expectedSig);
  });

  it('(d) preflight calls also get an auto-generated UUIDv4 trace_id', async () => {
    const client = newClient();
    const callToolMock = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: '{}' }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'GET', category: 'api-call', preflight: true });

    const args = callToolMock.mock.calls[0]![1] as { trace_id: string; preflight: boolean };
    expect(args.preflight).toBe(true);
    expect(args.trace_id).toMatch(UUID4_RE);
  });

  it('(e) SESS_INVALID retry reuses the same trace_id but produces a different sig', async () => {
    const client = newClient();
    // Retry path refreshes the session (new nonce) then re-signs with the same traceId closure.
    client.refreshSession = vi.fn().mockImplementation(async () => {
      client._sessNonce = 'nonce_refreshed';
    });
    const callToolMock = vi
      .fn()
      .mockResolvedValueOnce({ content: [{ type: 'text', text: JSON.stringify({ code: 'SESS_INVALID' }) }] })
      .mockResolvedValueOnce({ content: [{ type: 'text', text: JSON.stringify({ status: 200, ok: true }) }] });
    client._callTool = callToolMock;

    await client.sphyrNet({ url, method: 'GET', category: 'api-call' });

    expect(callToolMock.mock.calls).toHaveLength(2);
    const retryArgs = callToolMock.mock.calls.map(
      (c) => c[1] as { trace_id: string; sig: string; ts: number; cat: string },
    );
    const first = retryArgs[0]!;
    const second = retryArgs[1]!;
    // Same traceId across the retry (closed over), distinct sigs (nonce changed).
    expect(first.trace_id).toMatch(UUID4_RE);
    expect(second.trace_id).toBe(first.trace_id);
    expect(second.sig).not.toBe(first.sig);
    // The retry sig commits the refreshed nonce + the reused traceId.
    const expectedRetrySig = await computeSphyrNetSig(
      url,
      'GET',
      undefined,
      undefined,
      'nonce_refreshed',
      second.ts,
      second.cat,
      second.trace_id,
      TEST_SECRET,
    );
    expect(second.sig).toBe(expectedRetrySig);
  });

  it('(f) SESS_IP_MISMATCH triggers one refresh+retry, reusing the trace_id with a new sig', async () => {
    const client = newClient();
    // A NAT/CGNAT egress-IP shift produces SESS_IP_MISMATCH; the SDK must refresh the
    // session (re-handshake from the current IP) and retry once, exactly like SESS_INVALID.
    client.refreshSession = vi.fn().mockImplementation(async () => {
      client._sessNonce = 'nonce_refreshed';
    });
    const callToolMock = vi
      .fn()
      .mockResolvedValueOnce({ content: [{ type: 'text', text: JSON.stringify({ code: 'SESS_IP_MISMATCH' }) }] })
      .mockResolvedValueOnce({ content: [{ type: 'text', text: JSON.stringify({ status: 200, ok: true }) }] });
    client._callTool = callToolMock;

    const result = await client.sphyrNet({ url, method: 'GET', category: 'api-call' });

    expect(result).toMatchObject({ status: 200, ok: true });
    expect(client.refreshSession).toHaveBeenCalledTimes(1);
    expect(callToolMock.mock.calls).toHaveLength(2);
    const retryArgs = callToolMock.mock.calls.map(
      (c) => c[1] as { trace_id: string; sig: string; ts: number; cat: string },
    );
    const first = retryArgs[0]!;
    const second = retryArgs[1]!;
    expect(first.trace_id).toMatch(UUID4_RE);
    expect(second.trace_id).toBe(first.trace_id);
    expect(second.sig).not.toBe(first.sig);
    const expectedRetrySig = await computeSphyrNetSig(
      url,
      'GET',
      undefined,
      undefined,
      'nonce_refreshed',
      second.ts,
      second.cat,
      second.trace_id,
      TEST_SECRET,
    );
    expect(second.sig).toBe(expectedRetrySig);
  });

  it('(g) SESS_IP_MISMATCH retry is bounded to one attempt — a persistent mismatch throws, not loops', async () => {
    const client = newClient();
    client.refreshSession = vi.fn().mockImplementation(async () => {
      client._sessNonce = 'nonce_refreshed';
    });
    // Both the original call AND the retry come back SESS_IP_MISMATCH (e.g. egress IP that
    // keeps rotating). The SDK must give up after the single retry — never spin.
    const mismatch = {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            error: 'Session IP mismatch. Re-authenticate via audit_sess.',
            code: 'SESS_IP_MISMATCH',
          }),
        },
      ],
    };
    const callToolMock = vi.fn().mockResolvedValue(mismatch);
    client._callTool = callToolMock;

    await expect(client.sphyrNet({ url, method: 'GET', category: 'api-call' })).rejects.toMatchObject({
      code: 'SESS_IP_MISMATCH',
    });
    // Exactly 2 calls (original + one retry) and exactly 1 refresh — proves boundedness.
    expect(callToolMock.mock.calls).toHaveLength(2);
    expect(client.refreshSession).toHaveBeenCalledTimes(1);
  });
});

// Helpers matching testbed
async function sha256Hex(value: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256Hex(message: string, secret: string): Promise<string> {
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
