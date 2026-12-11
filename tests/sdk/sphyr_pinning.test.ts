// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// tests/sdk/sphyr_pinning.test.ts
//
// Connection pinning for the legacy AgentGuardClient (agent_guard_utils.js).
// Concurrent gateway fan-out must ride ONE undici Agent (single TCP connection,
// HTTP/2 multiplexed) so every request presents the same egress IP and cannot trip
// the server's session-IP binding on NAT/CGNAT hosts. These tests mock the `undici`
// module so no real socket is opened; they assert the transport wiring, the gates
// (pinConnection flag, https-only, graceful fallback), and socket release via close().

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// vi.mock is hoisted above imports, so the spies it closes over must be hoisted too.
const h = vi.hoisted(() => ({
  agentCtorSpy: vi.fn(),
  agentInstances: [] as Array<{ close: ReturnType<typeof vi.fn> }>,
  undiciFetchSpy: vi.fn(),
  throwOnConstruct: { value: false },
}));

vi.mock('undici', () => {
  class Agent {
    close: ReturnType<typeof vi.fn>;
    constructor(opts: unknown) {
      if (h.throwOnConstruct.value) throw new Error('undici Agent construction failed');
      h.agentCtorSpy(opts);
      this.close = vi.fn().mockResolvedValue(undefined);
      h.agentInstances.push(this);
    }
  }
  return { Agent, fetch: h.undiciFetchSpy };
});

import { AgentGuardClient } from '../../sdk/agent_guard_utils.js';

const TEST_CREDENTIAL =
  'sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
const HTTPS_MCP = 'https://api.sphyr.io/mcp';

// Minimal well-formed MCP envelope so _callTool resolves without throwing.
function okEnvelope() {
  return {
    ok: true,
    json: async () => ({ result: { content: [{ type: 'text', text: '{}' }] } }),
  };
}

beforeEach(() => {
  h.agentCtorSpy.mockClear();
  h.agentInstances.length = 0;
  h.undiciFetchSpy.mockReset();
  h.undiciFetchSpy.mockResolvedValue(okEnvelope());
  h.throwOnConstruct.value = false;
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('AgentGuardClient connection pinning', () => {
  it('pins ONE undici Agent across multiple calls and passes it as the fetch dispatcher', async () => {
    const client = new AgentGuardClient({ credential: TEST_CREDENTIAL, mcpUrl: HTTPS_MCP });

    await client._callTool('a', {});
    await client._callTool('b', {});

    // Constructed exactly once (cached per instance), with single-connection HTTP/2 options.
    expect(h.agentCtorSpy).toHaveBeenCalledTimes(1);
    expect(h.agentCtorSpy).toHaveBeenCalledWith({ connections: 1, pipelining: 1, allowH2: true });

    // undici's own fetch is used, and the pinned Agent rides along as the dispatcher.
    expect(h.undiciFetchSpy).toHaveBeenCalledTimes(2);
    const init = h.undiciFetchSpy.mock.calls[0]![1] as { dispatcher?: unknown };
    expect(init.dispatcher).toBe(h.agentInstances[0]);
  });

  it('pinConnection:false uses global fetch with no dispatcher and never constructs an Agent', async () => {
    const globalFetchSpy = vi.fn().mockResolvedValue(okEnvelope());
    vi.stubGlobal('fetch', globalFetchSpy);

    const client = new AgentGuardClient({ credential: TEST_CREDENTIAL, mcpUrl: HTTPS_MCP, pinConnection: false });
    await client._callTool('a', {});

    expect(h.agentCtorSpy).not.toHaveBeenCalled();
    expect(h.undiciFetchSpy).not.toHaveBeenCalled();
    expect(globalFetchSpy).toHaveBeenCalledTimes(1);
    const init = globalFetchSpy.mock.calls[0]![1] as { dispatcher?: unknown };
    expect(init.dispatcher).toBeUndefined();
  });

  it('does not pin for non-https (localhost) endpoints — no NAT there, avoids h1 serialization', async () => {
    const globalFetchSpy = vi.fn().mockResolvedValue(okEnvelope());
    vi.stubGlobal('fetch', globalFetchSpy);

    const client = new AgentGuardClient({ credential: TEST_CREDENTIAL, mcpUrl: 'http://localhost:8787/mcp' });
    await client._callTool('a', {});

    expect(h.agentCtorSpy).not.toHaveBeenCalled();
    expect(globalFetchSpy).toHaveBeenCalledTimes(1);
  });

  it('falls back to global fetch and still completes when the Agent cannot be constructed', async () => {
    h.throwOnConstruct.value = true;
    const globalFetchSpy = vi.fn().mockResolvedValue(okEnvelope());
    vi.stubGlobal('fetch', globalFetchSpy);

    const client = new AgentGuardClient({ credential: TEST_CREDENTIAL, mcpUrl: HTTPS_MCP });
    const result = await client._callTool('a', {});

    // Graceful degradation: request succeeds over plain fetch; undici.fetch never used.
    expect(result).toEqual({ content: [{ type: 'text', text: '{}' }] });
    expect(globalFetchSpy).toHaveBeenCalledTimes(1);
    expect(h.undiciFetchSpy).not.toHaveBeenCalled();
  });

  it('close() releases the pinned Agent and a later call re-pins a fresh one', async () => {
    const client = new AgentGuardClient({ credential: TEST_CREDENTIAL, mcpUrl: HTTPS_MCP });
    await client._callTool('a', {});
    expect(h.agentInstances).toHaveLength(1);

    await client.close();
    expect(h.agentInstances[0]!.close).toHaveBeenCalledTimes(1);

    // Latch cleared → next call constructs a new Agent.
    await client._callTool('b', {});
    expect(h.agentCtorSpy).toHaveBeenCalledTimes(2);
  });
});
