// Tests that the SphyrClient wrapper and autoInstrument forward the `pinConnection`
// option through to the legacy AgentGuardClient constructor (where the pinning actually
// happens). The legacy core is replaced with a fake via vi.mock — the same dynamic-import
// interception the source path uses — whose constructor records the options it received.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SphyrClient } from '../client.js';
import { autoInstrument } from '../index.js';
import { SPHYR_ORIGINAL_FETCH, SPHYR_ORIGINAL_AXIOS_ADAPTER } from '../instrument.js';

const h = vi.hoisted(() => ({
  ctorOpts: [] as Array<Record<string, unknown>>,
  reset(): void {
    h.ctorOpts.length = 0;
  },
}));

vi.mock('../../agent_guard_utils.js', () => {
  class FakeAgentGuardClient {
    _agentId?: string;
    _toolDriftMode = 'LOG';
    _lastAuditSessResponse: unknown = null;
    constructor(opts: Record<string, unknown>) {
      h.ctorOpts.push(opts);
    }
    async getSession(): Promise<string> {
      return 'sess';
    }
    async sphyrNet(): Promise<unknown> {
      return { ok: true };
    }
  }
  return { AgentGuardClient: FakeAgentGuardClient };
});

const CREDENTIAL = 'sphyr_v1_testkey.testsecret';
const MCP_URL = 'https://api.sphyr.io/mcp';
const originalFetch = globalThis.fetch;

function clearSentinels(): void {
  const g = globalThis as unknown as Record<symbol, unknown>;
  delete g[SPHYR_ORIGINAL_FETCH];
  delete g[SPHYR_ORIGINAL_AXIOS_ADAPTER];
}

describe('pinConnection option forwarding', () => {
  beforeEach(() => {
    h.reset();
    clearSentinels();
  });
  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    clearSentinels();
  });

  it('forwards pinConnection:false to the legacy client constructor', async () => {
    const client = new SphyrClient({ credential: CREDENTIAL, mcpUrl: MCP_URL, pinConnection: false });
    await client.prewarm();
    expect(h.ctorOpts).toHaveLength(1);
    expect(h.ctorOpts[0]).toMatchObject({ pinConnection: false });
  });

  it('omits pinConnection when not specified, letting the core default (true) apply', async () => {
    const client = new SphyrClient({ credential: CREDENTIAL, mcpUrl: MCP_URL });
    await client.prewarm();
    expect(h.ctorOpts).toHaveLength(1);
    expect(h.ctorOpts[0]).not.toHaveProperty('pinConnection');
  });

  it('autoInstrument forwards pinConnection through to the legacy client', async () => {
    autoInstrument({ credential: CREDENTIAL, mcpUrl: MCP_URL, prewarm: true, pinConnection: false });
    // prewarm is fire-and-forget; drain microtasks so the lazy construction settles.
    await new Promise((r) => setTimeout(r, 20));
    expect(h.ctorOpts).toHaveLength(1);
    expect(h.ctorOpts[0]).toMatchObject({ pinConnection: false });
  });
});
