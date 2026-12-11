// Tests for handshake prewarm (Feature B): SphyrClient.prewarm() + autoInstrument wiring.
//
// The lazily-imported legacy client (agent_guard_utils.js) is replaced with a fake via
// vi.mock — the same dynamic-import interception the source client path uses. The fake
// models the two things under test: (1) a construction counter, so the B1 promise-latch
// can be proven to build exactly one client under concurrency; (2) a deferred-gated,
// _refreshPending-style handshake (getSession), so we can hold the handshake open and
// observe dedupe. sphyr_net returns an HMAC over the established nonce so a call can be
// proven to have used the single warmed session.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHmac } from 'node:crypto';
import { SphyrClient } from '../client.js';
import { autoInstrument, type PatchReport } from '../index.js';
import { SPHYR_ORIGINAL_FETCH, SPHYR_ORIGINAL_AXIOS_ADAPTER } from '../instrument.js';

// Shared, hoisted control surface for the mocked legacy client.
const h = vi.hoisted(() => {
  const state = {
    constructorCount: 0,
    handshakeCount: 0,
    sphyrNetCount: 0,
    gate: Promise.resolve() as Promise<void>,
    failNextHandshake: false,
    reset(): void {
      state.constructorCount = 0;
      state.handshakeCount = 0;
      state.sphyrNetCount = 0;
      state.gate = Promise.resolve();
      state.failNextHandshake = false;
    },
  };
  return state;
});

vi.mock('../../agent_guard_utils.js', () => {
  class FakeAgentGuardClient {
    _secret: string;
    _seq: number;
    _nonce: string | null = null;
    _refreshing: Promise<void> | null = null;
    _agentId?: string;
    _toolDriftMode = 'LOG';
    _lastAuditSessResponse: unknown = null;

    constructor(opts: { apiKey: string; hmacSecret: string; mcpUrl: string }) {
      h.constructorCount += 1;
      this._seq = h.constructorCount;
      this._secret = opts.hmacSecret;
    }

    // Models agent_guard_utils.js getSession + _refreshPending dedupe: the gated section
    // (handshakeCount++ … await gate) runs at most once per concurrent burst.
    async getSession(): Promise<string> {
      if (this._nonce) return 'sess';
      if (this._refreshing) {
        await this._refreshing;
        return 'sess';
      }
      this._refreshing = (async () => {
        h.handshakeCount += 1;
        await h.gate;
        if (h.failNextHandshake) {
          h.failNextHandshake = false;
          throw new Error('handshake boom');
        }
        this._nonce = `nonce-${this._seq}`;
      })();
      try {
        await this._refreshing;
      } finally {
        this._refreshing = null;
      }
      return 'sess';
    }

    async sphyrNet(_opts: unknown): Promise<unknown> {
      h.sphyrNetCount += 1;
      await this.getSession();
      const sig = createHmac('sha256', this._secret)
        .update(this._nonce ?? '')
        .digest('hex');
      return { ok: true, status: 200, sig, usedNonce: this._nonce };
    }
  }
  return { AgentGuardClient: FakeAgentGuardClient };
});

const CREDENTIAL = 'sphyr_v1_testkey.testsecret';
const SECRET = 'testsecret';
const MCP_URL = 'https://api.sphyr.io/mcp';

function credentialedClient(): SphyrClient {
  return new SphyrClient({ credential: CREDENTIAL, mcpUrl: MCP_URL });
}

function clearInstrumentSentinels(): void {
  const g = globalThis as unknown as Record<symbol, unknown>;
  delete g[SPHYR_ORIGINAL_FETCH];
  delete g[SPHYR_ORIGINAL_AXIOS_ADAPTER];
}

describe('SphyrClient.prewarm() (Feature B)', () => {
  beforeEach(() => h.reset());

  it('(1) performs exactly one handshake and zero sphyr_net', async () => {
    const client = credentialedClient();
    await client.prewarm();

    expect(h.constructorCount).toBe(1);
    expect(h.handshakeCount).toBe(1);
    expect(h.sphyrNetCount).toBe(0);
  });

  it('(2) dedupe crux: concurrent prewarm + call build one client, one handshake, and the call uses that session', async () => {
    // Hold the handshake open so prewarm and the first call race through construction.
    let release!: () => void;
    h.gate = new Promise<void>((r) => {
      release = r;
    });

    const client = credentialedClient();
    const pPrewarm = client.prewarm();
    const pCall = client.call({ url: 'https://api.example.com/data', mthd: 'GET', cat: 'sdk-test' });

    // Let both reach the awaited gate (construction + getSession entry are settled by now).
    await new Promise((r) => setTimeout(r, 20));
    release();

    const [, callResult] = (await Promise.all([pPrewarm, pCall])) as [void, { sig: string; usedNonce: string }];

    // B1 latch: exactly one legacy client constructed despite the concurrent burst.
    expect(h.constructorCount).toBe(1);
    // Handshake dedupe: only one audit_sess round-trip.
    expect(h.handshakeCount).toBe(1);
    // The call's sphyr_net signed over the nonce established by that single handshake.
    expect(callResult.usedNonce).toBe('nonce-1');
    const expectedSig = createHmac('sha256', SECRET).update(callResult.usedNonce).digest('hex');
    expect(callResult.sig).toBe(expectedSig);
  });

  it('(3) a failed prewarm never rejects and leaves the lazy first-request path working', async () => {
    const rejections: unknown[] = [];
    const onRejection = (reason: unknown): void => {
      rejections.push(reason);
    };
    process.on('unhandledRejection', onRejection);
    try {
      h.failNextHandshake = true;
      const client = credentialedClient();

      // prewarm must resolve (not reject) even though the handshake throws.
      await expect(client.prewarm()).resolves.toBeUndefined();
      // Drain any stray microtasks so an unhandled rejection would have surfaced.
      await new Promise((r) => setTimeout(r, 20));
      expect(rejections).toHaveLength(0);

      // Recoverable: the next real call succeeds (the failing handshake was consumed).
      const result = (await client.call({
        url: 'https://api.example.com/data',
        mthd: 'GET',
        cat: 'sdk-test',
      })) as { ok: boolean };
      expect(result.ok).toBe(true);
      // One failed + one successful handshake; still a single constructed client.
      expect(h.constructorCount).toBe(1);
      expect(h.handshakeCount).toBe(2);
    } finally {
      process.off('unhandledRejection', onRejection);
    }
  });

  it('(5) a custom-transport client prewarms to a no-op and never constructs a legacy client', async () => {
    let transportCalls = 0;
    const client = new SphyrClient({
      transport: async () => {
        transportCalls += 1;
        return { ok: true };
      },
      mcpUrl: MCP_URL,
    });

    await expect(client.prewarm()).resolves.toBeUndefined();
    expect(transportCalls).toBe(0);
    expect(h.constructorCount).toBe(0);
  });
});

describe('autoInstrument prewarm wiring (Feature B)', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => h.reset());
  afterEach(() => {
    if (globalThis.fetch !== originalFetch) globalThis.fetch = originalFetch;
    clearInstrumentSentinels();
  });

  it('(4a) default: kicks off exactly one handshake without blocking the synchronous PatchReport return', async () => {
    // Hold the handshake open; autoInstrument must still return synchronously.
    let release!: () => void;
    h.gate = new Promise<void>((r) => {
      release = r;
    });

    const report: PatchReport = autoInstrument({ credential: CREDENTIAL, mcpUrl: MCP_URL });
    // Returned while the handshake is still pending → prewarm did not block the return.
    expect(report.fetch.status).toBe('patched');

    // The background handshake starts (but cannot complete while the gate is held).
    await new Promise((r) => setTimeout(r, 20));
    expect(h.handshakeCount).toBe(1);
    expect(h.sphyrNetCount).toBe(0);

    release();
    await new Promise((r) => setTimeout(r, 0));
  });

  it('(4b) prewarm:false: starts zero handshakes', async () => {
    const report: PatchReport = autoInstrument({ credential: CREDENTIAL, mcpUrl: MCP_URL, prewarm: false });
    expect(report.fetch.status).toBe('patched');

    await new Promise((r) => setTimeout(r, 20));
    expect(h.handshakeCount).toBe(0);
    expect(h.constructorCount).toBe(0);
  });
});
