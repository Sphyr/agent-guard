import { describe, expect, it } from 'vitest';
import { requestSchema, remediationSchema, responseSchema } from '../../contract/schema';
import { SphyrClient } from '../client';
import type { SphyrRequest, SphyrResponse } from '../types';

// Full audit_sess response fixture matching auditSessResponseSchema (9 fields)
const FULL_AUDIT_SESS_RESPONSE = {
  sess_token: '00000000-0000-0000-0000-000000000042',
  nonce: 'mock_nonce_aaaaaaaaaaaaaaaaaaa',
  expires_in_sec: 1800,
  expires_at: '2026-05-30T12:30:00.000Z',
  key_id: 'test-key',
  issued_at: '2026-05-30T10:30:00.000Z',
  balance: 10.0,
  agent_id: 'test-agent-01',
  tool_drift_mode: 'LOG' as const,
};

describe('SDK contract', () => {
  it('includes remediation retry_after_ms', () => {
    const parsed = remediationSchema.parse({
      action: 'BACKOFF',
      description: 'wait then retry',
      parameters: { retry_after_ms: 2500 },
    });

    expect(parsed.parameters?.retry_after_ms).toBe(2500);
  });

  it('uses canonical dry_run key on requests', () => {
    const parsed = requestSchema.parse({
      url: 'https://example.com',
      mthd: 'GET',
      cat: 'sdk-test',
      dry_run: true,
    }) as SphyrRequest;

    expect(parsed.dry_run).toBe(true);
  });

  it('keeps response typing wired to contract', () => {
    const parsed = responseSchema.parse({
      ok: true,
      status: 200,
      request_id: 'req_123',
      outcome: 'ALLOWED',
    }) as SphyrResponse;

    expect(parsed.ok).toBe(true);
    expect(parsed.request_id).toBe('req_123');
  });
});

describe('SDK client aliases', () => {
  const baseInput = {
    url: 'https://example.com',
    mthd: 'POST' as const,
    cat: 'sdk-test',
  };

  it('maps dryRun alias to dry_run on wire payload', async () => {
    const calls: SphyrRequest[] = [];
    const client = new SphyrClient({
      apiKey: 'ak_test',
      hmacSecret: 'secret',
      mcpUrl: 'http://localhost',
      transport: async (request) => {
        calls.push(request);
        return { ok: true };
      },
    });

    await client.call({ ...baseInput, dryRun: true });

    expect(calls).toHaveLength(1);
    expect(calls[0]?.dry_run).toBe(true);
    expect('dryRun' in (calls[0] as Record<string, unknown>)).toBe(false);
  });

  it('supports namespaced agentGuard.call surface', async () => {
    const calls: SphyrRequest[] = [];
    const client = new SphyrClient({
      apiKey: 'ak_test',
      hmacSecret: 'secret',
      mcpUrl: 'http://localhost',
      transport: async (request) => {
        calls.push(request);
        return { ok: true, request };
      },
    });

    await client.agentGuard.call({ ...baseInput, dry_run: true });

    expect(calls).toHaveLength(1);
    expect(calls[0]?.dry_run).toBe(true);
  });
});

// ─── SphyrClient session getters ───────────────────────
//
// Tests for the three read-only session getters: sessionBalance, agentId, sessionExpiresAt.
// These are fed from the legacy AgentGuardClient's _lastAuditSessResponse capture.
// snapshot-not-live semantics communicated by 'session' prefix on sessionBalance.

describe('SphyrClient session getters (Plan 137-03)', () => {
  it('sessionBalance, agentId, sessionExpiresAt are undefined before any handshake', () => {
    const client = new SphyrClient({
      transport: async () => ({ ok: true }),
    });

    // Before any call (no handshake yet), all session getters return undefined
    expect(client.sessionBalance).toBeUndefined();
    expect(client.agentId).toBeUndefined();
    expect(client.sessionExpiresAt).toBeUndefined();
  });

  it('session getters are populated from _lastAuditSessResponse after a call', async () => {
    // Inject a mock legacy client with _lastAuditSessResponse pre-populated,
    // simulating the state after a successful session refresh.
    // The SphyrClient reads this at the post-call sync point alongside toolDriftMode.
    const client = new SphyrClient({
      transport: async () => ({ ok: true }),
    });

    // Pre-populate the mock legacy client with a _lastAuditSessResponse
    const mockLegacy = {
      _toolDriftMode: 'LOG' as 'LOG' | 'BLOCK',
      _lastAuditSessResponse: FULL_AUDIT_SESS_RESPONSE,
    };
    // Inject mock legacy client — mirrors how toolDriftMode is tested
    (client as unknown as { _legacyClient: typeof mockLegacy })._legacyClient = mockLegacy;

    // Trigger a call to exercise the post-call sync point
    await client.call({ url: 'https://example.com', mthd: 'GET', cat: 'sdk-test' });

    // Getters must now reflect the captured audit_sess response
    expect(client.sessionBalance).toBe(10.0);
    expect(client.agentId).toBe('test-agent-01');
    expect(client.sessionExpiresAt).toBe('2026-05-30T12:30:00.000Z');
  });

  it('sessionBalance returns undefined when _lastAuditSessResponse.balance is null', async () => {
    // null balance (graceful D1 degradation) maps to undefined via null→undefined coalescing
    const client = new SphyrClient({
      transport: async () => ({ ok: true }),
    });

    const mockLegacy = {
      _toolDriftMode: 'LOG' as 'LOG' | 'BLOCK',
      _lastAuditSessResponse: { ...FULL_AUDIT_SESS_RESPONSE, balance: null },
    };
    (client as unknown as { _legacyClient: typeof mockLegacy })._legacyClient = mockLegacy;
    await client.call({ url: 'https://example.com', mthd: 'GET', cat: 'sdk-test' });

    // null balance coalesces to undefined (getter returns number | undefined, not null)
    expect(client.sessionBalance).toBeUndefined();
    expect(client.agentId).toBe('test-agent-01'); // others still populated
  });

  it('sessionBalance becomes undefined on second call when new audit response omits balance (WR-01 stale-clear)', async () => {
    // First call: audit response has balance=10.0 → sessionBalance === 10.0
    // Second call: audit response has balance key deleted → sessionBalance must become undefined
    // This verifies the WR-01 fix: the post-call sync always overwrites _sessionBalance,
    // so a stale value from a previous call is cleared when the new response omits balance.
    const client = new SphyrClient({
      transport: async () => ({ ok: true }),
    });

    // First call: inject a full audit response with balance=10.0
    const mockLegacyFirst = {
      _toolDriftMode: 'LOG' as 'LOG' | 'BLOCK',
      _lastAuditSessResponse: FULL_AUDIT_SESS_RESPONSE,
    };
    (client as unknown as { _legacyClient: typeof mockLegacyFirst })._legacyClient = mockLegacyFirst;
    await client.call({ url: 'https://example.com', mthd: 'GET', cat: 'sdk-test' });

    // Confirm balance is populated after first call
    expect(client.sessionBalance).toBe(10.0);

    // Second call: swap to an audit response with balance key deleted
    const { balance: _b, ...noBalance } = FULL_AUDIT_SESS_RESPONSE;
    const mockLegacySecond = {
      _toolDriftMode: 'LOG' as 'LOG' | 'BLOCK',
      _lastAuditSessResponse: noBalance,
    };
    (client as unknown as { _legacyClient: typeof mockLegacySecond })._legacyClient = mockLegacySecond;
    await client.call({ url: 'https://example.com', mthd: 'GET', cat: 'sdk-test' });

    // stale balance must be cleared — sessionBalance must be undefined, not 10.0
    expect(client.sessionBalance).toBeUndefined();
  });

  it('session getters do not throw when _lastAuditSessResponse is malformed (T-137-21)', async () => {
    // A malformed capture must leave getters at their prior values (no throw on call path)
    const client = new SphyrClient({
      transport: async () => ({ ok: true }),
    });

    // Malformed: _lastAuditSessResponse is not an object
    const mockLegacy = {
      _toolDriftMode: 'LOG' as 'LOG' | 'BLOCK',
      _lastAuditSessResponse: 'malformed-string' as unknown,
    };
    (client as unknown as { _legacyClient: unknown })._legacyClient = mockLegacy;

    // Must not throw
    await expect(client.call({ url: 'https://example.com', mthd: 'GET', cat: 'sdk-test' }))
      .resolves.toBeDefined();

    // Getters remain undefined (no prior value, malformed capture ignored)
    expect(client.sessionBalance).toBeUndefined();
    expect(client.agentId).toBeUndefined();
    expect(client.sessionExpiresAt).toBeUndefined();
  });
});

// ─── agent_guard_utils.js _lastAuditSessResponse capture ─
//
// Tests that AgentGuardClient captures the full audit_sess response in
// _lastAuditSessResponse after a successful session refresh.

describe('AgentGuardClient _lastAuditSessResponse capture (Plan 137-03)', () => {
  it('_lastAuditSessResponse is null before any refresh', async () => {
    const { AgentGuardClient } = await import('../../agent_guard_utils.js');
    const guard = new AgentGuardClient({
      apiKey: 'ak_test',
      hmacSecret: 'test_secret_32chars_aaaaaaaaaa',
      mcpUrl: 'https://mcp.example.com/mcp',
    });

    // Before any _refreshSession call, _lastAuditSessResponse must be null
    expect((guard as unknown as { _lastAuditSessResponse: unknown })._lastAuditSessResponse).toBeNull();
  });

  it('_lastAuditSessResponse is set to the full audit_sess response after a refresh', async () => {
    const { AgentGuardClient } = await import('../../agent_guard_utils.js');
    const guard = new AgentGuardClient({
      apiKey: 'ak_test',
      hmacSecret: 'test_secret_32chars_aaaaaaaaaa',
      mcpUrl: 'https://mcp.example.com/mcp',
    });

    // Override _callTool to return full enriched audit_sess response
    const mockResponse = {
      content: [{
        type: 'text',
        text: JSON.stringify(FULL_AUDIT_SESS_RESPONSE),
      }],
    };
    (guard as unknown as { _callTool: (name: string, args: unknown) => Promise<unknown> })._callTool =
      async () => mockResponse;

    await (guard as unknown as { _refreshSession: () => Promise<void> })._refreshSession();

    // _lastAuditSessResponse must capture the full parsed data object
    const captured = (guard as unknown as { _lastAuditSessResponse: Record<string, unknown> })._lastAuditSessResponse;
    expect(captured).toBeDefined();
    expect(captured).not.toBeNull();
    expect(captured['balance']).toBe(10.0);
    expect(captured['agent_id']).toBe('test-agent-01');
    expect(captured['expires_at']).toBe('2026-05-30T12:30:00.000Z');
    // Must not have discarded sess_token/nonce (still the full object)
    expect(captured['sess_token']).toBe('00000000-0000-0000-0000-000000000042');
  });
});
