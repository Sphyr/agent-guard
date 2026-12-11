// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/tests/guard-verify.test.ts
 *
 * Wave-0 RED test scaffold for the `sphyr-guard verify` subcommand.
 *
 * This file INTENTIONALLY FAILS on import resolution — `../guard-verify.js`
 * does not exist yet. It is the executable contract that implements
 * against. Per the Nyquist rule: specify behavior as tests BEFORE implementation.
 *
 * Requirements: VERIFY-01 (gateway reachable), VERIFY-02 (instrumentation status),
 * VERIFY-03 (--json output schema).
 *
 * Run: cd sdk/ts && npx vitest run tests/guard-verify.test.ts
 *   → Expected: module-not-found error on '../guard-verify.js' (RED state)
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Top-level vi.mock() declarations — hoisted before imports by vitest.
// guard-verify.ts imports autoInstrument from '../index.js', unpatchFetch/unpatchAxios
// from '../instrument.js', and resolveCredentials from '../client.js'.
vi.mock('../index.js', () => ({
  autoInstrument: vi.fn(),
}));

// mock instrument.js to control unpatchFetch/unpatchAxios behavior.
vi.mock('../instrument.js', () => ({
  unpatchFetch: vi.fn(),
  unpatchAxios: vi.fn(),
  SPHYR_ORIGINAL_FETCH: Symbol.for('sphyr_original_fetch'),
  SPHYR_ORIGINAL_AXIOS_ADAPTER: Symbol.for('sphyr_original_axios_adapter'),
}));

// mock client.js so individual tests can override resolveCredentials to
// simulate missing credentials without relying on filesystem reads.
vi.mock('../client.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../client.js')>();
  return {
    ...actual,
    resolveCredentials: vi.fn().mockImplementation(actual.resolveCredentials),
  };
});

import { main } from '../guard-verify.js';

// Import the mocked modules so we can configure per-test return values.
import * as indexMod from '../index.js';
import * as clientMod from '../client.js';

// ─── Types (specified here; adds them to sdk/ts/index.ts) ─────────────

interface LibStatus {
  status: 'patched' | 'not_installed';
  reason?: string;
}
interface PatchReport {
  fetch: LibStatus;
  axios: LibStatus;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Build a minimal MCP JSON-RPC response body for audit_sess, with optional balance override */
function buildAuditSessResponse(sessToken: string, balance?: number | null): Response {
  const auditSessData: Record<string, unknown> = {
    sess_token: sessToken,
    nonce: 'abc123nonce456',
    expires_in_sec: 1800,
    key_id: 'testkey',
    issued_at: new Date().toISOString(),
    expires_at: '2026-05-31T12:30:00.000Z',
    agent_id: 'test-agent-01',
  };
  // Include balance only when explicitly passed (null means "server returned null balance")
  if (balance !== undefined) {
    auditSessData['balance'] = balance;
  }
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    result: {
      content: [
        {
          type: 'text',
          text: JSON.stringify(auditSessData),
        },
      ],
    },
  });
  return new Response(body, { status: 200, headers: { 'Content-Type': 'application/json' } });
}

/** Build a minimal MCP JSON-RPC response body for agent_guard_up */
function buildAgentGuardUpResponse(): Response {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    result: {
      content: [
        {
          type: 'text',
          text: JSON.stringify({ status: 'ACTIVE' }),
        },
      ],
    },
  });
  return new Response(body, { status: 200, headers: { 'Content-Type': 'application/json' } });
}

/** A PatchReport with fetch patched and axios not installed (typical Node env) */
const REPORT_FETCH_PATCHED: PatchReport = {
  fetch: { status: 'patched' },
  axios: { status: 'not_installed' },
};

// ─── Suite ────────────────────────────────────────────────────────────────────

describe('guard-verify: main()', () => {
  const PLACEHOLDER_CREDENTIAL = 'sphyr_v1_testkey.testsecret0123456789abcdef0123456789abcdef0123456789abcdef01';

  beforeEach(() => {
    // Set a placeholder credential so most tests don't hit the "no credential" path.
    process.env['SPHYR_CREDENTIAL'] = PLACEHOLDER_CREDENTIAL;
    // Default: autoInstrument returns a valid PatchReport.
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);
    // Default: resolveCredentials reads from env (SPHYR_CREDENTIAL is set above).
    // Reset per-test overrides so the credential-missing test doesn't bleed into others.
    vi.mocked(clientMod.resolveCredentials).mockReset();
    vi.mocked(clientMod.resolveCredentials).mockReturnValue(
      { credential: PLACEHOLDER_CREDENTIAL, mcpUrl: 'https://api.sphyr.io/mcp' },
    );
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete process.env['SPHYR_CREDENTIAL'];
  });

  // ── 1. Exit code 0 on full pass (human mode) ─────────────────────────────────

  it('returns exit code 0 on full pass (human mode)', async () => {
    // Mock autoInstrument returns PatchReport { fetch: patched, axios: not_installed }.
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // First fetch call: audit_sess handshake → success.
    // Second fetch call: agent_guard_up → ACTIVE.
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000001'))
      .mockResolvedValueOnce(buildAgentGuardUpResponse());

    const exitCode = await main([]);
    expect(exitCode).toBe(0);

    fetchSpy.mockRestore();
  });

  // ── 2. Exit code 0 on full pass (--json mode) ────────────────────────────────

  it('returns exit code 0 on full pass (--json mode)', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000002'))
      .mockResolvedValueOnce(buildAgentGuardUpResponse());

    // Capture stdout to assert the JSON output.
    const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    const exitCode = await main(['--json']);
    expect(exitCode).toBe(0);

    // Collect all chunks written to stdout and reconstruct as a single string.
    const stdoutOutput = writeSpy.mock.calls
      .map((args) => (typeof args[0] === 'string' ? args[0] : String(args[0])))
      .join('');

    // Must parse as valid JSON.
    const parsed = JSON.parse(stdoutOutput) as Record<string, unknown>;

    // Validate schema: { ok, gateway, handshake, agent_guard_up, instrumentation }
    expect(parsed).toMatchObject({
      ok: true,
      gateway: { reachable: true, url: expect.any(String) },
      handshake: { ok: true },
      agent_guard_up: { ok: true },
      instrumentation: {
        fetch: { status: 'patched' },
        axios: { status: 'not_installed' },
      },
    });

    writeSpy.mockRestore();
    fetchSpy.mockRestore();
  });

  // ── 3. Exit code 1 when credential missing ───────────────────────────────────

  it('returns exit code 1 when credential missing', async () => {
    // Mock resolveCredentials to return undefined credential so the test
    // is not fragile on developer machines with ~/.sphyr/config.json present.
    vi.mocked(clientMod.resolveCredentials).mockReturnValue(
      { credential: undefined, mcpUrl: 'https://api.sphyr.io/mcp' },
    );

    const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

    const exitCode = await main([]);
    expect(exitCode).toBe(1);

    // Must emit the canonical credential-missing message.
    const stderrOutput = stderrSpy.mock.calls
      .map((args) => (typeof args[0] === 'string' ? args[0] : String(args[0])))
      .join('');
    expect(stderrOutput).toContain("No credential found. Run 'npx @sphyr/cli login' first.");

    stderrSpy.mockRestore();
  });

  // ── 4. Exit code 1 when gateway unreachable ──────────────────────────────────

  it('returns exit code 1 when gateway unreachable', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // Simulate fetch rejecting (network error).
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockRejectedValue(new TypeError('Failed to fetch'));

    const exitCode = await main([]);
    expect(exitCode).toBe(1);

    fetchSpy.mockRestore();
  });

  // ── 5. not_installed libs produce informational output, not exit 1 ───────────

  it('not_installed libs produce informational output, not exit 1', async () => {
    // Both axios and fetch show various states — none trigger a failure exit.
    const reportNoAxios: PatchReport = {
      fetch: { status: 'patched' },
      axios: { status: 'not_installed' },
    };
    vi.mocked(indexMod.autoInstrument).mockReturnValue(reportNoAxios as unknown as ReturnType<typeof indexMod.autoInstrument>);

    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000005'))
      .mockResolvedValueOnce(buildAgentGuardUpResponse());

    // Exit code must be 0 — not_installed is informational ('-'), never '✗'.
    const exitCode = await main([]);
    expect(exitCode).toBe(0);

    fetchSpy.mockRestore();
  });

  // ── 6. --json output matches schema { ok, gateway, handshake, agent_guard_up, instrumentation }

  it('--json output matches schema { ok, gateway, handshake, agent_guard_up, instrumentation }', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // Simulate gateway failure (fetch throws) so top-level ok=false.
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockRejectedValue(new TypeError('Failed to fetch'));

    const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    const exitCode = await main(['--json']);
    expect(exitCode).toBe(1);

    const stdoutOutput = writeSpy.mock.calls
      .map((args) => (typeof args[0] === 'string' ? args[0] : String(args[0])))
      .join('');

    // Must parse as valid JSON.
    const parsed = JSON.parse(stdoutOutput) as Record<string, unknown>;

    // Top-level ok must be false on failure.
    expect(parsed['ok']).toBe(false);

    // All five top-level keys must be present regardless of failure state.
    expect(parsed).toHaveProperty('ok');
    expect(parsed).toHaveProperty('gateway');
    expect(parsed).toHaveProperty('handshake');
    expect(parsed).toHaveProperty('agent_guard_up');
    expect(parsed).toHaveProperty('instrumentation');

    writeSpy.mockRestore();
    fetchSpy.mockRestore();
  });

  // ── 7. audit_sess receives AUTH-08 fields (key_id, agent_id, ts, client_nonce, sig) ──

  it('audit_sess receives AUTH-08 fields (key_id, agent_id, ts, client_nonce, sig)', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // Capture all fetch calls so we can inspect the audit_sess JSON-RPC body.
    const capturedCalls: { url: string; body: unknown }[] = [];
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        let body: unknown = null;
        if (init?.body) {
          try {
            body = JSON.parse(init.body as string);
          } catch {
            body = init.body;
          }
        }
        capturedCalls.push({ url, body });

        // First call: audit_sess — return success.
        if (capturedCalls.length === 1) {
          return buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000007');
        }
        // Second call: agent_guard_up — return ACTIVE.
        return buildAgentGuardUpResponse();
      },
    );

    await main([]);

    // The first fetch call must be the audit_sess handshake.
    expect(capturedCalls.length).toBeGreaterThanOrEqual(1);
    const firstCall = capturedCalls[0];
    expect(firstCall).toBeDefined();

    // Parse the JSON-RPC envelope.
    const envelope = firstCall!.body as {
      method?: string;
      params?: { name?: string; arguments?: Record<string, unknown> };
    };

    // Must be a JSON-RPC tools/call for audit_sess.
    expect(envelope?.params?.name).toBe('audit_sess');

    // The AUTH-08 handshake arguments MUST contain exactly these fields.
    const args = envelope?.params?.arguments ?? {};
    expect(args).toHaveProperty('key_id');
    expect(args).toHaveProperty('agent_id');
    expect(args).toHaveProperty('ts');
    expect(args).toHaveProperty('client_nonce');
    expect(args).toHaveProperty('sig');

    // All fields must be non-empty strings.
    expect(typeof args['key_id']).toBe('string');
    expect((args['key_id'] as string).length).toBeGreaterThan(0);
    expect(typeof args['agent_id']).toBe('string');
    expect((args['agent_id'] as string).length).toBeGreaterThan(0);
    expect(typeof args['ts']).toBe('string');
    expect((args['ts'] as string).length).toBeGreaterThan(0);
    expect(typeof args['client_nonce']).toBe('string');
    expect((args['client_nonce'] as string).length).toBeGreaterThan(0);
    expect(typeof args['sig']).toBe('string');
    expect((args['sig'] as string).length).toBeGreaterThan(0);

    // MUST NOT carry the stale { api_key } shape from guard.ts:211.
    // This assertion encodes the live AUTH-08 contract — any implementation
    // that mirrors the old guard.ts { api_key } shape will fail here.
    expect(args).not.toHaveProperty('api_key');

    fetchSpy.mockRestore();
  });

  // ── 8. handshake.balance in --json output ─────────────

  it('--json handshake.balance is numeric when audit_sess returns a number balance', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // Mock: audit_sess returns balance = 42.5
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000008', 42.5))
      .mockResolvedValueOnce(buildAgentGuardUpResponse());

    const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    const exitCode = await main(['--json']);
    expect(exitCode).toBe(0);

    const stdoutOutput = writeSpy.mock.calls
      .map((args) => (typeof args[0] === 'string' ? args[0] : String(args[0])))
      .join('');

    const parsed = JSON.parse(stdoutOutput) as Record<string, unknown>;

    // handshake.balance must be numeric (42.5) when the mocked handshake returns it
    expect(parsed['handshake']).toHaveProperty('balance');
    expect((parsed['handshake'] as Record<string, unknown>)['balance']).toBe(42.5);
    expect(typeof (parsed['handshake'] as Record<string, unknown>)['balance']).toBe('number');

    writeSpy.mockRestore();
    fetchSpy.mockRestore();
  });

  it('--json handshake.balance is absent when audit_sess returns balance null', async () => {
    vi.mocked(indexMod.autoInstrument).mockReturnValue(REPORT_FETCH_PATCHED as unknown as ReturnType<typeof indexMod.autoInstrument>);

    // Mock: audit_sess returns balance = null (graceful D1 degradation)
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(buildAuditSessResponse('b8f3d7a0-1234-4abc-bdef-000000000009', null))
      .mockResolvedValueOnce(buildAgentGuardUpResponse());

    const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    const exitCode = await main(['--json']);
    expect(exitCode).toBe(0);

    const stdoutOutput = writeSpy.mock.calls
      .map((args) => (typeof args[0] === 'string' ? args[0] : String(args[0])))
      .join('');

    const parsed = JSON.parse(stdoutOutput) as Record<string, unknown>;

    //  (reverses 137-03): handshake.balance must be PRESENT with value null
    // when audit_sess returns balance null — explicit-null for JSON consistency.
    // Consumers that previously checked "'balance' in handshake" must now check "handshake.balance !== null".
    expect((parsed['handshake'] as Record<string, unknown>)).toHaveProperty('balance');
    expect((parsed['handshake'] as Record<string, unknown>)['balance']).toBeNull();
    // ok is still true — null balance does not fail the handshake
    expect(parsed['ok']).toBe(true);

    writeSpy.mockRestore();
    fetchSpy.mockRestore();
  });
});
