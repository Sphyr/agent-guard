// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/tests/parse-tool-result.test.ts
 *
 * Unit coverage for the parseToolResult() function (C-08 fix).
 *
 * parseToolResult() is a module-private helper; it is exercised here via
 * agentGuardUp(), which is the thinnest public method that calls it
 * (single _callTool call → parseToolResult → return value).
 *
 * Three cases (Python parity: sdk/python/tests/test_proxy.py:632-642):
 *   1. Empty content → SphyrError with code EMPTY_RESULT
 *   2. Invalid JSON text → SphyrError with code MALFORMED_RESPONSE,
 *      with parseErr context preserved (C-08 fix)
 *   3. Valid JSON → round-trips the parsed value
 */

import { describe, it, expect, vi } from 'vitest';
import { AgentGuardClient, SphyrError } from '../../agent_guard_utils.js';

function makeClient() {
  const client = new AgentGuardClient({
    apiKey: 'ak_test',
    hmacSecret: 'test-secret',
    mcpUrl: 'http://localhost',
  });
  // Bypass real session refresh
  client.getSession = vi.fn().mockResolvedValue('sess_test');
  return client;
}

describe('parseToolResult — EMPTY_RESULT', () => {
  it('throws SphyrError(EMPTY_RESULT) when content array is empty', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({ content: [] });

    await expect(client.agentGuardUp()).rejects.toSatisfy((err: unknown) => {
      return err instanceof SphyrError && err.code === 'EMPTY_RESULT';
    });
  });

  it('throws SphyrError(EMPTY_RESULT) when content[0].text is missing', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({ content: [{ type: 'text' }] });

    await expect(client.agentGuardUp()).rejects.toSatisfy((err: unknown) => {
      return err instanceof SphyrError && err.code === 'EMPTY_RESULT';
    });
  });

  it('throws SphyrError(EMPTY_RESULT) and retryable is false', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({ content: [] });

    let caught: unknown;
    try {
      await client.agentGuardUp();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SphyrError);
    expect((caught as SphyrError).retryable).toBe(false);
  });

  it('content array with null element → EMPTY_RESULT (not a crash)', async () => {
    // Python parity regression: content: [None] was a latent crash vector in
    // the Python suite. Verify the JS path handles null elements gracefully.
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({ content: [null] });

    let caught: unknown;
    try {
      await client.agentGuardUp();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SphyrError);
    expect((caught as SphyrError).code).toBe('EMPTY_RESULT');
    expect((caught as SphyrError).retryable).toBe(false);
  });
});

describe('parseToolResult — MALFORMED_RESPONSE (C-08 fix)', () => {
  it('throws SphyrError(MALFORMED_RESPONSE) on invalid JSON text', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: 'not-json{' }],
    });

    await expect(client.agentGuardUp()).rejects.toSatisfy((err: unknown) => {
      return err instanceof SphyrError && err.code === 'MALFORMED_RESPONSE';
    });
  });

  it('preserves parseErr context (C-08): error options include non-empty parseErr string', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: '{"key": "missing_close"' }],
    });

    let caught: unknown;
    try {
      await client.agentGuardUp();
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(SphyrError);
    const err = caught as SphyrError;
    // C-08: parseErr is now a typed readonly property on SphyrError, populated
    // from SphyrErrorOptions.parseErr in the constructor.
    expect(typeof err.parseErr).toBe('string');
    expect((err.parseErr as string).length).toBeGreaterThan(0);
  });

  it('MALFORMED_RESPONSE is not retryable', async () => {
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: 'definitely not json' }],
    });

    let caught: unknown;
    try {
      await client.agentGuardUp();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SphyrError);
    expect((caught as SphyrError).retryable).toBe(false);
  });
});

describe('parseToolResult — valid JSON round-trip', () => {
  it('returns parsed JSON value when text is valid JSON', async () => {
    const payload = { status: 'ok', version: '1.0.0', message: 'Shield is up' };
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: JSON.stringify(payload) }],
    });

    const result = await client.agentGuardUp();

    expect(result).toEqual(payload);
  });

  it('returns nested JSON correctly (deep round-trip)', async () => {
    const payload = { nested: { a: 1, b: [2, 3] }, flag: true };
    const client = makeClient();
    client._callTool = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: JSON.stringify(payload) }],
    });

    const result = await client.agentGuardUp();
    expect(result).toEqual(payload);
  });
});
