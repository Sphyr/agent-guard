// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-downstream.test.ts
//
// Unit tests for guard-downstream.ts — pure state machine helpers.
// Tests are kept free of McpServer, process, and child_process imports.
// Covers: namespacedToolName, backoffMs, isCircuitOpen,
// forwardWithTimeout, and createDownstreamPool factory purity.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  namespacedToolName,
  backoffMs,
  isCircuitOpen,
  forwardWithTimeout,
  createDownstreamPool,
  type DownstreamSlot,
} from '../guard-downstream.js';

// ─── Group A: namespacedToolName (truncation) ────────────────────────────

describe('namespacedToolName', () => {
  // truncate to 28 chars + '__' + 4-char hex hash when full name > 64

  it('A1: returns srv__tool when combined length <= 64 (pass-through)', async () => {
    const result = await namespacedToolName('srv', 'tool');
    expect(result).toBe('srv__tool');
  });

  it('A2: returns string of length <= 64 with truncation pattern when combined length > 64', async () => {
    // 'a'.repeat(50) + '__' + 'b'.repeat(20) = 72 chars — exceeds 64
    const result = await namespacedToolName('a'.repeat(50), 'b'.repeat(20));
    expect(result.length).toBeLessThanOrEqual(64);
    expect(result).toMatch(/^.{28}__[0-9a-f]{4}$/);
  });

  it('A3: deterministic — same long inputs always produce identical strings', async () => {
    const serverName = 'a'.repeat(50);
    const toolName = 'b'.repeat(20);
    const result1 = await namespacedToolName(serverName, toolName);
    const result2 = await namespacedToolName(serverName, toolName);
    expect(result1).toBe(result2);
  });

  it('A4: distinct long inputs produce distinct truncated strings (hash distinguishes them)', async () => {
    // Both are > 64 chars combined but with different content
    const result1 = await namespacedToolName('a'.repeat(50), 'b'.repeat(20));
    const result2 = await namespacedToolName('c'.repeat(50), 'd'.repeat(20));
    expect(result1).not.toBe(result2);
  });

  it('A5: combined length of exactly 64 passes through unchanged', async () => {
    // 'server'.length = 6, '__' = 2, so tool must be 56 chars → total = 64
    const serverName = 'server';
    const toolName = 't'.repeat(56);
    const full = `${serverName}__${toolName}`;
    expect(full.length).toBe(64);
    const result = await namespacedToolName(serverName, toolName);
    expect(result).toBe(full);
  });

  it('A6: tool name containing double-underscore produces server__foo__bar shape', async () => {
    // If the downstream tool is already named 'foo__bar' and the server is 'server',
    // the namespaced result is 'server__foo__bar' (the '__' in the tool name is preserved).
    // Combined length = 6 + 2 + 7 = 15 ≤ 64 — no truncation, pure pass-through.
    const result = await namespacedToolName('server', 'foo__bar');
    expect(result).toBe('server__foo__bar');
  });
});

// ─── Group B: backoffMs (exponential backoff formula) ───────────────────

describe('backoffMs', () => {
  // formula Math.min(1000 * 2 ** failureCount, 30_000)

  it('B1: backoffMs(0) === 1000', () => {
    expect(backoffMs(0)).toBe(1000);
  });

  it('B2: backoffMs(1) === 2000', () => {
    expect(backoffMs(1)).toBe(2000);
  });

  it('B3: backoffMs(2) === 4000', () => {
    expect(backoffMs(2)).toBe(4000);
  });

  it('B4: backoffMs(3) === 8000', () => {
    expect(backoffMs(3)).toBe(8000);
  });

  it('B5: backoffMs(4) === 16000', () => {
    expect(backoffMs(4)).toBe(16000);
  });

  it('B6: backoffMs(5) === 30000 (capped — 32000 would exceed 30_000)', () => {
    expect(backoffMs(5)).toBe(30000);
  });

  it('B7: backoffMs(10) === 30000 (still capped)', () => {
    expect(backoffMs(10)).toBe(30000);
  });
});

// ─── Group C: isCircuitOpen (sliding-window circuit breaker) ─────────────

describe('isCircuitOpen', () => {
  // circuit opens after >= 3 failure timestamps within the last 60_000 ms

  function makeSlot(failureTimes: number[]): DownstreamSlot {
    return {
      config: { name: 'test', command: 'true', args: [] },
      state: 'connecting',
      client: null,
      transport: null,
      failureTimes: [...failureTimes],
      lastPid: null,
      pendingTools: [],
    };
  }

  it('C1: slot with 0 failures returns false', () => {
    const slot = makeSlot([]);
    expect(isCircuitOpen(slot)).toBe(false);
  });

  it('C2: slot with 2 failures inside 60_000 ms returns false', () => {
    const now = Date.now();
    const slot = makeSlot([now - 1000, now - 2000]);
    expect(isCircuitOpen(slot)).toBe(false);
  });

  it('C3: slot with 3 failures inside 60_000 ms returns true', () => {
    const now = Date.now();
    const slot = makeSlot([now - 1000, now - 2000, now - 3000]);
    expect(isCircuitOpen(slot)).toBe(true);
  });

  it('C4: slot with 3 failures where one is older than 60_000 ms returns false', () => {
    const now = Date.now();
    const slot = makeSlot([now - 1000, now - 2000, now - 61000]);
    expect(isCircuitOpen(slot)).toBe(false);
  });

  it('C5: after isCircuitOpen call, stale entries are pruned from slot.failureTimes', () => {
    const now = Date.now();
    const staleTime = now - 61000;
    const slot = makeSlot([now - 1000, now - 2000, staleTime]);
    isCircuitOpen(slot);
    // The stale entry (61s ago) must be removed
    expect(slot.failureTimes).not.toContain(staleTime);
    // The recent entries must remain
    expect(slot.failureTimes.length).toBe(2);
  });

  it('C6: failure at exactly now - CIRCUIT_WINDOW_MS is pruned — circuit NOT open with 2 others', () => {
    // windowStart = now - 60_000. The filter is t > windowStart (strict greater-than).
    // A failure at exactly now - 60_000 satisfies t === windowStart, so it is pruned.
    // With only the 2 remaining recent failures (< threshold of 3), the circuit stays closed.
    const now = Date.now();
    const exactBoundary = now - 60_000;
    const slot = makeSlot([now - 1000, now - 2000, exactBoundary]);
    expect(isCircuitOpen(slot)).toBe(false);
    // The boundary-timestamp entry must have been pruned
    expect(slot.failureTimes).not.toContain(exactBoundary);
    expect(slot.failureTimes.length).toBe(2);
  });
});

// ─── Group D: forwardWithTimeout (TOOL-04 timeout protection) ──────────

describe('forwardWithTimeout', () => {
  // Promise.race([forwardCall, timeoutPromise]) with DOWNSTREAM_TIMEOUT error

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('D1: resolves with inner result when call completes before timeout', async () => {
    const call = () => Promise.resolve({ content: [{ type: 'text', text: 'ok' }] });
    const result = await forwardWithTimeout(call, 30000);
    expect(result).toEqual({ content: [{ type: 'text', text: 'ok' }] });
  });

  it('D2: rejects with Error containing DOWNSTREAM_TIMEOUT when inner call hangs', async () => {
    // Inner call never resolves
    const call = () => new Promise<never>(() => undefined);
    const promise = forwardWithTimeout(call, 30000);
    // Attach rejection handler BEFORE advancing timers so the rejection is handled
    // synchronously when the fake timer fires during advanceTimersByTimeAsync.
    const rejection = expect(promise).rejects.toThrow('DOWNSTREAM_TIMEOUT');
    await vi.advanceTimersByTimeAsync(30000);
    await rejection;
  });

  it('D3: timeout is deterministic via fake timers — completes without real wait', async () => {
    const timeoutMs = 5000;
    const call = () => new Promise<never>(() => undefined);
    const promise = forwardWithTimeout(call, timeoutMs);
    // Attach rejection handler BEFORE advancing timers (same pattern as D2)
    const rejection = expect(promise).rejects.toThrow('DOWNSTREAM_TIMEOUT');
    await vi.advanceTimersByTimeAsync(timeoutMs);
    await rejection;
  });
});

// ─── Group E: createDownstreamPool factory purity ─────────────────────

describe('createDownstreamPool', () => {
  // pure module — createDownstreamPool must NOT spawn at factory call time

  it('E1: createDownstreamPool([]) returns slots=[] and shutdown function without spawning', () => {
    const pool = createDownstreamPool([]);
    expect(pool.slots).toEqual([]);
    expect(typeof pool.shutdown).toBe('function');
  });

  it('E2: single config returns slot with initial state, null client/transport/lastPid — no process spawned', () => {
    const config = { name: 'a', command: 'true', args: [] };
    const pool = createDownstreamPool([config]);
    expect(pool.slots).toHaveLength(1);
    const slot = pool.slots[0]!;
    expect(slot.state).toBe('connecting');
    expect(slot.client).toBeNull();
    expect(slot.transport).toBeNull();
    expect(slot.lastPid).toBeNull();
  });

  it('E3: slot.config strictly equals the input config object reference', () => {
    const config = { name: 'a', command: 'true', args: [] };
    const pool = createDownstreamPool([config]);
    expect(pool.slots[0]!.config).toBe(config);
  });
});
