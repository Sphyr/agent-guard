// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-downstream.ts
//
// Pure DownstreamSlot state machine + pool factory for sphyr-guard.
// Side-effect-free at module scope: no env reads, no exit calls,
// no spawning at import time. Safe to import in unit tests without any env setup.
//
// Exported surface:
//   type SlotState
//   interface DownstreamSlot
//   interface DownstreamPool
//   function backoffMs(failureCount: number): number
//   function isCircuitOpen(slot: DownstreamSlot): boolean
//   async function namespacedToolName(serverName: string, toolName: string): Promise<string>
//   async function forwardWithTimeout<T>(call: () => Promise<T>, timeoutMs: number): Promise<T>
//   function createDownstreamPool(configs: DownstreamServerConfig[]): DownstreamPool
//   async function connectSlot(slot: DownstreamSlot, timeoutMs: number): Promise<void>
//   async function reconnectSlot(slot: DownstreamSlot, onReconnected: () => void): Promise<void>

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { type DownstreamServerConfig } from './guard-config.js';
import { sha256Hex } from './guard-crypto.js';

// ─── Types ────────────────────────────────────────────────────────────────────

// four possible slot states driven by circuit-breaker and reconnect logic
export type SlotState = 'connecting' | 'connected' | 'reconnecting' | 'circuit_open';

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- AnyRecord matches guard.ts line 221 pattern
type AnyRecord = Record<string, any>;

// DownstreamSlot is the core mutable state unit; no spawning in the type itself
export interface DownstreamSlot {
  config: DownstreamServerConfig;
  state: SlotState;
  client: Client | null;
  transport: StdioClientTransport | null;
  failureTimes: number[]; // sliding-window failure timestamps
  lastPid: number | null; // PID of the current child process (via StdioClientTransport)
  pendingTools: Array<{
    // populated by connectSlot after listTools() succeeds
    name: string;
    description?: string;
    inputSchema: AnyRecord;
  }>;
}

export interface DownstreamPool {
  slots: DownstreamSlot[];
  shutdown(): Promise<void>;
}

// ─── Constants ──────────────────────────────────────

const MAX_TOOL_NAME_LENGTH = 64; // maximum total namespaced name length
const TRUNCATED_PREFIX_LENGTH = 28; // prefix chars before hash suffix
const CIRCUIT_FAILURE_THRESHOLD = 3; // failures that open the circuit
const CIRCUIT_WINDOW_MS = 60_000; // sliding window duration
const BACKOFF_BASE_MS = 1_000; // base delay in milliseconds
const BACKOFF_CAP_MS = 30_000; // cap delay at 30 seconds

// ─── Backoff helper ────────────────────────────────────────────────────

/**
 * Compute exponential backoff delay for reconnect attempts.
 * Formula: Math.min(1000 * 2 ** failureCount, 30_000) —.
 * Returns 1s at failure 0, doubling up to a 30s cap.
 */
export function backoffMs(failureCount: number): number {
  return Math.min(BACKOFF_BASE_MS * 2 ** failureCount, BACKOFF_CAP_MS);
}

// ─── Circuit breaker predicate ─────────────────────────────────────────

/**
 * Determine if the downstream circuit is open (too many recent failures).
 * Prunes stale entries from slot.failureTimes as a side effect — tests C4+C5
 * verify both the boolean return AND the pruning.
 *
 * Circuit opens when >= CIRCUIT_FAILURE_THRESHOLD (3) failures exist within
 * the last CIRCUIT_WINDOW_MS (60_000 ms) —.
 */
export function isCircuitOpen(slot: DownstreamSlot): boolean {
  const now = Date.now();
  const windowStart = now - CIRCUIT_WINDOW_MS;

  // Prune stale entries in-place (sliding window contract)
  // safe: filter produces a fresh array; no noUncheckedIndexedAccess issue here
  slot.failureTimes = slot.failureTimes.filter((t) => t > windowStart);

  return slot.failureTimes.length >= CIRCUIT_FAILURE_THRESHOLD;
}

// ─── Tool name truncation ──────────────────────────────────────────────

/**
 * Produce a namespaced tool name of the form '{serverName}__{toolName}'.
 * If the combined length exceeds MAX_TOOL_NAME_LENGTH (64), truncate to
 * TRUNCATED_PREFIX_LENGTH (28) chars of the full name + '__' + 4-char hex
 * hash suffix derived from sha256Hex of the full un-truncated name —.
 *
 * Guarantees:
 *   - result.length <= 64 always
 *   - deterministic: same inputs → same output
 *   - distinct inputs are extremely unlikely to collide (65536 bucket space)
 */
export async function namespacedToolName(serverName: string, toolName: string): Promise<string> {
  const full = `${serverName}__${toolName}`;

  if (full.length <= MAX_TOOL_NAME_LENGTH) {
    return full;
  }

  // hash the FULL un-truncated name, not the prefix
  const hash = await sha256Hex(full);
  const suffix = hash.slice(0, 4); // 4 hex chars = 16-bit collision space
  const prefix = full.slice(0, TRUNCATED_PREFIX_LENGTH);
  return `${prefix}__${suffix}`;
}

// ─── In-flight timeout ───────────────────────────────────────

/**
 * Race the provided async call against a timeout.
 * Rejects with Error('DOWNSTREAM_TIMEOUT') if the call does not resolve
 * within timeoutMs —.
 *
 * Pitfall 6: the race loser may still resolve later; memory cost
 * is bounded by DEFAULT_TIMEOUT_MS and outstanding-call count. No AbortController
 * needed for this phase — matches existing guard.ts AbortSignal.timeout pattern.
 */
export async function forwardWithTimeout<T>(call: () => Promise<T>, timeoutMs: number): Promise<T> {
  // Promise.race against a timeout sentinel; rejects 'DOWNSTREAM_TIMEOUT' if timeout wins.
  // The race loser (inner call) may still resolve later — memory cost is bounded
  // by outstanding-call count and DEFAULT_TIMEOUT_MS. No AbortController required for this phase.
  // timerId is cleared in the finally block so the timer does not keep a libuv handle
  // alive (and a GC reference) for the full timeoutMs when the call resolves early.
  let timerId: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timerId = setTimeout(() => {
      reject(new Error('DOWNSTREAM_TIMEOUT'));
    }, timeoutMs);
  });

  try {
    return await Promise.race([call(), timeoutPromise]);
  } finally {
    clearTimeout(timerId);
  }
}

// ─── Pool factory ──────────────────────────────────────────────────────

/**
 * Create a DownstreamPool from an array of server configs.
 * Pure factory — does NOT spawn any child processes.
 * Spawning happens only when connectSlot() is invoked.
 *
 * Each slot starts with:
 *   state: 'connecting', client: null, transport: null,
 *   failureTimes: [], lastPid: null, pendingTools: []
 */
export function createDownstreamPool(configs: DownstreamServerConfig[]): DownstreamPool {
  const slots: DownstreamSlot[] = configs.map((config) => ({
    config, // alias reference — no copy needed; strict equality preserved
    state: 'connecting' as SlotState,
    client: null,
    transport: null,
    failureTimes: [],
    lastPid: null,
    pendingTools: [],
  }));

  return {
    slots,
    // Best-effort cleanup: walk slots and close any live clients.
    // Full SIGTERM/SIGKILL lifecycle is wired in guard.ts signal handlers.
    async shutdown(): Promise<void> {
      await Promise.allSettled(
        slots.map(async (slot) => {
          if (slot.client !== null) {
            try {
              await slot.client.close();
            } catch {
              // absorb — best-effort cleanup; errors must not crash shutdown
            }
          }
        }),
      );
    },
  };
}

// ─── Connect timeout constant ─────────────────────────────────────────

// Per-server startup timeout. A startup timeout counts as strike 1 in the
// circuit counter and enters the reconnect loop (not immediate circuit-open).
// Ownership note: failure-time push is the CALLER's responsibility. connectSlot
// does NOT push to slot.failureTimes — the caller (reconnectSlot or the startup
// gate catch in guard.ts) is responsible for recording the timestamp. This prevents
// double-counting: connectSlot's catch → rethrows; caller catches → pushes.
const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;

// ─── Slot connect/reconnect ─────────────────────────────────────

/**
 * Connect a slot to its downstream MCP server.
 * Creates a new Client + StdioClientTransport and calls client.connect().
 * On success: sets slot.state = 'connected', populates slot.pendingTools,
 * records slot.lastPid from transport.pid.
 *
 * try/finally cleanup on ALL failure paths — no subprocess leaks.
 * Failure-time push ownership: caller (reconnectSlot or startup-gate in guard.ts).
 */
// eslint-disable-next-line max-lines-per-function -- connectSlot: sequential transport→client→onerror→connect→listTools→state assignment; ordering invariant breaks if split
export async function connectSlot(slot: DownstreamSlot, timeoutMs: number): Promise<void> {
  slot.state = 'connecting';

  // Local variables for try/finally cleanup contract.
  // Assigned back to slot only on the success path — never on failure.
  let transport: StdioClientTransport | null = null;
  let client: Client | null = null;

  try {
    // SDK Client + StdioClientTransport for MCP initialize handshake
    transport = new StdioClientTransport({
      command: slot.config.command,
      args: slot.config.args,
      // Pitfall 1: pass env explicitly — SDK merges over getDefaultEnvironment().
      // undefined falls through to getDefaultEnvironment() when not configured.
      env: slot.config.env,
      // 'inherit' routes downstream diagnostic output
      // to guard's stderr as-is. No [sphyr-guard] prefix — operator sees raw output.
      //  disposition: accepted (see threat model.
      stderr: 'inherit',
    });

    client = new Client({ name: 'sphyr-guard', version: '2.0.0-beta.3' }, { capabilities: {} });

    // Pitfall 4: onerror fires on non-JSON stdout routed by SDK ReadBuffer.
    // LOG ONLY — do NOT trigger reconnect here. PROC-05 satisfied by SDK default behavior.
    client.onerror = (err) => {
      process.stderr.write(`[sphyr-guard] Warning: downstream '${slot.config.name}' onerror: ${String(err)}\n`);
    };

    // onclose wired by caller (guard.ts) after success — gives reconnectSlot its
    // onReconnected closure. See Edit 3d in guard.ts (Task 2 of Plan 02).

    // startup-gate per-server budget — Promise.race against CONNECT_TIMEOUT.
    // If the downstream is slow to start (e.g. model loading), this counts as strike 1.
    // capture timerId so it can be cleared when connect resolves before the deadline,
    // preventing a 30s-lived libuv handle from keeping the process alive after connect.
    let connectTimerId: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        client.connect(transport),
        new Promise<never>((_, reject) => {
          connectTimerId = setTimeout(() => reject(new Error('CONNECT_TIMEOUT')), timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(connectTimerId);
    }

    // record PID for process.on('exit') safety net in guard.ts signal handlers
    slot.lastPid = transport.pid;

    // populate pendingTools after initialize handshake — consumed by guard.ts
    // registration loop (Task 2 of Plan 02).
    const { tools } = await client.listTools();
    slot.pendingTools = tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema as AnyRecord,
    }));

    // Success path: assign locals to slot
    slot.transport = transport;
    slot.client = client;
    slot.state = 'connected';
  } catch (err) {
    // Failure path: set state to reconnecting so the caller's catch can record
    // a failure timestamp and decide whether to retry or circuit-open.
    slot.state = 'reconnecting';
    throw err; // re-throw so caller (Promise.allSettled in startup gate, or reconnectSlot) sees rejection
  } finally {
    // cleanup on every failure path (state !== 'connected' means we failed).
    // The finally block MUST NOT clear slot.client/slot.transport on the success path.
    if (slot.state !== 'connected') {
      try {
        // Best-effort close of the LOCAL client variable (slot.client may not be assigned yet).
        // Per Pitfall 5: client.close() for startup-failure cleanup is acceptable here
        // (we are not racing a SIGTERM from guard's signal handlers in this path).
        await client?.close();
      } catch {
        // absorb — subprocess may already be gone or not yet started
      }
      // Do NOT assign slot.client/slot.transport = null here; they remain null from init.
    }
  }
}

/**
 * Reconnect a slot after a failure, respecting the circuit-breaker state.
 * Uses exponential backoff between attempts.
 * Calls onReconnected() after a successful reconnect to trigger tool-list refresh.
 *
 * idempotency guard at function entry prevents overlapping connectSlot
 * calls when multiple onclose events fire in rapid succession from a flapping process.
 */
export async function reconnectSlot(slot: DownstreamSlot, onReconnected: () => void): Promise<void> {
  // idempotency guard — concurrent onclose events or recursive reconnect
  // calls cannot trigger overlapping connectSlot invocations. Only a slot in 'connecting'
  // or 'connected' state may transition into reconnect.
  if (slot.state === 'reconnecting' || slot.state === 'circuit_open') {
    return;
  }

  slot.state = 'reconnecting';

  // clear stale references before reconnect so the slot's null-state is explicit
  // during the reconnect window. The old transport/client belong to the crashed process;
  // nulling them prevents future code from accidentally reading stale state.
  // WR-01 (REVIEW CR): also clear lastPid — during the backoff window shutdownPool could
  // signal a recycled OS process if the stale PID is held while the new child has not
  // yet started. Null here; connectSlot will record the new PID on success.
  slot.transport = null;
  slot.client = null;
  slot.lastPid = null;

  // exponential backoff delay before attempting reconnect
  const delay = backoffMs(slot.failureTimes.length);
  await new Promise<void>((r) => setTimeout(r, delay));

  try {
    // per Pitfall 3: connectSlot creates a NEW Client and NEW StdioClientTransport.
    // The existing slot.client/slot.transport are stale and will be replaced on success.
    // Failure-time push ownership: reconnectSlot is the caller, so we push here on failure.
    await connectSlot(slot, DEFAULT_CONNECT_TIMEOUT_MS);

    // [Rule 1 Bug fix] Re-wire onclose on the NEW slot.client after reconnect.
    // registerDownstreamTools() in guard.ts wires onclose on the INITIAL slot.client
    // only. After reconnect, slot.client is a NEW Client object with no onclose.
    // Without this re-wire, subsequent crashes on the reconnected client have no
    // handler — reconnectSlot never fires again and the circuit never accumulates
    // further failures. Re-wiring here makes reconnect self-healing for circuit
    // counting (each crash after reconnect triggers another reconnectSlot attempt).
    // connectSlot() reassigned slot.client to a new Client, but TS still has the
    // property narrowed to null from the `slot.client = null` reset above — it
    // cannot track the cross-function mutation, and a plain annotation would just
    // re-narrow to null. Cast to re-widen before wiring onclose on the live client.
    const reconnectedClient = slot.client as Client | null;
    if (reconnectedClient !== null) {
      reconnectedClient.onclose = () => {
        void reconnectSlot(slot, onReconnected);
      };
    }

    // Success: call onReconnected so guard.ts invokes server.sendToolListChanged()
    onReconnected();
  } catch {
    // connectSlot's catch sets slot.state = 'reconnecting' and re-throws.
    // We are the caller, so we push the failure timestamp here (ownership: see comment
    // on DEFAULT_CONNECT_TIMEOUT_MS above — connectSlot does NOT push; we do).
    slot.failureTimes.push(Date.now());

    // check circuit breaker after recording the failure
    if (isCircuitOpen(slot)) {
      slot.state = 'circuit_open';
      process.stderr.write(
        `[sphyr-guard] Circuit open for downstream '${slot.config.name}' — 3+ failures in 60s. Restart sphyr-guard to reset.\n`,
      );
      // Do not schedule another reconnect — circuit is permanently open for this session
    } else {
      // Circuit still closed: set state back to 'connecting' so the next onclose event
      // can pass the idempotency guard and trigger another reconnect attempt.
      slot.state = 'connecting';
      // Schedule another reconnect recursively (via void to avoid unhandled rejection)
      void reconnectSlot(slot, onReconnected);
    }
  }
}
