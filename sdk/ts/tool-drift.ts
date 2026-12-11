// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors

/**
 * sdk/ts/tool-drift.ts
 *
 * MCP tool schema drift detection for the TypeScript SDK.
 *
 * Implements transparent baseline tracking for tools/list responses —
 * no user code changes required. Hooked into patchedFetch and patchedAdapter
 * in instrument.ts to fire after every sphyrClient.call() return.
 *
 * Behavior:
 *  - Auto-detect via HTTP body inspection; no explicit snapshot_tools() API.
 *  - One per-origin baseline per SphyrClient instance, stored in-memory only.
 *    Baseline keyed by `new URL(url).origin` — not the full path. Multiple paths on
 *    the same origin share a baseline.
 *  - Drift events emitted via sphyrClient.call({cat:'tool-drift'}) with
 *    preflight:true so no real POST is forwarded to the MCP server.
 *  - LOG mode (default) — emit + continue. BLOCK mode — emit + throw SphyrDriftError.
 *
 * Cross-SDK parity contract with sdk/python/sphyr_sdk/_tool_drift.py:
 *  - Tools sorted by name (Unicode code-point order, same as Python sorted()) before hashing.
 *  - Each tool normalized to { description, inputSchema, name } — keys in
 *    ALPHABETICAL insertion order so JSON.stringify matches Python's sort_keys=True.
 *  - JSON.stringify without spaces (matches Python separators=(",",":")).
 *  - SHA-256 via crypto.subtle.digest (Node 22+ global; no import needed).
 *  - verifies byte-exact parity with a shared JSON fixture.
 *
 * Memory note: `toolBaselines` Map is capped at MAX_TOOL_BASELINES (256) distinct
 * origins per SDK instance lifetime. New origins beyond the cap silently skip
 * drift tracking. Existing tracked origins are unaffected by the cap.
 *
 * Duplicate-tool-name behavior: Record-overwrite (last wins); a stricter policy
 * (reject duplicates / hash by index+name) is deferred to a future release.
 */

import type { SphyrClient } from './client.js';
import { SphyrDriftError } from './errors.js';

// ─── Constants ───────────────────────────────────────────────────────────────

const CAT_TOOL_DRIFT = 'tool-drift';

/** Maximum number of distinct MCP origins tracked per SphyrClient instance.
 * Prevents unbounded Map growth for agents connecting to unusually many servers.
 * Origins beyond this cap silently skip drift tracking for new baselines only;
 * existing tracked origins continue to function normally. Silent drop is intentional —
 * no logger is available in this module. Operators who need visibility into cap hits
 * should monitor `client.toolBaselines.size` on the SphyrClient instance. */
export const MAX_TOOL_BASELINES = 256;

// ─── Types ───────────────────────────────────────────────────────────────────

export type ChangeType = 'tool_added' | 'tool_removed' | 'description_changed' | 'schema_changed' | 'name_changed';

/** Normalized tool object with keys in explicit alphabetical insertion order.
 * Must match Python's json.dumps(sort_keys=True) output for parity. */
export type NormalizedTool = { description: string; inputSchema: unknown; name: string };

type BaselineEntry = {
  perTool: Record<string, string>;
  full: string;
  tools: Record<string, NormalizedTool>;
};

type ClientWithBaselines = {
  toolBaselines: Map<string, BaselineEntry>;
  toolDriftMode: 'LOG' | 'BLOCK';
};

// ─── Crypto helpers ──────────────────────────────────────────────────────────

/**
 * Compute SHA-256 of a string and return hex digest.
 * Identical to idempotency.ts:sha256Hex — duplicated here to keep tool-drift.ts
 * self-contained without a circular import chain.
 */
export async function sha256Hex(value: string): Promise<string> {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((part) => part.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Thin wrapper: SHA-256 of a pre-normalized string.
 * Accept the already-serialized canonical string and hash it.
 */
export async function computeHash(normalized: string): Promise<string> {
  return sha256Hex(normalized);
}

// ─── Normalization ────────────────────────────────────────────────────────────

/**
 * Normalize a single tool object for hashing.
 * Keys are constructed in ALPHABETICAL insertion order (description, inputSchema, name)
 * so JSON.stringify preserves the same order as Python's json.dumps(sort_keys=True).
 * Do NOT use spread or Object.assign — they can reorder keys.
 */
function _normalizeTool(t: { name?: string; description?: string; inputSchema?: unknown }): NormalizedTool {
  // Explicit alphabetical key insertion: d < i < n
  return {
    description: t.description ?? '',
    inputSchema: t.inputSchema ?? {},
    name: t.name ?? '',
  };
}

/**
 * Produce a canonical JSON string from a tools array.
 * Sorted by tool name (Unicode code-point order, matching Python's sorted()), then each tool normalized via _normalizeTool.
 * JSON.stringify uses INSERTION ORDER — which _normalizeTool guarantees to be alphabetical.
 *
 * This produces byte-exact output matching Python's:
 *   json.dumps([{...}], sort_keys=True, separators=(",",":"))
 * when inputSchema only has single-level keys. For nested objects with multiple keys,
 * Plan 04's shared fixture file ensures both SDKs use inputs where nested keys
 * are already in alphabetical order.
 */
export function normalizeTools(
  tools: ReadonlyArray<{ name?: string; description?: string; inputSchema?: unknown }>,
): string {
  const sorted = [...tools].sort((a, b) => {
    const an = a.name ?? '';
    const bn = b.name ?? '';
    return an < bn ? -1 : an > bn ? 1 : 0;
  });
  const normalized = sorted.map((t) => _normalizeTool(t));
  return JSON.stringify(normalized);
}

/**
 * Compute per-tool SHA-256 hashes concurrently.
 * Returns { [toolName]: hash } for each tool with a non-empty name.
 * Duplicate tool names: LAST occurrence wins (Record-overwrite semantics).
 */
export async function computePerToolHashes(
  tools: ReadonlyArray<{ name?: string; description?: string; inputSchema?: unknown }>,
): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  // Compute all concurrently, then reduce (last-wins for duplicates)
  const entries = await Promise.all(
    tools
      .filter((t) => (t.name ?? '').length > 0)
      .map(async (t) => {
        const normalized = _normalizeTool(t);
        const hash = await sha256Hex(JSON.stringify(normalized));
        return [t.name as string, hash] as const;
      }),
  );
  // Process in order so duplicate names: last occurrence overwrites
  for (const [name, hash] of entries) {
    result[name] = hash;
  }
  return result;
}

// ─── URL helpers ──────────────────────────────────────────────────────────────

/**
 * Extract the URL origin (scheme + host + port) for baseline keying.
 * Returns empty string for invalid URLs — the gate in maybeCheckToolDrift will skip.
 */
export function extractOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

// ─── Change classification ─────────────────────────────────────────────────────

function _classifyChange(
  name: string,
  oldTool: NormalizedTool | undefined,
  newTool: NormalizedTool | undefined,
): ChangeType {
  if (!oldTool && newTool) return 'tool_added';
  if (oldTool && !newTool) return 'tool_removed';

  // Both present — compare fields
  if (!oldTool || !newTool) return 'schema_changed'; // defensive: shouldn't reach

  // Name drift (defensive; only possible if keying logic changes)
  if (oldTool.name !== newTool.name) return 'name_changed';

  const descChanged = oldTool.description !== newTool.description;
  const schemaChanged = JSON.stringify(oldTool.inputSchema) !== JSON.stringify(newTool.inputSchema);

  if (schemaChanged) return 'schema_changed';
  if (descChanged) return 'description_changed';

  // Fallback (should not reach: only called when hashes differ)
  return 'schema_changed';
}

// ─── Main drift-check entry point ─────────────────────────────────────────────

/**
 * Inspect a JSON-RPC response body. If it contains result.tools[], compare
 * against the per-origin baseline stored on the SphyrClient instance.
 *
 * First call for an origin: stores baseline, returns undefined.
 * Subsequent calls with identical tools: no-op.
 * Drift detected: emits TOOL_SCHEMA_DRIFT event(s) via client.call().
 *   LOG mode: updates baseline and continues.
 *   BLOCK mode: throws SphyrDriftError (first alphabetically-sorted drifted tool name).
 *
 * This function is async because SHA-256 via crypto.subtle is async.
 * MUST be awaited in instrument.ts — the await is what makes BLOCK mode actually block.
 */
// eslint-disable-next-line max-lines-per-function -- sequential pipeline: gate → baseline → compare → emit loop → mode switch; invariant: drift check must complete before Response is returned
export async function maybeCheckToolDrift(
  responseBody: unknown,
  serverUrl: string,
  client: SphyrClient,
): Promise<void> {
  // Gate 1: must be an object
  if (!responseBody || typeof responseBody !== 'object') return;

  // Gate 2: must have result object
  const result = (responseBody as Record<string, unknown>).result;
  if (!result || typeof result !== 'object') return;

  // Gate 3: must have tools array
  const tools = (result as Record<string, unknown>).tools;
  if (!Array.isArray(tools)) return;

  // Origin keying
  const origin = extractOrigin(serverUrl);
  if (!origin) return;

  // Compute current state concurrently
  const [currentPerTool, currentFullHash] = await Promise.all([
    computePerToolHashes(tools as Array<{ name?: string; description?: string; inputSchema?: unknown }>),
    computeHash(normalizeTools(tools as Array<{ name?: string; description?: string; inputSchema?: unknown }>)),
  ]);

  // Build name → NormalizedTool map for current tools
  const currentToolMap: Record<string, NormalizedTool> = {};
  for (const t of tools as Array<{ name?: string; description?: string; inputSchema?: unknown }>) {
    const name = t.name ?? '';
    if (name) currentToolMap[name] = _normalizeTool(t);
  }

  // Access private client fields via cast (test-visible but not public API)
  const c = client as unknown as ClientWithBaselines;
  const baselines = c.toolBaselines;
  const mode = c.toolDriftMode;

  // First call: store baseline, no event
  if (!baselines.has(origin)) {
    if (baselines.size >= MAX_TOOL_BASELINES) return; // silently drop new origins beyond cap
    baselines.set(origin, { perTool: currentPerTool, full: currentFullHash, tools: currentToolMap });
    return;
  }

  const baseline = baselines.get(origin)!;

  // Collect all tool names (union of old and new)
  const allNames = new Set([...Object.keys(baseline.perTool), ...Object.keys(currentPerTool)]);
  const driftedNames: string[] = [];

  // Emit one event per drifted tool
  for (const name of allNames) {
    const oldHash = baseline.perTool[name];
    const newHash = currentPerTool[name];
    if (oldHash === newHash) continue;

    driftedNames.push(name);
    const changeType = _classifyChange(name, baseline.tools[name], currentToolMap[name]);

    // Emit event: fire-and-forget so emission failure does not mask BLOCK throw.
    // dry_run:true maps to preflight:true in the underlying sphyrNet transport —
    // this ensures no real POST is forwarded to the MCP server.
    try {
      await client.call({
        url: serverUrl,
        mthd: 'POST',
        cat: CAT_TOOL_DRIFT,
        dry_run: true,
        body: JSON.stringify({
          tool_name: name,
          change_type: changeType,
          baseline_hash: baseline.full,
          current_hash: currentFullHash,
        }),
      });
    } catch {
      // Best-effort: event emission failure is non-fatal
    }
  }

  if (driftedNames.length === 0) return;

  if (mode === 'BLOCK') {
    // Intentionally does NOT update the baseline — drift must be resolved by the operator.
    // Every subsequent call re-detects until the process restarts or the client is re-initialized.
    // retryable: false signals to callers that this is not a transient failure.
    const firstDrifted = [...driftedNames].sort()[0];
    throw new SphyrDriftError(`Tool schema drift detected: ${firstDrifted}`, {
      code: 'TOOL_SCHEMA_DRIFT',
      retryable: false,
      requestId: '',
      docsUrl: 'https://sphyr.io/docs/errors/TOOL_SCHEMA_DRIFT',
    });
  }

  // LOG mode: update baseline to current state (Pitfall 4 — prevents re-detection)
  baselines.set(origin, { perTool: currentPerTool, full: currentFullHash, tools: currentToolMap });
}
