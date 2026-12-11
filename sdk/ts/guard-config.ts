// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/guard-config.ts
//
// Pure config-parsing module for sphyr-guard. Parses the SPHYR_DOWNSTREAM
// environment variable JSON string into typed DownstreamServerConfig objects.
//
// This module is side-effect-free. It only depends on zod.
// Safe to load in unit tests — guard.ts is the only runtime caller.
//
// Exported surface:
//   parseDownstreamConfig(rawJson: string): DownstreamServerConfig[]
//   parseAllowedTools(raw: string | undefined): string[] | undefined   (SPHYR_ALLOWED_TOOLS)
//   type DownstreamServerConfig

import { z } from 'zod';

// ─── Schema ───────────────────────────────────────────────────────────────────

const DownstreamServerConfigSchema = z.object({
  name: z.string().min(1),
  // Blocks path traversal (e.g. ../../etc/evil) and null bytes. StdioClientTransport
  // does not use shell:true so metacharacters in command strings are not exploitable
  // as shell injection, but '..' segments can resolve to unintended binaries depending
  // on the guard process's working directory.
  command: z
    .string()
    .min(1)
    .refine(
      (cmd) => cmd.split(/[/\\]/).every((seg) => seg !== '..') && !cmd.includes('\0'),
      'must not contain path traversal segments (..) or null bytes',
    ),
  args: z.array(z.string()),
  env: z.record(z.string(), z.string()).optional(),
});

const DownstreamServerConfigArraySchema = z.array(DownstreamServerConfigSchema);

const MAX_DOWNSTREAM_SERVERS = 50;

// ─── Types ────────────────────────────────────────────────────────────────────

export type DownstreamServerConfig = z.infer<typeof DownstreamServerConfigSchema>;

// ─── Internal helpers ─────────────────────────────────────────────────────────

/**
 * Format a single zod issue into a field-specific error message.
 * Value-blind: only field names, indices, zod-provided type names, and
 * parsed[idx].name (non-empty string only) appear in output.
 */
function formatZodIssue(issue: z.ZodIssue, parsed: unknown[]): string {
  const idx = issue.path[0] as number;
  const field = issue.path[1] as string | undefined;

  const entry = parsed[idx];
  const nameValue = entry !== null && typeof entry === 'object' ? (entry as Record<string, unknown>).name : undefined;
  const serverName = typeof nameValue === 'string' && nameValue.length > 0 ? nameValue : '(unknown)';

  let reason: string;
  if (issue.code === 'invalid_type') {
    // Determine the "received" type robustly across zod versions:
    //  - zod v3 / v3.25 set `issue.received` directly (e.g. 'undefined'); message is 'Required'
    //  - some zod v4 builds omit `received` and encode it in the message
    //    ("Invalid input: expected string, received undefined")
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- received/expected not on the ZodIssue base union
    const anyIssue = issue as any;
    const received: string =
      (typeof anyIssue.received === 'string' ? (anyIssue.received as string) : undefined) ??
      issue.message.match(/received (\w+)$/)?.[1] ??
      'unknown';
    const expected: string = anyIssue.expected ?? 'unknown';
    reason = received === 'undefined' ? 'is missing' : `expected ${expected}, got ${received}`;
  } else if (issue.code === 'too_small') {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- zod v4 uses `origin`; v3 uses `type`
    const sm = issue as any;
    const origin: string = sm.origin ?? sm.type ?? '';
    if (origin === 'string') {
      reason = 'must not be empty';
    } else {
      reason = `must contain at least ${sm.minimum} items`;
    }
  } else {
    reason = issue.message;
  }

  const fieldPart = field !== undefined ? `.${field}` : '';
  return `SPHYR_DOWNSTREAM[${idx}]${fieldPart} ${reason} (server name: "${serverName}")`;
}

// ─── Parse function ───────────────────────────────────────────────────────────

/**
 * Parse a raw JSON string (the value of SPHYR_DOWNSTREAM) into a typed array
 * of DownstreamServerConfig objects.
 *
 * Error message contract (consensus):
 *   - 'SPHYR_DOWNSTREAM is not valid JSON'                               — JSON.parse failure
 *   - 'SPHYR_DOWNSTREAM must be a JSON array of downstream server configs' — non-array root
 *   - 'SPHYR_DOWNSTREAM[N].field is missing (server name: "X")'         — missing field
 *   - 'SPHYR_DOWNSTREAM[N].field expected T, got U (server name: "X")'  — wrong type
 *   - 'SPHYR_DOWNSTREAM[N].field must not be empty (server name: "X")'  — empty string
 *
 * Caller (guard.ts) prepends '[sphyr-guard] Fatal:' before writing to stderr.
 */
export function parseDownstreamConfig(rawJson: string): DownstreamServerConfig[] {
  let parsed: unknown;

  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('SPHYR_DOWNSTREAM is not valid JSON');
  }

  // Pre-check array type for a friendlier message than zod's root-level issue.
  if (!Array.isArray(parsed)) {
    throw new Error('SPHYR_DOWNSTREAM must be a JSON array of downstream server configs');
  }

  if (parsed.length > MAX_DOWNSTREAM_SERVERS) {
    throw new Error(`SPHYR_DOWNSTREAM must contain at most ${MAX_DOWNSTREAM_SERVERS} server configs`);
  }

  const result = DownstreamServerConfigArraySchema.safeParse(parsed);

  if (result.success) {
    return result.data;
  }

  const issue = result.error.issues[0];
  throw new Error(issue !== undefined ? formatZodIssue(issue, parsed) : result.error.message);
}

// ─── Tool grants: SPHYR_ALLOWED_TOOLS ─────────────────────────────────────────

const MAX_ALLOWED_TOOLS = 1000;
const MAX_TOOL_NAME_LEN = 256;
// eslint-disable-next-line no-control-regex -- the point is to reject control characters (NUL, newlines) in a tool name
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

function checkToolName(name: unknown): string {
  if (typeof name !== 'string') throw new Error('SPHYR_ALLOWED_TOOLS entries must be strings');
  if (name.length === 0) throw new Error('SPHYR_ALLOWED_TOOLS entries must not be empty');
  if (name.length > MAX_TOOL_NAME_LEN) {
    throw new Error(`SPHYR_ALLOWED_TOOLS entries must be at most ${MAX_TOOL_NAME_LEN} characters`);
  }
  if (CONTROL_CHARS.test(name)) throw new Error('SPHYR_ALLOWED_TOOLS entries must not contain control characters');
  return name;
}

/**
 * Parse SPHYR_ALLOWED_TOOLS, the list of downstream tool names an agent may call.
 *
 * Returns `undefined` when the variable is not set: no tool grants, today's behaviour.
 * Returns an array (possibly empty) when it is set. An empty array means "no tool is
 * granted": every downstream tool call is refused. An empty or whitespace-only value is
 * therefore an empty list, not "unset" (fail closed).
 *
 * Two spellings, both of the same list:
 *   - a comma list:  `echo__echo_tool, files__read_file` (entries trimmed, blanks dropped)
 *   - a JSON array:  `["echo__echo_tool","files__read_file"]` (starts with `[`; use this
 *     form for a name that contains a comma)
 *
 * Names are matched exactly and case-sensitively, against the name the agent sees in
 * tools/list: `{server}__{tool}` (see guard-downstream.ts namespacedToolName). The result
 * is de-duplicated and keeps the order given.
 *
 * Throws on a malformed value; guard.ts turns that into a fatal startup error, so a typo
 * never silently widens the grant.
 */
export function parseAllowedTools(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  let names: unknown[];
  if (trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('SPHYR_ALLOWED_TOOLS is not valid JSON');
    }
    if (!Array.isArray(parsed)) throw new Error('SPHYR_ALLOWED_TOOLS must be a JSON array of strings or a comma list');
    names = parsed;
  } else {
    names = trimmed.split(',').map((s) => s.trim());
    // A comma list tolerates blank segments ("a,,b", trailing comma, an empty value).
    names = names.filter((s) => s !== '');
  }
  if (names.length > MAX_ALLOWED_TOOLS) {
    throw new Error(`SPHYR_ALLOWED_TOOLS must contain at most ${MAX_ALLOWED_TOOLS} tool names`);
  }
  return [...new Set(names.map(checkToolName))];
}
