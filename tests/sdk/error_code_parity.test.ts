// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect } from 'vitest';
import { ERR } from '../../src/mcp/utils/errors';

/**
 * Every gateway error code (ERR) must be in both SDK error lists, so a new code never
 * arrives as a bare SphyrError that `instanceof` checks miss. The lists are source text, not
 * imports: the Python one cannot be imported here, and the TS one is a private constant.
 *
 * The SDKs also raise codes the gateway never sends (GATEWAY_UNREACHABLE and the like), so
 * the check runs one way: ERR into the SDK lists. The MCP proxy (sdk/ts/guard.ts) raises
 * TOOL_NOT_ALLOWED itself; GUARD_CODES lists such codes so they are checked too.
 */
const ROOT = resolve(import.meta.dirname, '../..');
const tsList = readFileSync(resolve(ROOT, 'sdk/ts/errors.ts'), 'utf8');
const pyList = readFileSync(resolve(ROOT, 'sdk/python/sphyr_sdk/errors.py'), 'utf8');

/** Codes raised by the MCP proxy (sdk/ts/guard.ts), not by the gateway, that the SDK lists must know. */
const GUARD_CODES = ['TOOL_NOT_ALLOWED'] as const;

const tsCodes = new Set([...tsList.matchAll(/^\s+([A-Z][A-Z0-9_]+): \(m, o\) =>/gm)].map((m) => m[1]!));
const pyCodes = new Set([...pyList.matchAll(/^\s+"([A-Z][A-Z0-9_]+)": Sphyr\w+Error,/gm)].map((m) => m[1]!));
const gatewayCodes = Object.values(ERR);

describe('error code lists: gateway ERR vs the SDKs', () => {
  it('the probes see the lists (a changed layout cannot make the checks below pass vacuously)', () => {
    expect(gatewayCodes.length).toBeGreaterThan(30);
    expect(tsCodes.size).toBeGreaterThan(30);
    expect(pyCodes.size).toBeGreaterThan(30);
    expect(tsCodes.has('KEY_PAUSED')).toBe(true);
    expect(pyCodes.has('KEY_PAUSED')).toBe(true);
  });

  it('every ERR code is in the TypeScript SDK list', () => {
    expect(gatewayCodes.filter((c) => !tsCodes.has(c))).toEqual([]);
  });

  it('every ERR code is in the Python SDK list', () => {
    expect(gatewayCodes.filter((c) => !pyCodes.has(c))).toEqual([]);
  });

  it('the guard codes are in both SDK lists', () => {
    expect(GUARD_CODES).toHaveLength(1);
    for (const code of GUARD_CODES) {
      expect(tsCodes.has(code), `${code} in sdk/ts/errors.ts`).toBe(true);
      expect(pyCodes.has(code), `${code} in sdk/python/sphyr_sdk/errors.py`).toBe(true);
    }
  });

  it('the guard code list names codes the guard really raises', () => {
    const guard = readFileSync(resolve(ROOT, 'sdk/ts/guard.ts'), 'utf8');
    for (const code of GUARD_CODES) expect(guard).toContain(`'${code}'`);
  });

  it('the two SDK lists hold the same codes', () => {
    expect([...tsCodes].filter((c) => !pyCodes.has(c))).toEqual([]);
    expect([...pyCodes].filter((c) => !tsCodes.has(c))).toEqual([]);
  });
});
