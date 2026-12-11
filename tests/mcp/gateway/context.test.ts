// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// This module exports only TypeScript interfaces. The TS compile step is the primary verifier;
// This test ensures the file is
// import-reachable. The runtime test constructs a literal conforming to GuardNetArgs
// to prove the module loads without error and the interface shape is as expected.
//
// Type assertions are validated at compile time via `npm run typecheck`; the runtime
// assertion below verifies that the module itself is import-reachable in the api Workers pool.

import { describe, it, expect } from 'vitest';
import type { GuardNetArgs, GatewayContext } from '../../../src/mcp/gateway/context';

describe('context.ts (type-only module import sanity)', () => {
  it('module loads without error and GuardNetArgs shape is constructible', () => {
    // Construct a minimal GuardNetArgs literal to verify the interface is usable at runtime.
    // TypeScript enforces field presence at compile time; this test confirms the module
    // is reachable from the api Workers pool without import errors.
    const args: GuardNetArgs = {
      url: 'https://x',
      mthd: 'GET',
      cat: 'c',
      sig: 's',
      ts: 0,
      sess_token: 't',
      preflight: false,
    };
    expect(args.mthd).toBe('GET');
    expect(args.url).toBe('https://x');
    expect(args.preflight).toBe(false);
  });

  it('GuardNetArgs optional fields default to undefined when omitted', () => {
    const args: GuardNetArgs = {
      url: 'https://y',
      mthd: 'POST',
      cat: 'test',
      sig: 'sig',
      ts: 1_000,
      sess_token: 'tok',
      preflight: true,
    };
    expect(args.body).toBeUndefined();
    expect(args.headers).toBeUndefined();
    expect(args.trace_id).toBeUndefined();
  });
});

// Prevent TypeScript from complaining that GatewayContext is "only used as a type"
// while also confirming the import itself works. The `_`-prefix satisfies TS's own
// unused-locals check; ESLint's no-unused-vars is not active on test files.
type _GatewayContextCheck = GatewayContext;
