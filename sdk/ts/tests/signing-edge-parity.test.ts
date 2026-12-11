// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// Cross-language signing parity — TS side (edge cases). [@security]
//
// Graduated from spike Each vector's
// recorded `sig` is the digest produced IDENTICALLY by this signer (real
// sdk/ts/guard-crypto.signRequest) and the Python signer (real
// sdk/python/sphyr_sdk/_signing.sign_request) — see the mirror test
// sdk/python/tests/test_signing_edge_parity.py, which asserts the SAME recorded
// values. Both sides == recorded => transitive Python↔TS parity, including the
// edge cases the existing recorded-digest tests never exercised: unicode header
// values, header-order/casing independence, whitespace preservation, control-char
// and 100KB bodies, method casing, colon-bearing trace_id.
//
// Fixture is parity-verified at generation time; regenerate via
//  only if the signing format legitimately changes.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { signRequest } from '../guard-crypto';

interface Vector {
  id: string;
  method: string;
  body?: string | null;
  headers?: Record<string, string> | null;
  url?: string;
  cat?: string;
  trace_id?: string;
  sig: string;
  bodyControlChars?: boolean;
  methodBodyRepeat?: number;
  headersGen?: number;
}
interface Fixture {
  secret: string;
  fixed: { nonce: string; ts: number; url: string; cat: string; trace_id: string };
  vectors: Vector[];
  relations: { a: string; b: string; expect: 'equal' | 'differ'; why: string }[];
}

const fixture: Fixture = JSON.parse(
  readFileSync(new URL('../../../tests/fixtures/signing-parity-vectors.json', import.meta.url), 'utf-8'),
);

// Materialization MUST match sdk/python/tests/test_signing_edge_parity.py byte-for-byte.
function materialize(v: Vector): { method: string; body: string | undefined; headers: Record<string, string> | undefined } {
  let body: string | undefined = v.body ?? undefined;
  if (v.bodyControlChars) body = 'a' + String.fromCharCode(0) + 'b' + String.fromCharCode(1) + '\t' + 'c' + String.fromCharCode(255);
  if (body !== undefined && v.methodBodyRepeat) body = body.repeat(v.methodBodyRepeat);
  let headers: Record<string, string> | undefined = v.headers ?? undefined;
  if (v.headersGen) {
    headers = {};
    for (let i = 0; i < v.headersGen; i++) headers[`x-hdr-${i}`] = `v-${i}-你好`;
  }
  return { method: v.method, body, headers };
}

function sigOf(v: Vector): Promise<string> {
  const { method, body, headers } = materialize(v);
  return signRequest(
    v.url ?? fixture.fixed.url,
    method,
    body,
    headers,
    fixture.fixed.nonce,
    fixture.fixed.ts,
    v.cat ?? fixture.fixed.cat,
    v.trace_id ?? fixture.fixed.trace_id,
    fixture.secret,
  );
}

describe('Cross-language signing parity — TS edge cases [@security]', () => {
  for (const v of fixture.vectors) {
    it(`signRequest matches recorded cross-language digest: ${v.id}`, async () => {
      const sig = await sigOf(v);
      expect(sig).toMatch(/^[0-9a-f]{64}$/);
      // A drift in guard-crypto.signRequest OR in the Python signer (which asserts
      // the same recorded value) breaks this — the digest is the parity tripwire.
      expect(sig).toBe(v.sig);
    });
  }

  describe('canonicalization invariants', () => {
    const byId = Object.fromEntries(fixture.vectors.map((v) => [v.id, v]));
    for (const r of fixture.relations) {
      it(`${r.a} ${r.expect === 'equal' ? '===' : '!=='} ${r.b} (${r.why})`, async () => {
        const [sa, sb] = await Promise.all([sigOf(byId[r.a]!), sigOf(byId[r.b]!)]);
        if (r.expect === 'equal') expect(sa).toBe(sb);
        else expect(sa).not.toBe(sb);
      });
    }
  });
});
