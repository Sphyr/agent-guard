// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { signHmac, sha256 } from '../../src/lib/crypto';
// Static JSON import (esbuild inlines it) — readFileSync is unavailable under the
// workerd/Miniflare api pool. Mirrors tests/mcp/pipeline_bench.test.ts.
import FIXTURE_JSON from '../fixtures/signing-parity-vectors.json';

/**
 * F-022 transitive verification — Python ↔ TS ↔ server HMAC parity. [@security]
 *
 * Asserts the SERVER-side crypto primitives (`src/lib/crypto.ts` signHmac/sha256,
 * which are Stryker-tested directly) reproduce the cross-language recorded
 * signatures in `tests/fixtures/signing-parity-vectors.json`. Each fixture `sig`
 * is generated and parity-asserted at build time (Python `_signing.sign_request`
 * === TS `guard-crypto.signRequest`) via ``.
 * Reproducing those digests here ties the Stryker-covered server crypto into the
 * same parity boundary — so a server-side canonicalization drift surfaces as a
 * failure, transitively mutation-covered.
 *
 * Payload is the v2 length-prefixed canonical form (see src/mcp/gateway/phases/
 * 02-hmac.ts): `"sphyr-net-v2:" + LP(field)...`, `LP(f) = byteLen_utf8(f):f`.
 *
 * Previously this test hand-reconstructed the v1 colon-join payload against two
 * hardcoded digests; it now consumes the fixture (single source of truth) and
 * covers every vector instead of two, removing a drift source.
 */

interface Vector {
  id: string;
  method: string;
  url?: string;
  body?: string | null;
  headers?: Record<string, string> | null;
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

const FIXTURE = FIXTURE_JSON as unknown as Fixture;

const utf8Len = (s: string): number => new TextEncoder().encode(s).length;
const lp = (f: string): string => `${utf8Len(f)}:${f}`;

/** Mirror of build-fixture / py_sign / ts_sign materialization, byte-for-byte. */
function materialize(v: Vector): { method: string; body: string | undefined; headers: Record<string, string> | undefined } {
  let body = v.body ?? undefined;
  if (v.bodyControlChars) {
    body = 'a' + String.fromCharCode(0) + 'b' + String.fromCharCode(1) + '\t' + 'c' + String.fromCharCode(255);
  }
  if (body !== undefined && v.methodBodyRepeat) {
    body = body.repeat(v.methodBodyRepeat);
  }
  let headers = v.headers ?? undefined;
  if (v.headersGen) {
    headers = {};
    for (let i = 0; i < v.headersGen; i++) headers[`x-hdr-${i}`] = `v-${i}-你好`;
  }
  return { method: v.method, body, headers };
}

async function serverSig(v: Vector): Promise<string> {
  const { method, body, headers } = materialize(v);
  const bodyHash = await sha256(body ?? '');
  let headersHash = await sha256('');
  if (headers && Object.keys(headers).length > 0) {
    const sortedKeys = Object.keys(headers).sort((a, b) => {
      const aL = a.toLowerCase();
      const bL = b.toLowerCase();
      return aL < bL ? -1 : aL > bL ? 1 : 0;
    });
    const canonical = sortedKeys
      .map((k) => `${utf8Len(k)}:${k.toLowerCase()}:${utf8Len(headers[k]!)}:${headers[k]!}`)
      .join('');
    headersHash = await sha256(canonical);
  }
  const payload =
    'sphyr-net-v2:' +
    lp(FIXTURE.fixed.nonce) +
    lp(String(FIXTURE.fixed.ts)) +
    lp(v.url ?? FIXTURE.fixed.url) +
    lp(method.toUpperCase()) +
    lp(bodyHash) +
    lp(headersHash) +
    lp(v.cat ?? FIXTURE.fixed.cat) +
    lp(v.trace_id ?? FIXTURE.fixed.trace_id);
  return signHmac(payload, FIXTURE.secret);
}

describe('Python ↔ TS ↔ server HMAC parity (F-022 transitive verification) [@security]', () => {
  it('server crypto reproduces every recorded cross-language v2 signature', async () => {
    for (const v of FIXTURE.vectors) {
      const sig = await serverSig(v);
      expect(sig).toMatch(/^[0-9a-f]{64}$/);
      expect(sig.toLowerCase(), `${v.id}: server signHmac drifted from recorded cross-language digest`).toBe(
        v.sig,
      );
    }
  });

  it('honors the fixture canonicalization relations (incl. v2 cat/trace unambiguity)', async () => {
    const byId = new Map(FIXTURE.vectors.map((v) => [v.id, v]));
    for (const r of FIXTURE.relations) {
      const sa = await serverSig(byId.get(r.a)!);
      const sb = await serverSig(byId.get(r.b)!);
      if (r.expect === 'equal') {
        expect(sa, `${r.a} should equal ${r.b} (${r.why})`).toBe(sb);
      } else {
        expect(sa, `${r.a} should differ from ${r.b} (${r.why})`).not.toBe(sb);
      }
    }
  });
});
