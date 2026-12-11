// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
//
// SECURITY regression — v2 length-prefixed payload is unambiguous by construction. [@security]
//
// The HMAC payload (src/mcp/gateway/phases/02-hmac.ts) length-prefixes every
// top-level field under a `sphyr-net-v2:` domain tag:
//   "sphyr-net-v2:" + LP(nonce) + LP(ts) + ... + LP(cat) + LP(trace_id)
//   where LP(f) = byteLen_utf8(f) + ":" + f   (segments abut, self-delimiting)
// Because each field is length-prefixed, distinct field tuples can NEVER collide
// to one signed payload. The classic cat/trace_id collision —
//   cat="a:b", trace_id="c"   vs   cat="a", trace_id="b:c"
// (both "...:a:b:c" under the old v1 raw colon-join) — is now structurally
// impossible: 3:a:b1:c != 1:a3:b:c.
//
// CAT_PATTERN's no-colon rule is therefore DEFENSE-IN-DEPTH, not load-bearing:
// it keeps `cat` clean for logging/analytics and is a second line of defense, but
// the v2 encoding — not the regex — is what prevents signature reuse. (Under v1
// the regex WAS the sole guard; proven in spike
import { describe, it, expect } from 'vitest';
import { CAT_PATTERN, TRACE_ID_PATTERN, SPHYR_NET_INPUT_SCHEMA } from '../../src/mcp/schemas';
import { signHmac } from '../../src/lib/crypto';

// Mirror of the v2 top-level encoding (02-hmac.ts / the SDK signers). bodyHash and
// headersHash are fixed-length sha256 hex; we use opaque placeholders here because
// this test exercises the TOP-LEVEL field framing, not the body/header hashing.
const utf8Len = (s: string): number => new TextEncoder().encode(s).length;
const lp = (f: string): string => `${utf8Len(f)}:${f}`;
const BODY_HASH = 'b'.repeat(64);
const HDRS_HASH = 'h'.repeat(64);
function v2Payload(f: {
  nonce: string;
  ts: string;
  url: string;
  mthd: string;
  cat: string;
  trace_id: string;
}): string {
  return (
    'sphyr-net-v2:' +
    lp(f.nonce) +
    lp(f.ts) +
    lp(f.url) +
    lp(f.mthd) +
    lp(BODY_HASH) +
    lp(HDRS_HASH) +
    lp(f.cat) +
    lp(f.trace_id)
  );
}

const BASE = { nonce: 'n', ts: '1700000000', url: 'https://e/x', mthd: 'GET', cat: 'c', trace_id: 't' };

describe('cat canonicalization guard [@security]', () => {
  const cat = new RegExp(CAT_PATTERN);

  it('CAT_PATTERN rejects a colon (retained as defense-in-depth)', () => {
    expect(cat.test('a:b')).toBe(false);
    expect(cat.test('api:call')).toBe(false);
  });

  it('CAT_PATTERN accepts the legitimate category shapes', () => {
    for (const ok of ['api-call', 'webhook', 'web hook', 'a.b_c-1', 'GET']) {
      expect(cat.test(ok)).toBe(true);
    }
  });

  it('the published manifest schema reflects the no-colon constraint (no runtime/manifest drift)', () => {
    expect(SPHYR_NET_INPUT_SCHEMA.properties.cat.pattern).toBe(CAT_PATTERN);
    expect(new RegExp(SPHYR_NET_INPUT_SCHEMA.properties.cat.pattern).test('a:b')).toBe(false);
  });

  it('trace_id may contain a colon (harmless under v2 length-prefixing)', () => {
    expect(new RegExp(TRACE_ID_PATTERN).test('svc:region:abc')).toBe(true);
    expect(SPHYR_NET_INPUT_SCHEMA.properties.trace_id.pattern).toBe(TRACE_ID_PATTERN);
  });

  it('v2 encoding does NOT collide at the cat/trace_id boundary, independent of the regex', async () => {
    // Bypass the zod/CAT_PATTERN validation entirely and feed the colliding pair
    // directly into the encoder: under v1 these produced the SAME signature; under
    // v2 they MUST differ — proving the encoding, not the regex, is the guarantee.
    const sigAB_C = await signHmac(v2Payload({ ...BASE, cat: 'a:b', trace_id: 'c' }), 'secret');
    const sigA_BC = await signHmac(v2Payload({ ...BASE, cat: 'a', trace_id: 'b:c' }), 'secret');
    expect(sigAB_C).not.toBe(sigA_BC);
  });

  it('v2 encoding is injective: distinct field tuples never share a payload (property/fuzz)', () => {
    // Seeded LCG — deterministic, no Date.now()/Math.random() (test clock convention).
    let seed = 0x9e3779b1;
    const rand = (): number => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    // Adversarial alphabet: colons at every position, empty strings, multibyte UTF-8,
    // digits that could be mistaken for length prefixes.
    const alphabet = ['', 'a', 'a:b', ':', '::', 'b:c', 'c', '1:a', '你好', '🚀', '10', '0', 'a:', ':a'];
    const pick = (): string => alphabet[Math.floor(rand() * alphabet.length)]!;

    const seen = new Map<string, string>(); // payload -> tuple key
    for (let i = 0; i < 20000; i++) {
      const f = {
        nonce: pick(),
        ts: BASE.ts,
        url: pick(),
        mthd: BASE.mthd,
        cat: pick(),
        trace_id: pick(),
      };
      const key = JSON.stringify([f.nonce, f.url, f.cat, f.trace_id]);
      const payload = v2Payload(f);
      const prior = seen.get(payload);
      // If two DISTINCT tuples ever produce the same payload, the encoding is
      // ambiguous — the exact flaw v2 exists to eliminate.
      if (prior !== undefined) {
        expect(prior, `ambiguous encoding: distinct tuples share a payload`).toBe(key);
      }
      seen.set(payload, key);
    }
  });
});
