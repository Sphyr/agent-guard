// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * lib/registered-secrets.ts: what is stored for a registered value (never the value),
 * which encoded forms are found, and that nothing else is.
 * The gateway behaviour is tested through the real pipeline in tests/mcp/registered-secrets.test.ts.
 */

import { describe, it, expect } from 'vitest';
import {
  REGISTERED_SECRET_MAX_VERIFICATIONS,
  findRegisteredSecret,
  fingerprintSecret,
  parseMatchData,
  percentDecode,
  registrationProblem,
  secretVariants,
  type SecretMatchData,
  type SessionSecret,
} from '../../src/lib/registered-secrets';
import { toolkit } from '../scorecard/generators';

// Key-shaped values come from a seeded generator (hard rule 9): no real credential.
const { gen } = toolkit(52_0052);
const SALT = 'unit-test-log-salt-32-bytes-long!!';
const SECRET = `sk_unit_${gen('base62', 32)}`;
const OTHER = `sk_unit_${gen('base62', 32)}`;

function b64(s: string): string {
  return btoa(s);
}
function hexOf(s: string): string {
  return [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sessionSecret(value: string, id = 'rs_unit'): Promise<{ data: SecretMatchData; s: SessionSecret }> {
  const data = await fingerprintSecret(value, SALT);
  return { data, s: { id, key_id: 'key_unit', salt: data.salt, f: data.f } };
}

describe('stored form', () => {
  it('holds no variant of the value and verifies with the reader', async () => {
    const { data } = await sessionSecret(SECRET);
    const stored = JSON.stringify(data);
    const variants = secretVariants(SECRET);
    expect(variants.length).toBeGreaterThanOrEqual(5);
    for (const v of variants) expect(stored).not.toContain(v.s.slice(0, 12));
    expect(stored).not.toContain(SECRET.slice(0, 8));
    expect(parseMatchData(stored)).toEqual(data);
    expect(data.n).toBe(SECRET.length);
  });

  it('two registrations of the same value share no tag (per-value salt)', async () => {
    const a = await fingerprintSecret(SECRET, SALT);
    const b = await fingerprintSecret(SECRET, SALT);
    expect(a.f).toHaveLength(b.f.length);
    expect(a.salt).not.toBe(b.salt);
    for (let i = 0; i < a.f.length; i++) expect(a.f[i]!.h).not.toBe(b.f[i]!.h);
  });

  it('a stored row that does not parse is rejected, never partly read', () => {
    expect(parseMatchData('not json')).toBeNull();
    expect(parseMatchData('{"v":1,"n":20,"salt":"00","f":[]}')).toBeNull();
    expect(parseMatchData(`{"v":2,"n":20,"salt":"${'0'.repeat(32)}","f":[]}`)).toBeNull();
  });
});

describe('registration rules', () => {
  it('pins length, whitespace and label rules', () => {
    expect(registrationProblem(SECRET, 'billing key')).toBeNull();
    expect(registrationProblem('short', 'x')).toBe('value must be 12 to 4096 characters');
    expect(registrationProblem(` ${SECRET}`, 'x')).toBe('value must not start or end with whitespace');
    expect(registrationProblem(SECRET, '')).toBe('label must be 1 to 100 characters');
    expect(registrationProblem(SECRET, `key ${SECRET}`)).toBe('label must not contain the value or a part of it');
    expect(registrationProblem(SECRET, SECRET.slice(2, 20))).toBe('label must not contain the value or a part of it');
  });
});

describe('matching', () => {
  const encodings: Array<[string, (s: string) => string, string, boolean]> = [
    ['raw', (s) => `prefix ${s} suffix`, 'raw', false],
    ['hex lower', (s) => `h=${hexOf(s)}`, 'hex', false],
    ['hex upper', (s) => `h=${hexOf(s).toUpperCase()}`, 'HEX', false],
    ['base64 alone', (s) => b64(s), 'base64', false],
    ['base64 at offset 1', (s) => b64(`x${s}`), 'base64', false],
    ['base64 at offset 2', (s) => b64(`xy${s}`), 'base64', false],
    ['percent-encoded', (s) => [...s].map((c) => '%' + c.charCodeAt(0).toString(16)).join(''), 'raw', true],
  ];

  for (const [name, encode, enc, decoded] of encodings) {
    it(`finds the value ${name}`, async () => {
      const { s } = await sessionSecret(SECRET);
      const hit = await findRegisteredSecret([['body', encode(SECRET)]], [s], SALT);
      expect(hit).toEqual({ kind: 'match', id: 'rs_unit', key_id: 'key_unit', field: 'body', encoding: enc, decoded });
    });
  }

  it('finds base64url, and base64 whose + and / were percent-encoded', async () => {
    // A value whose base64 carries + and /: U+FFFF is EF BF BF in UTF-8, "77+/" in base64.
    const value = `\uffff${gen('base62', 20)}\uffff`;
    const { s } = await sessionSecret(value);
    const std = b64(String.fromCharCode(...new TextEncoder().encode(value)));
    expect(std).toMatch(/[+/]/);
    const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const urlHit = await findRegisteredSecret([['url', `https://h.example/?d=${url}`]], [s], SALT);
    expect(urlHit).toMatchObject({ kind: 'match', encoding: 'base64url', decoded: false });
    const pct = await findRegisteredSecret([['url', `https://h.example/?d=${encodeURIComponent(std)}`]], [s], SALT);
    expect(pct).toMatchObject({ kind: 'match', encoding: 'base64', decoded: true });
  });

  it('reports the first field that carries the value', async () => {
    const { s } = await sessionSecret(SECRET);
    const hit = await findRegisteredSecret(
      [
        ['url', 'https://h.example/'],
        ['headers', `X-A:${SECRET}`],
        ['body', SECRET],
      ],
      [s],
      SALT,
    );
    expect(hit).toMatchObject({ kind: 'match', field: 'headers' });
  });

  it('does not fire on another value, on a part of the value, or on a case change', async () => {
    const { s } = await sessionSecret(SECRET);
    for (const text of [
      OTHER,
      SECRET.slice(0, -1),
      SECRET.toUpperCase(),
      `${SECRET.slice(0, 20)} ${SECRET.slice(20)}`,
    ]) {
      expect(await findRegisteredSecret([['body', text]], [s], SALT)).toBeNull();
    }
  });

  it('does not fire under a different LOG_SALT (the tags are keyed)', async () => {
    const { s } = await sessionSecret(SECRET);
    expect(await findRegisteredSecret([['body', SECRET]], [s], `${SALT}-other`)).toBeNull();
  });

  it('refuses once the verification budget is spent (fail closed)', async () => {
    const { s } = await sessionSecret(SECRET);
    // Every fingerprint's anchor collides on purpose: a forged entry with the real anchor
    // and a wrong tag costs one HMAC per occurrence of the value's first 12 characters.
    const forged: SessionSecret = { ...s, id: 'rs_forged', f: [{ ...s.f[0]!, h: '0'.repeat(32) }] };
    const text = Array.from({ length: REGISTERED_SECRET_MAX_VERIFICATIONS + 1 }, () => SECRET).join(' ');
    expect(await findRegisteredSecret([['body', text]], [forged], SALT)).toEqual({ kind: 'verify_limit' });
  });

  it('percentDecode decodes UTF-8 runs and falls back byte by byte', () => {
    expect(percentDecode('a%41%42b')).toBe('aABb');
    expect(percentDecode('%C3%A9')).toBe('é');
    expect(percentDecode('%FF%41')).toBe('ÿA');
    expect(percentDecode('100%')).toBe('100%');
  });
});
