// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Unit tests for src/lib/records.ts: the canonical form, sign/verify round trip, tamper
 * detection and the supported versions. The pipeline tests (tests/mcp/action-records,
 * tests/mcp/run-bundle) cover records as the gateway issues them.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { verifyEd25519Message } from '../../src/lib/crypto';
import {
  RECORD_V1_FIELDS,
  RECORD_V2_FIELDS,
  RECORD_V3_FIELDS,
  RECORD_VERSION,
  SUPPORTED_RECORD_VERSIONS,
  canonicalRecordJson,
  signActionRecord,
  verifyActionRecord,
  type ActionRecordPayload,
} from '../../src/lib/records';
import { SphyrError } from '../../src/lib/server-error';

let pkcs8: string;
let spki: string;
let otherSpki: string;

const b64 = (buf: ArrayBuffer): string => btoa(String.fromCharCode(...new Uint8Array(buf)));

function payload(overrides: Partial<ActionRecordPayload> = {}): ActionRecordPayload {
  return {
    v: 3,
    kid: 'k1',
    outcome: 'REFUSED',
    rule: 'SSRF_BLOCKED',
    key_id: 'key_a',
    request_id: 'req-1',
    ts: 1767225600,
    method: 'GET',
    url_hash: 'ab'.repeat(32),
    upstream_status: null,
    card_fingerprint: null,
    owner: 'team-payments',
    ancestor_key_id: null,
    session_ref: 'cd'.repeat(32),
    seq: 1,
    scope: 'refused',
    ...overrides,
  };
}

function pick(p: ActionRecordPayload, fields: readonly string[], v: number): Record<string, unknown> {
  const full = p as unknown as Record<string, unknown>;
  return { ...Object.fromEntries(fields.map((f) => [f, full[f]])), v };
}

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  pkcs8 = b64((await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer);
  spki = b64((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer);
  const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  otherSpki = b64((await crypto.subtle.exportKey('spki', other.publicKey)) as ArrayBuffer);
});

describe('versions', () => {
  it('writes version 3 and verifies exactly versions 1, 2 and 3', () => {
    expect(RECORD_VERSION).toBe(3);
    expect([...SUPPORTED_RECORD_VERSIONS]).toEqual([1, 2, 3]);
  });

  it('each version adds fields and removes none', () => {
    expect(RECORD_V1_FIELDS.every((f) => (RECORD_V2_FIELDS as readonly string[]).includes(f))).toBe(true);
    expect(RECORD_V2_FIELDS.every((f) => (RECORD_V3_FIELDS as readonly string[]).includes(f))).toBe(true);
    expect([...RECORD_V3_FIELDS].filter((f) => !(RECORD_V2_FIELDS as readonly string[]).includes(f))).toEqual([
      'scope',
      'seq',
      'session_ref',
    ]);
    // Each list is sorted, as the canonical form is.
    for (const list of [RECORD_V1_FIELDS, RECORD_V2_FIELDS, RECORD_V3_FIELDS]) {
      expect([...list]).toEqual([...list].sort());
    }
  });
});

describe('canonicalRecordJson', () => {
  it('sorts keys and adds no whitespace, whatever the insertion order', () => {
    expect(canonicalRecordJson({ seq: 2, a: null, b: 'x' })).toBe('{"a":null,"b":"x","seq":2}');
    expect(canonicalRecordJson({ b: 'x', seq: 2, a: null })).toBe('{"a":null,"b":"x","seq":2}');
  });

  it('refuses any value that is not a string, safe integer or null', () => {
    const bad: Array<[string, unknown]> = [
      ['nested', { x: 1 }],
      ['array', [1]],
      ['float', 1.5],
      ['unsafe', Number.MAX_SAFE_INTEGER + 1],
      ['nan', Number.NaN],
      ['bool', true],
      ['undef', undefined],
    ];
    expect(bad).toHaveLength(7);
    for (const [field, value] of bad) {
      expect(() => canonicalRecordJson({ [field]: value })).toThrow(SphyrError);
    }
  });
});

describe('sign and verify [@security]', () => {
  it('round-trips a version-3 record, and the signature covers the canonical bytes', async () => {
    const p = payload();
    const sig = await signActionRecord(pkcs8, p);
    expect(await verifyActionRecord(spki, sig, p)).toBe(true);
    expect(await verifyEd25519Message(spki, sig, canonicalRecordJson(p as unknown as Record<string, unknown>))).toBe(
      true,
    );
    expect(await verifyActionRecord(otherSpki, sig, p)).toBe(false);
  });

  it('fails when any one field changes (one case per version-3 field)', async () => {
    const p = payload();
    const sig = await signActionRecord(pkcs8, p);
    const changes: Record<string, string | number | null> = {
      ancestor_key_id: 'key_root',
      card_fingerprint: 'sha256:00',
      key_id: 'key_b',
      kid: 'k2',
      method: 'POST',
      outcome: 'ALLOWED',
      owner: 'someone-else',
      request_id: 'req-2',
      rule: null,
      scope: 'all',
      seq: 2,
      session_ref: 'ef'.repeat(32),
      ts: 1767225601,
      upstream_status: 200,
      url_hash: 'cd'.repeat(32),
      v: 2,
    };
    expect(Object.keys(changes).sort()).toEqual([...RECORD_V3_FIELDS]);
    const accepted: string[] = [];
    for (const [field, value] of Object.entries(changes)) {
      if (await verifyActionRecord(spki, sig, { ...p, [field]: value })) accepted.push(field);
    }
    expect(accepted).toEqual([]);
  });

  it('verifies version-1 and version-2 records, and rejects one missing a field its version requires', async () => {
    const p = payload();
    const cases: Array<[number, readonly string[]]> = [
      [1, RECORD_V1_FIELDS],
      [2, RECORD_V2_FIELDS],
      [3, RECORD_V3_FIELDS],
    ];
    expect(cases).toHaveLength(3);
    for (const [v, fields] of cases) {
      const whole = pick(p, fields, v);
      const wholeSig = await signActionRecord(pkcs8, whole as unknown as ActionRecordPayload);
      expect(await verifyActionRecord(spki, wholeSig, whole)).toBe(true);
      const { [fields[0]!]: _dropped, ...partial } = whole;
      const partialSig = await signActionRecord(pkcs8, partial as unknown as ActionRecordPayload);
      expect(await verifyActionRecord(spki, partialSig, partial)).toBe(false);
    }
  });

  it('rejects an unknown version even when correctly signed, and non-object payloads', async () => {
    const future = { ...payload(), v: 4 } as ActionRecordPayload;
    const sig = await signActionRecord(pkcs8, future);
    expect(await verifyEd25519Message(spki, sig, canonicalRecordJson(future as never))).toBe(true);
    expect(await verifyActionRecord(spki, sig, future)).toBe(false);
    for (const bad of [null, 'x', [1], 3]) expect(await verifyActionRecord(spki, sig, bad)).toBe(false);
  });
});
