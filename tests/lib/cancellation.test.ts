// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Unit tests for src/lib/cancellation.ts: the payload, id, sign/verify, the separation
 * from action records, fail-open issuing and the stored reference. The pipeline cases
 * (pause, revoke, honeytoken, refusals that point at the record) are in
 * tests/mcp/cancellation.test.ts.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { applySchema, resetTestState, seedUser } from '../helpers/db';
import { TEST_USER_ID } from '../helpers/fixtures';
import { isKeyPaused, resumeKey, updateKeyFlags } from '../../src/lib/db/keys';
import { sha256 } from '../../src/lib/crypto';
import {
  CANCELLATION_V1_FIELDS,
  buildCancellationPayload,
  cancelKey,
  cancellationBy,
  cancellationId,
  currentCancellationId,
  getCancellation,
  listCancellations,
  parseDescendants,
  verifyCancellation,
  type CancellationEnv,
} from '../../src/lib/cancellation';
import { canonicalRecordJson, signActionRecord, verifyActionRecord } from '../../src/lib/records';
import type { Env } from '../../src/types';

const KEY = 'key_unit_cancel';
const CHILD = 'key_unit_cancel_child';
const NOW_MS = 1_767_225_600_000;

let pkcs8: string;
let spki: string;

const b64 = (buf: ArrayBuffer): string => btoa(String.fromCharCode(...new Uint8Array(buf)));

function cancelEnv(signingKey: string | undefined = pkcs8): CancellationEnv {
  const e = env as unknown as Env;
  return { DB: e.DB, SESSIONS: e.SESSIONS, DENIAL_SIGNING_KEY: signingKey, DENIAL_PUBLIC_KEY_SPKI: spki };
}

beforeAll(async () => {
  await applySchema();
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  pkcs8 = b64((await crypto.subtle.exportKey('pkcs8', kp.privateKey)) as ArrayBuffer);
  spki = b64((await crypto.subtle.exportKey('spki', kp.publicKey)) as ArrayBuffer);
});

beforeEach(async () => {
  await resetTestState();
  const kv = (env as unknown as Env).SESSIONS;
  await Promise.all([KEY, CHILD].map((k) => kv.delete(`key_paused:${k}`)));
  await seedUser(TEST_USER_ID, 1.0);
});

describe('payload and id', () => {
  it('sorts and de-duplicates descendants, counts them, and keeps every field flat', () => {
    const p = buildCancellationPayload({
      action: 'pause',
      keyId: KEY,
      descendants: ['k_c', 'k_a', 'k_c', 'k_b'],
      nowMs: NOW_MS + 999,
      pausedBy: 'emergency_stop',
    });
    expect(p).toEqual({
      type: 'cancellation',
      v: 1,
      kid: 'k1',
      action: 'pause',
      key_id: KEY,
      descendants: '["k_a","k_b","k_c"]',
      descendant_count: 3,
      ts: NOW_MS / 1000,
      by: 'emergency_stop',
    });
    expect(Object.keys(p).sort()).toEqual([...CANCELLATION_V1_FIELDS]);
    expect(() => canonicalRecordJson(p as unknown as Record<string, unknown>)).not.toThrow();
  });

  it('records a pausedBy outside the fixed alphabet as "other" (no free text in a record)', () => {
    expect(cancellationBy('honeytoken_auto_revoke')).toBe('honeytoken_auto_revoke');
    expect(cancellationBy('Admin said: key leaked at https://x')).toBe('other');
    expect(cancellationBy('')).toBe('other');
  });

  it('the id is "sha256:" + the hex SHA-256 of the canonical payload', async () => {
    const p = buildCancellationPayload({ action: 'revoke', keyId: KEY, descendants: [], nowMs: NOW_MS, pausedBy: 'x' });
    const canonical = canonicalRecordJson(p as unknown as Record<string, unknown>);
    expect(await cancellationId(p)).toBe(`sha256:${await sha256(canonical)}`);
  });

  it('parseDescendants accepts only a JSON array of strings', () => {
    expect(parseDescendants('["a","b"]')).toEqual(['a', 'b']);
    expect(parseDescendants('[]')).toEqual([]);
    expect(parseDescendants('[1]')).toBeNull();
    expect(parseDescendants('{}')).toBeNull();
    expect(parseDescendants('not json')).toBeNull();
    expect(parseDescendants(3)).toBeNull();
  });
});

describe('verifyCancellation', () => {
  async function signed(descendants: string[] = [CHILD]) {
    const payload = buildCancellationPayload({
      action: 'pause',
      keyId: KEY,
      descendants,
      nowMs: NOW_MS,
      pausedBy: 'emergency_stop',
    });
    // Same signer as action records.
    const sig = await signActionRecord(pkcs8, payload as never);
    return { payload, sig };
  }

  it('verifies a signed cancellation', async () => {
    const { payload, sig } = await signed();
    expect(await verifyCancellation(spki, sig, payload)).toBe(true);
  });

  it('refuses a count that does not match the list, even when signed', async () => {
    const payload = { ...(await signed()).payload, descendant_count: 2 };
    const sig = await signActionRecord(pkcs8, payload as never);
    expect(await verifyCancellation(spki, sig, payload)).toBe(false);
  });

  it('refuses a missing field, an unknown version and a non-object', async () => {
    const { payload, sig } = await signed();
    const { by: _by, ...noBy } = payload;
    expect(await verifyCancellation(spki, sig, noBy)).toBe(false);
    expect(await verifyCancellation(spki, sig, { ...payload, v: 2 })).toBe(false);
    expect(await verifyCancellation(spki, sig, null)).toBe(false);
    expect(await verifyCancellation(spki, sig, [payload])).toBe(false);
  });

  it('a cancellation is not an action record, and an action record is not a cancellation', async () => {
    const { payload, sig } = await signed();
    expect(await verifyActionRecord(spki, sig, payload)).toBe(false);
    const { type: _type, ...untyped } = payload;
    const untypedSig = await signActionRecord(pkcs8, untyped as never);
    expect(await verifyCancellation(spki, untypedSig, untyped)).toBe(false);
  });
});

describe('cancelKey, issueCancellation and the stored reference', () => {
  it('pauses, signs, stores and points the pause at the record; descendants come from key lineage', async () => {
    const stmt = await updateKeyFlags((env as unknown as Env).DB, CHILD, { parent_key_id: KEY }, 'test');
    await stmt!.run();
    const c = await cancelKey(cancelEnv(), {
      keyId: KEY,
      userId: TEST_USER_ID,
      pausedBy: 'emergency_stop',
      reason: 'free text that must not be signed',
      action: 'pause',
    });
    expect(c).not.toBeNull();
    expect(await isKeyPaused((env as unknown as Env).DB, KEY)).toBe(true);
    expect(JSON.parse(c!.payload.descendants)).toEqual([CHILD]);
    expect(JSON.stringify(c)).not.toContain('free text');
    expect(c!.public_key).toBe(spki);
    expect(await verifyCancellation(spki, c!.sig, c!.payload)).toBe(true);
    expect(await currentCancellationId((env as unknown as Env).DB, KEY)).toBe(c!.cancellation_id);
    expect(await getCancellation(cancelEnv(), c!.cancellation_id)).toEqual(c);
    expect(await listCancellations(cancelEnv(), KEY)).toEqual([c]);
  });

  it('without a signing key the key is still paused, and there is no record or reference', async () => {
    const c = await cancelKey(cancelEnv(''), {
      keyId: KEY,
      userId: TEST_USER_ID,
      pausedBy: 'emergency_stop',
      reason: 'r',
      action: 'pause',
    });
    expect(c).toBeNull();
    expect(await isKeyPaused((env as unknown as Env).DB, KEY)).toBe(true);
    expect(await currentCancellationId((env as unknown as Env).DB, KEY)).toBeNull();
    expect(await listCancellations(cancelEnv(), KEY)).toEqual([]);
  });

  it('a signing failure leaves the pause in place and returns null (fail-open)', async () => {
    const c = await cancelKey(cancelEnv('not-a-key'), {
      keyId: KEY,
      userId: TEST_USER_ID,
      pausedBy: 'emergency_stop',
      reason: 'r',
      action: 'pause',
    });
    expect(c).toBeNull();
    expect(await isKeyPaused((env as unknown as Env).DB, KEY)).toBe(true);
    expect(await currentCancellationId((env as unknown as Env).DB, KEY)).toBeNull();
  });

  it('after a resume the pause no longer points at the record, but the record stays', async () => {
    const e = env as unknown as Env;
    const c = await cancelKey(cancelEnv(), {
      keyId: KEY,
      userId: TEST_USER_ID,
      pausedBy: 'console',
      reason: 'r',
      action: 'revoke',
    });
    expect(c!.payload.action).toBe('revoke');
    await resumeKey(e.DB, e.SESSIONS, KEY);
    expect(await currentCancellationId(e.DB, KEY)).toBeNull();
    expect(await listCancellations(cancelEnv(), KEY)).toEqual([c]);
  });

  it('getCancellation returns null for an unknown id', async () => {
    expect(await getCancellation(cancelEnv(), `sha256:${'f'.repeat(64)}`)).toBeNull();
  });
});
