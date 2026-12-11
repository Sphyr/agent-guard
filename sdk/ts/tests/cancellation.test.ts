import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { cancellationIdOf, verifyCancellationLocally, verifyRecordLocally } from '../verify.js';
import { buildRunBundle, verifyRunBundle, type RunBundle } from '../run-bundle.js';
import type { ActionRecord, Cancellation } from '../errors.js';

// Cancellations are signed here the way the gateway signs them (src/lib/cancellation.ts):
// Ed25519 over the payload as JSON with sorted keys, id = sha256 of those bytes.
// tests/mcp/cancellation.test.ts covers cancellations as the gateway issues them.

const SESSION = 'ab'.repeat(32);
const PARENT = 'key_parent';
const CHILD = 'key_child';

let privateKey: CryptoKey;
let spki: string;

async function sign(payload: Record<string, unknown>): Promise<string> {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  const sig = await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(canonical));
  return Buffer.from(sig).toString('base64url');
}

async function cancellation(overrides: Record<string, unknown> = {}): Promise<Cancellation> {
  const payload = {
    type: 'cancellation',
    v: 1,
    kid: 'k1',
    action: 'pause',
    key_id: PARENT,
    descendants: JSON.stringify([CHILD, 'key_child_2']),
    descendant_count: 2,
    ts: 1767225600,
    by: 'emergency_stop',
    ...overrides,
  };
  return {
    cancellation_id: await cancellationIdOf(payload),
    payload,
    sig: await sign(payload),
    public_key: spki,
  } as unknown as Cancellation;
}

async function refusal(seq: number, overrides: Record<string, unknown> = {}): Promise<ActionRecord> {
  const payload = {
    v: 3,
    kid: 'k1',
    outcome: 'REFUSED',
    rule: 'KEY_PAUSED',
    key_id: CHILD,
    request_id: `req-${seq}`,
    ts: 1767225600 + seq,
    method: 'GET',
    url_hash: 'ab'.repeat(32),
    upstream_status: null,
    card_fingerprint: null,
    owner: null,
    ancestor_key_id: PARENT,
    session_ref: SESSION,
    seq,
    scope: 'refused',
    ...overrides,
  };
  return { payload, sig: await sign(payload), public_key: spki } as unknown as ActionRecord;
}

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  privateKey = kp.privateKey;
  spki = Buffer.from(await crypto.subtle.exportKey('spki', kp.publicKey)).toString('base64');
});

describe('verifyCancellationLocally [@security]', () => {
  it('verifies a cancellation and returns its descendants', async () => {
    expect(await verifyCancellationLocally(await cancellation(), { trustedPublicKey: spki })).toEqual({
      valid: true,
      descendants: [CHILD, 'key_child_2'],
    });
  });

  it('rejects an edit to any field (signature) and an id that is not the hash of the payload', async () => {
    const c = await cancellation();
    const edits: Record<string, unknown> = {
      action: 'revoke',
      by: 'console',
      descendants: JSON.stringify(['key_child_2', CHILD]),
      key_id: CHILD,
      kid: 'k2',
      ts: 1767225601,
    };
    expect(Object.keys(edits)).toHaveLength(6);
    for (const [field, value] of Object.entries(edits)) {
      const edited = { ...c, payload: { ...c.payload, [field]: value } };
      expect(await verifyCancellationLocally(edited, { trustedPublicKey: spki }), field).toEqual({
        valid: false,
        reason: 'SIGNATURE_MISMATCH',
      });
    }
    expect(await verifyCancellationLocally({ ...c, cancellation_id: `sha256:${'0'.repeat(64)}` })).toEqual({
      valid: false,
      reason: 'ID_MISMATCH',
    });
  });

  it('names what is wrong with a record that is not a usable cancellation', async () => {
    const c = await cancellation();
    const cases: Array<[unknown, string]> = [
      [null, 'MALFORMED_RECORD'],
      [{ ...c, payload: [] }, 'MALFORMED_RECORD'],
      [{ ...c, payload: { ...c.payload, type: 'record' } }, 'NOT_A_CANCELLATION'],
      [await refusal(1), 'NOT_A_CANCELLATION'],
      [{ ...c, payload: { ...c.payload, v: 2 } }, 'UNSUPPORTED_VERSION'],
      [{ ...c, payload: { ...c.payload, by: undefined } }, 'MISSING_FIELD'],
      [{ ...c, payload: { ...c.payload, descendant_count: 3 } }, 'BAD_DESCENDANTS'],
      [{ ...c, payload: { ...c.payload, descendants: '{"a":1}', descendant_count: 0 } }, 'BAD_DESCENDANTS'],
      [{ ...c, public_key: undefined }, 'MISSING_PUBLIC_KEY'],
      [{ ...c, sig: 42 }, 'MALFORMED_RECORD'],
    ];
    expect(cases).toHaveLength(10);
    for (const [input, reason] of cases) {
      // MISSING_FIELD: JSON drops undefined, as a stored record would.
      const value = JSON.parse(JSON.stringify(input)) as unknown;
      expect(await verifyCancellationLocally(value), reason).toEqual({ valid: false, reason });
    }
    expect(await verifyCancellationLocally(c, { trustedPublicKey: 'other' })).toEqual({
      valid: false,
      reason: 'KEY_MISMATCH',
    });
  });

  it('a cancellation never verifies as an action record', async () => {
    expect(await verifyRecordLocally(await cancellation())).toEqual({ valid: false, reason: 'MISSING_FIELD' });
  });
});

describe('run bundles that carry cancellations [@security]', () => {
  async function bundleWith(c: Cancellation, records?: ActionRecord[]): Promise<RunBundle> {
    const rs = records ?? [
      await refusal(1, { cancellation_id: c.cancellation_id }),
      await refusal(2, { cancellation_id: c.cancellation_id }),
    ];
    return JSON.parse(JSON.stringify(buildRunBundle(rs, { cancellations: [c, c, await cancellation({ ts: 1 })] })));
  }

  it('keeps only the cancellations the records point at, verifies them and counts them', async () => {
    const c = await cancellation();
    const bundle = await bundleWith(c);
    expect(bundle.cancellations).toEqual([c]);
    const result = await verifyRunBundle(bundle, { k1: spki });
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.summary.cancellations).toBe(1);
      expect(result.summary.unresolvedCancellations).toEqual([]);
    }
  });

  it('reports an edited cancellation and a record pointing at a cancellation of an unrelated key', async () => {
    const c = await cancellation();
    const edited = await bundleWith(c);
    edited.cancellations![0]!.payload.ts += 1;
    expect(await verifyRunBundle(edited, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'CANCELLATION_INVALID', index: 0, detail: 'SIGNATURE_MISMATCH' }],
    });

    const unrelated = await bundleWith(c, [
      await refusal(1, { cancellation_id: c.cancellation_id, ancestor_key_id: null }),
    ]);
    expect(await verifyRunBundle(unrelated, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'CANCELLATION_MISMATCH', index: 0 }],
    });
  });

  it('lists a referenced cancellation the bundle does not carry, without failing', async () => {
    const id = `sha256:${'9'.repeat(64)}`;
    const bundle = buildRunBundle([await refusal(1, { cancellation_id: id })]);
    expect(bundle).not.toHaveProperty('cancellations');
    const result = await verifyRunBundle(bundle, { k1: spki });
    expect(result.valid).toBe(true);
    if (result.valid) expect(result.summary.unresolvedCancellations).toEqual([id]);
  });
});

describe('examples/run-bundle/verify-run-bundle.mjs on a cancellation file', () => {
  const EXAMPLES = resolve(import.meta.dirname, '../../../examples/run-bundle');
  let dir: string;
  let keys: string;

  function verify(c: unknown, ...args: string[]) {
    const file = join(dir, `c-${Math.random().toString(36).slice(2)}.json`);
    writeFileSync(file, JSON.stringify(c));
    return spawnSync(process.execPath, [join(EXAMPLES, 'verify-run-bundle.mjs'), file, ...args], {
      encoding: 'utf8',
    });
  }

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'cancellation-'));
    keys = join(dir, 'keys');
    mkdirSync(keys);
    writeFileSync(join(keys, 'k1.pub'), `${spki}\n`);
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('verifies a cancellation offline and lists the keys it covered (exit 0)', async () => {
    const c = await cancellation();
    const out = verify(c, '--keys', keys);
    expect(out.stderr).toBe('');
    expect(out.status).toBe(0);
    expect(out.stdout.trim().split('\n')).toEqual([
      `VALID: cancellation ${c.cancellation_id}`,
      `  pause of key ${PARENT} at 2026-01-01T00:00:00.000Z by emergency_stop`,
      `  keys issued under it then (2): ${CHILD}, key_child_2`,
      '  keys issued under it later are refused too, through their parent chain',
    ]);
  });

  it('fails on a tampered cancellation (exit 1)', async () => {
    const c = await cancellation();
    const out = verify({ ...c, payload: { ...c.payload, descendants: '[]', descendant_count: 0 } }, '--keys', keys);
    expect(out.status).toBe(1);
    expect(out.stdout.trim()).toBe('NOT VALID: SIGNATURE_MISMATCH');
  });

  it("uses the repository's public-keys/ by default, where a key it was not signed with fails", async () => {
    const out = verify(await cancellation());
    expect(out.status).toBe(1);
    expect(out.stdout.trim()).toBe('NOT VALID: KEY_MISMATCH');
  });
});
