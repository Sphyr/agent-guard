import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { buildRunBundle, verifyRunBundle } from '../run-bundle.js';
import { cancellationIdOf, verifyCancellationLocally, verifyRecordLocally } from '../verify.js';
import type { ActionRecord, Cancellation } from '../errors.js';

// Grants per skill: a skill runs under its own child key, and the gateway signs the key's
// skill label into each record (`skill`, optional in v3) and into a cancellation of the
// key. Records and cancellations are signed here the way the gateway signs them (Ed25519
// over the payload as JSON with sorted keys). tests/mcp/key-skills.test.ts covers the
// labels as the gateway issues them.

const SESSION = 'ef'.repeat(32);
const SKILL = 'invoice-reader';

let privateKey: CryptoKey;
let spki: string;

async function sign(payload: Record<string, unknown>): Promise<string> {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  const sig = await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(canonical));
  return Buffer.from(sig).toString('base64url');
}

async function record(seq: number, overrides: Record<string, unknown> = {}): Promise<ActionRecord> {
  const payload = {
    v: 3,
    kid: 'k1',
    outcome: 'ALLOWED',
    rule: null,
    key_id: 'key_skill',
    request_id: `req-${seq}`,
    ts: 1767225600 + seq,
    method: 'GET',
    url_hash: 'ab'.repeat(32),
    upstream_status: 200,
    card_fingerprint: null,
    owner: 'team-payments',
    ancestor_key_id: null,
    session_ref: SESSION,
    seq,
    scope: 'all',
    skill: SKILL,
    ...overrides,
  };
  // An override of `undefined` means the field is absent, as in a record without a label.
  for (const k of Object.keys(payload))
    if ((payload as Record<string, unknown>)[k] === undefined) delete (payload as Record<string, unknown>)[k];
  return { payload, sig: await sign(payload), public_key: spki } as unknown as ActionRecord;
}

async function run(n: number, overrides: Record<string, unknown> = {}): Promise<ActionRecord[]> {
  const out: ActionRecord[] = [];
  for (let i = 1; i <= n; i++) out.push(await record(i, overrides));
  return out;
}

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  privateKey = kp.privateKey;
  spki = Buffer.from(await crypto.subtle.exportKey('spki', kp.publicKey)).toString('base64');
});

describe('records and cancellations with a skill label [@security]', () => {
  it('a v3 record with a skill verifies; changing or removing the skill breaks it', async () => {
    const r = await record(1);
    expect(await verifyRecordLocally(r, { trustedPublicKey: spki })).toEqual({ valid: true });
    const moved = { ...r, payload: { ...r.payload, skill: 'docs:pdf' } };
    expect(await verifyRecordLocally(moved, { trustedPublicKey: spki })).toEqual({
      valid: false,
      reason: 'SIGNATURE_MISMATCH',
    });
    const { skill: _s, ...rest } = r.payload;
    expect(await verifyRecordLocally({ ...r, payload: rest }, { trustedPublicKey: spki })).toEqual({
      valid: false,
      reason: 'SIGNATURE_MISMATCH',
    });
  });

  it('a cancellation with a skill verifies and its id covers the skill', async () => {
    const payload = {
      type: 'cancellation',
      v: 1,
      kid: 'k1',
      action: 'pause',
      key_id: 'key_skill',
      descendants: '[]',
      descendant_count: 0,
      ts: 1767225600,
      by: 'emergency_stop',
      skill: SKILL,
    };
    const c = {
      cancellation_id: await cancellationIdOf(payload),
      payload,
      sig: await sign(payload),
      public_key: spki,
    } as unknown as Cancellation;
    expect(await verifyCancellationLocally(c, { trustedPublicKey: spki })).toEqual({ valid: true, descendants: [] });
    const relabelled = { ...c, payload: { ...c.payload, skill: 'docs:pdf' } };
    expect((await verifyCancellationLocally(relabelled, { trustedPublicKey: spki })).valid).toBe(false);
  });
});

describe('run bundles with a skill label [@security]', () => {
  it('carries the label in the header and the summary', async () => {
    const bundle = buildRunBundle(await run(3));
    expect(bundle.skill).toBe(SKILL);
    const result = await verifyRunBundle(bundle, { k1: spki });
    expect(result.valid).toBe(true);
    if (result.valid) expect(result.summary.skill).toBe(SKILL);
  });

  it('leaves the label out of a bundle whose records carry none', async () => {
    const bundle = buildRunBundle(await run(2, { skill: undefined }));
    expect(bundle).not.toHaveProperty('skill');
    const result = await verifyRunBundle(bundle, { k1: spki });
    expect(result.valid).toBe(true);
    if (result.valid) expect(result.summary).not.toHaveProperty('skill');
  });

  it('refuses a header that claims another skill, drops the label, or adds one the records lack', async () => {
    const labelled = buildRunBundle(await run(2));
    const unlabelled = buildRunBundle(await run(2, { skill: undefined }));
    const { skill: _s, ...dropped } = labelled;
    const cases = [{ ...labelled, skill: 'docs:pdf' }, dropped, { ...unlabelled, skill: SKILL }];
    expect(cases).toHaveLength(3);
    for (const bundle of cases) {
      const result = await verifyRunBundle(bundle, { k1: spki });
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.problems).toEqual([
          { reason: 'HEADER_MISMATCH', index: 0, field: 'skill' },
          { reason: 'HEADER_MISMATCH', index: 1, field: 'skill' },
        ]);
      }
    }
  });

  it('refuses a bundle mixing records of two skills', async () => {
    const records = [await record(1), await record(2, { skill: 'docs:pdf' })];
    const result = await verifyRunBundle(buildRunBundle(records), { k1: spki });
    expect(result).toEqual({ valid: false, problems: [{ reason: 'HEADER_MISMATCH', index: 1, field: 'skill' }] });
  });
});

describe('examples/run-bundle/verify-run-bundle.mjs prints the skill', () => {
  const EXAMPLES = resolve(import.meta.dirname, '../../../examples/run-bundle');
  let dir: string;
  let keys: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'skill-bundle-'));
    keys = join(dir, 'keys');
    mkdirSync(keys);
    writeFileSync(join(keys, 'k1.pub'), `${spki}\n`);
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('shows the skill line after the owner', async () => {
    const file = join(dir, 'bundle.json');
    writeFileSync(file, JSON.stringify(buildRunBundle(await run(2))));
    const out = spawnSync(process.execPath, [join(EXAMPLES, 'verify-run-bundle.mjs'), file, '--keys', keys], {
      encoding: 'utf8',
    });
    expect(out.stderr).toBe('');
    expect(out.status).toBe(0);
    const lines = out.stdout.trim().split('\n');
    expect(lines[2]).toBe('  owner:            team-payments');
    expect(lines[3]).toBe(`  skill:            ${SKILL}`);
  });
});
