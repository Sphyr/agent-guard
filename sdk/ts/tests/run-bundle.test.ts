import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { buildRunBundle, verifyRunBundle, type RunBundle } from '../run-bundle.js';
import type { ActionRecord } from '../errors.js';

// Records are signed here the way the gateway signs them (src/lib/records.ts): Ed25519 over
// the payload as JSON with sorted keys. tests/mcp/run-bundle.test.ts bundles a real
// pipeline run; this file covers the verifier's edge cases and the two example commands.

const SESSION = 'ab'.repeat(32);
const OTHER_SESSION = 'cd'.repeat(32);

let privateKey: CryptoKey;
let spki: string;

async function sign(payload: Record<string, unknown>): Promise<string> {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  const sig = await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(canonical));
  return Buffer.from(sig).toString('base64url');
}

async function record(seq: number | null, overrides: Record<string, unknown> = {}): Promise<ActionRecord> {
  const payload = {
    v: 3,
    kid: 'k1',
    outcome: 'ALLOWED',
    rule: null,
    key_id: 'key_a',
    request_id: `req-${seq}`,
    ts: 1767225600 + (seq ?? 0),
    method: 'GET',
    url_hash: 'ab'.repeat(32),
    upstream_status: 200,
    card_fingerprint: `sha256:${'c'.repeat(64)}`,
    owner: 'team-payments',
    ancestor_key_id: null,
    session_ref: SESSION,
    seq,
    scope: 'all',
    ...overrides,
  };
  return { payload, sig: await sign(payload), public_key: spki } as unknown as ActionRecord;
}

async function run(n: number): Promise<ActionRecord[]> {
  const out: ActionRecord[] = [];
  for (let i = 1; i <= n; i++) {
    out.push(await record(i, i % 2 === 0 ? { outcome: 'REFUSED', rule: 'SSRF_BLOCKED', upstream_status: null } : {}));
  }
  return out;
}

function copy(bundle: RunBundle): RunBundle {
  return JSON.parse(JSON.stringify(bundle)) as RunBundle;
}

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  privateKey = kp.privateKey;
  spki = Buffer.from(await crypto.subtle.exportKey('spki', kp.publicKey)).toString('base64');
});

describe('buildRunBundle', () => {
  it('keeps one session, sorts by seq and fills the header from the records', async () => {
    const [r1, r2, r3] = await run(3);
    const foreign = await record(1, { session_ref: OTHER_SESSION });
    const bundle = buildRunBundle([r3, foreign, r1, null, 'x', r2], { sessionRef: SESSION });
    expect(bundle.records).toHaveLength(3);
    expect(bundle.records.map((r) => r.payload.seq)).toEqual([1, 2, 3]);
    expect(bundle).toMatchObject({
      format: 'sphyr-run-bundle',
      version: 1,
      key_id: 'key_a',
      session_ref: SESSION,
      owner: 'team-payments',
      card_fingerprint: `sha256:${'c'.repeat(64)}`,
      scope: 'all',
    });
  });

  it('refuses to guess between sessions, and refuses records without a session', async () => {
    const mixed = [await record(1), await record(1, { session_ref: OTHER_SESSION })];
    expect(() => buildRunBundle(mixed)).toThrow('records span 2 sessions');
    const { session_ref: _s, seq: _q, scope: _c, ...v2 } = (await record(1)).payload;
    expect(() => buildRunBundle([{ payload: { ...v2, v: 2 }, sig: 'x' }])).toThrow('records span 0 sessions');
  });
});

describe('verifyRunBundle [@security]', () => {
  it('accepts a whole session and summarises it', async () => {
    const result = await verifyRunBundle(copy(buildRunBundle(await run(4))), { k1: spki });
    expect(result).toEqual({
      valid: true,
      summary: {
        keyId: 'key_a',
        sessionRef: SESSION,
        owner: 'team-payments',
        cardFingerprint: `sha256:${'c'.repeat(64)}`,
        scope: 'all',
        count: 4,
        allowed: 2,
        refused: 2,
        firstTs: 1767225601,
        lastTs: 1767225604,
        cancellations: 0,
        unresolvedCancellations: [],
      },
    });
  });

  it('rejects a record from another session slotted into the gap it fills', async () => {
    const records = await run(3);
    const bundle = copy(buildRunBundle(records));
    bundle.records[1] = await record(2, { session_ref: OTHER_SESSION });
    expect(await verifyRunBundle(bundle, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'HEADER_MISMATCH', index: 1, field: 'session_ref' }],
    });
  });

  it('rejects a repeated number', async () => {
    const records = await run(3);
    const bundle = copy(buildRunBundle(records));
    bundle.records.splice(2, 0, copy(buildRunBundle(records)).records[1]!);
    expect(bundle.records).toHaveLength(4);
    expect(await verifyRunBundle(bundle, { k1: spki })).toEqual({
      valid: false,
      problems: [
        { reason: 'DUPLICATE_SEQ', seq: 2 },
        { reason: 'OUT_OF_ORDER', index: 2 },
      ],
    });
  });

  it('lists at most 100 missing numbers and does not loop on a huge forged number', async () => {
    const bundle = copy(buildRunBundle([await record(1), await record(Number.MAX_SAFE_INTEGER, { ts: 1767225600 })]));
    const result = await verifyRunBundle(bundle, { k1: spki });
    expect(result.valid).toBe(false);
    if (result.valid) return;
    expect(result.problems).toHaveLength(1);
    const gap = result.problems[0]!;
    expect(gap.reason).toBe('SEQUENCE_GAP');
    if (gap.reason === 'SEQUENCE_GAP') expect(gap.missing).toEqual(Array.from({ length: 100 }, (_, i) => i + 2));
  });

  it('rejects a record the gateway could not number', async () => {
    const bundle = copy(buildRunBundle([await record(1), await record(2)]));
    bundle.records.push(await record(null));
    expect(await verifyRunBundle(bundle, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'NO_SEQUENCE', index: 2 }],
    });
  });

  it('rejects a key it was not given, and a record embedding another key', async () => {
    const bundle = copy(buildRunBundle(await run(1)));
    expect(await verifyRunBundle(bundle, {})).toEqual({
      valid: false,
      problems: [{ reason: 'RECORD_INVALID', index: 0, detail: 'UNKNOWN_KID' }],
    });
    // Inherited names are not keys: a kid of "toString" or "__proto__" finds nothing.
    const proto = copy(bundle);
    proto.records[0]!.payload.kid = '__proto__';
    expect(await verifyRunBundle(proto, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'RECORD_INVALID', index: 0, detail: 'UNKNOWN_KID' }],
    });
    const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const otherSpki = Buffer.from(await crypto.subtle.exportKey('spki', other.publicKey)).toString('base64');
    expect(await verifyRunBundle(bundle, { k1: otherSpki })).toEqual({
      valid: false,
      problems: [{ reason: 'RECORD_INVALID', index: 0, detail: 'KEY_MISMATCH' }],
    });
    // With no embedded key, the trusted key alone decides.
    const bare = copy(bundle);
    delete bare.records[0]!.public_key;
    expect(await verifyRunBundle(bare, { k1: spki })).toMatchObject({ valid: true });
    expect(await verifyRunBundle(bare, { k1: otherSpki })).toEqual({
      valid: false,
      problems: [{ reason: 'RECORD_INVALID', index: 0, detail: 'SIGNATURE_MISMATCH' }],
    });
  });

  it('rejects malformed input without throwing', async () => {
    const good = copy(buildRunBundle(await run(1)));
    expect(await verifyRunBundle(null, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'MALFORMED_BUNDLE' }],
    });
    expect(await verifyRunBundle({ ...good, format: 'other' }, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'MALFORMED_BUNDLE' }],
    });
    expect(await verifyRunBundle({ ...good, version: 2 }, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'UNSUPPORTED_BUNDLE_VERSION' }],
    });
    expect(await verifyRunBundle({ ...good, records: [] }, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'EMPTY' }],
    });
    expect(await verifyRunBundle({ ...good, records: ['x'] }, { k1: spki })).toEqual({
      valid: false,
      problems: [{ reason: 'RECORD_INVALID', index: 0, detail: 'MALFORMED_RECORD' }],
    });
  });
});

describe('examples/run-bundle: make-run-bundle.mjs and verify-run-bundle.mjs', () => {
  const EXAMPLES = resolve(import.meta.dirname, '../../../examples/run-bundle');
  let dir: string;
  let keys: string;

  function node(script: string, ...args: string[]) {
    return spawnSync(process.execPath, [join(EXAMPLES, script), ...args], { encoding: 'utf8' });
  }

  /** Builds a bundle with the make command from a records file, as a client would. */
  async function madeBundle(name: string): Promise<string> {
    const records = await run(4);
    const jsonl = join(dir, `${name}.jsonl`);
    // Out of order, with a record of another session mixed in, as a collected file can be.
    const foreign = await record(1, { session_ref: OTHER_SESSION });
    writeFileSync(
      jsonl,
      [records[3], records[0], foreign, records[2], records[1]].map((r) => JSON.stringify(r)).join('\n'),
    );
    const out = join(dir, `${name}.json`);
    const made = node('make-run-bundle.mjs', jsonl, '--session', SESSION, '--out', out);
    expect(made.stderr).toBe('');
    expect(made.status).toBe(0);
    return out;
  }

  function tamper(file: string, change: (b: RunBundle) => void): void {
    const bundle = JSON.parse(readFileSync(file, 'utf8')) as RunBundle;
    expect(bundle.records).toHaveLength(4);
    change(bundle);
    writeFileSync(file, JSON.stringify(bundle));
  }

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'run-bundle-'));
    keys = join(dir, 'keys');
    mkdirSync(keys);
    writeFileSync(join(keys, 'k1.pub'), `${spki}\n`);
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('verifies a bundle offline against a key directory (exit 0)', async () => {
    const file = await madeBundle('valid');
    const out = node('verify-run-bundle.mjs', file, '--keys', keys);
    expect(out.stderr).toBe('');
    expect(out.status).toBe(0);
    const lines = out.stdout.trim().split('\n');
    expect(lines).toHaveLength(9);
    expect(lines[0]).toBe('VALID: 4 records, numbered 1 to 4, none edited, removed or moved');
    expect(lines[1]).toBe('  key:              key_a');
    expect(lines[2]).toBe('  owner:            team-payments');
    expect(lines[3]).toBe(`  card fingerprint: sha256:${'c'.repeat(64)}`);
    expect(lines[6]).toBe('  forwarded 2, refused 2');
    expect(lines[8]).toBe('  not shown: whether the session made requests after the last record');
  });

  it('fails on an edited record (exit 1)', async () => {
    const file = await madeBundle('edited');
    tamper(file, (b) => {
      b.records[3]!.payload.outcome = 'ALLOWED';
    });
    const out = node('verify-run-bundle.mjs', file, '--keys', keys);
    expect(out.status).toBe(1);
    expect(out.stdout.trim().split('\n')).toEqual([
      'NOT VALID: 1 problem',
      '  - record 4: does not verify (SIGNATURE_MISMATCH)',
    ]);
  });

  it('fails on a removed record (exit 1)', async () => {
    const file = await madeBundle('removed');
    tamper(file, (b) => {
      b.records.splice(2, 1);
    });
    const out = node('verify-run-bundle.mjs', file, '--keys', keys);
    expect(out.status).toBe(1);
    expect(out.stdout.trim().split('\n')).toEqual(['NOT VALID: 1 problem', '  - records missing: number 3']);
  });

  it('fails on reordered records (exit 1)', async () => {
    const file = await madeBundle('reordered');
    tamper(file, (b) => {
      b.records.reverse();
    });
    const out = node('verify-run-bundle.mjs', file, '--keys', keys);
    expect(out.status).toBe(1);
    expect(out.stdout.trim().split('\n')).toEqual(['NOT VALID: 1 problem', '  - record 2: out of order']);
  });

  it("uses the repository's public-keys/ by default, where a key it was not signed with fails", async () => {
    const file = await madeBundle('default-keys');
    const out = node('verify-run-bundle.mjs', file);
    expect(out.status).toBe(1);
    const lines = out.stdout.trim().split('\n');
    expect(lines).toHaveLength(5);
    expect(lines[0]).toBe('NOT VALID: 4 problems');
    for (const line of lines.slice(1)) expect(line).toMatch(/^ {2}- record \d: does not verify \(KEY_MISMATCH\)$/);
  });

  it('exits 2 on bad input', async () => {
    expect(node('verify-run-bundle.mjs').status).toBe(2);
    expect(node('verify-run-bundle.mjs', join(dir, 'missing.json'), '--keys', keys).status).toBe(2);
    const file = await madeBundle('no-key-dir');
    expect(node('verify-run-bundle.mjs', file, '--keys', join(dir, 'no-such-dir')).status).toBe(2);
    const mixed = join(dir, 'mixed.jsonl');
    writeFileSync(
      mixed,
      [await record(1), await record(1, { session_ref: OTHER_SESSION })].map((r) => JSON.stringify(r)).join('\n'),
    );
    const made = node('make-run-bundle.mjs', mixed);
    expect(made.status).toBe(2);
    expect(made.stderr).toContain('records span 2 sessions');
  });
});
