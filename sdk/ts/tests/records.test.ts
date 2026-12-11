import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { verifyRecordLocally, listKeyActivity } from '../verify.js';
import { makeSphyrError, type ActionRecord, type ActionRecordPayload } from '../errors.js';

// Records are signed here the way the gateway signs them (src/lib/records.ts): Ed25519
// over the payload as JSON with sorted keys. The gateway-side test
// (tests/mcp/action-records.test.ts) checks a real pipeline record with this verifier.

const FIELDS = [
  'card_fingerprint',
  'key_id',
  'kid',
  'method',
  'outcome',
  'request_id',
  'rule',
  'ts',
  'upstream_status',
  'url_hash',
  'v',
];

let privateKey: CryptoKey;
let spki: string;
let otherSpki: string;

function b64url(bytes: ArrayBuffer): string {
  return Buffer.from(bytes).toString('base64url');
}

async function sign(payload: Record<string, unknown>, key = privateKey): Promise<string> {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  return b64url(await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode(canonical)));
}

function payloadFor(overrides: Partial<ActionRecordPayload> = {}): ActionRecordPayload {
  return {
    v: 1,
    kid: 'k1',
    outcome: 'ALLOWED',
    rule: null,
    key_id: 'key_a',
    request_id: 'req-1',
    ts: 1767225600,
    method: 'GET',
    url_hash: 'ab'.repeat(32),
    upstream_status: 200,
    card_fingerprint: null,
    ...overrides,
  };
}

async function signed(overrides: Partial<ActionRecordPayload> = {}): Promise<ActionRecord> {
  const payload = payloadFor(overrides);
  return { payload, sig: await sign(payload), public_key: spki };
}

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  privateKey = kp.privateKey;
  spki = Buffer.from(await crypto.subtle.exportKey('spki', kp.publicKey)).toString('base64');
  const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  otherSpki = Buffer.from(await crypto.subtle.exportKey('spki', other.publicKey)).toString('base64');
});

describe('verifyRecordLocally [@security]', () => {
  it('accepts a correctly signed record, with and without a trusted key', async () => {
    const record = await signed();
    expect(await verifyRecordLocally(record)).toEqual({ valid: true });
    expect(await verifyRecordLocally(record, { trustedPublicKey: spki })).toEqual({ valid: true });
  });

  it('rejects a record carrying another key than the trusted one', async () => {
    expect(await verifyRecordLocally(await signed(), { trustedPublicKey: otherSpki })).toEqual({
      valid: false,
      reason: 'KEY_MISMATCH',
    });
  });

  it('rejects a change to any one field', async () => {
    const record = await signed();
    const changes: Record<string, string | number | null> = {
      card_fingerprint: 'sha256:00',
      key_id: 'key_b',
      kid: 'k2',
      method: 'POST',
      outcome: 'REFUSED',
      request_id: 'req-2',
      rule: 'SSRF_BLOCKED',
      ts: 1767225601,
      upstream_status: 500,
      url_hash: 'cd'.repeat(32),
      v: 1, // v is checked separately below: any other value is an unsupported version
    };
    expect(Object.keys(changes).sort()).toEqual(FIELDS);
    const outcomes: string[] = [];
    for (const [field, value] of Object.entries(changes)) {
      if (field === 'v') continue;
      const tampered = { ...record, payload: { ...record.payload, [field]: value } };
      const result = await verifyRecordLocally(tampered);
      outcomes.push(`${field}:${result.valid ? 'valid' : result.reason}`);
    }
    expect(outcomes).toHaveLength(10);
    expect(outcomes.every((o) => o.endsWith(':SIGNATURE_MISMATCH'))).toBe(true);
    const otherVersion = { ...record, payload: { ...record.payload, v: 4 } };
    expect(await verifyRecordLocally(otherVersion)).toEqual({ valid: false, reason: 'UNSUPPORTED_VERSION' });
  });

  it('verifies a version-2 record and refuses one that lacks a version-2 field', async () => {
    const payload = { ...payloadFor(), v: 2, owner: 'team-payments', ancestor_key_id: null };
    expect(await verifyRecordLocally({ payload, sig: await sign(payload), public_key: spki })).toEqual({ valid: true });
    const missing: Array<[string, unknown]> = [];
    for (const field of ['owner', 'ancestor_key_id'] as const) {
      const { [field]: _dropped, ...partial } = payload;
      const result = await verifyRecordLocally({
        payload: partial as never,
        sig: await sign(partial),
        public_key: spki,
      });
      missing.push([field, result]);
    }
    expect(missing).toHaveLength(2);
    for (const [, result] of missing) expect(result).toEqual({ valid: false, reason: 'MISSING_FIELD' });
  });

  it('verifies a version-3 record and refuses one that lacks a version-3 field', async () => {
    const payload = {
      ...payloadFor(),
      v: 3,
      owner: null,
      ancestor_key_id: null,
      session_ref: 'ef'.repeat(32),
      seq: 1,
      scope: 'all',
    };
    expect(await verifyRecordLocally({ payload, sig: await sign(payload), public_key: spki })).toEqual({ valid: true });
    const missing: Array<[string, unknown]> = [];
    for (const field of ['session_ref', 'seq', 'scope'] as const) {
      const { [field]: _dropped, ...partial } = payload;
      const result = await verifyRecordLocally({
        payload: partial as never,
        sig: await sign(partial),
        public_key: spki,
      });
      missing.push([field, result]);
    }
    expect(missing).toHaveLength(3);
    for (const [, result] of missing) expect(result).toEqual({ valid: false, reason: 'MISSING_FIELD' });
  });

  it('keeps verifying a record that carries a field added later (signed like the rest)', async () => {
    // What WP5's owner field looks like on the wire: present and signed.
    const payload = { ...payloadFor(), owner: 'team-payments' };
    const record = { payload, sig: await sign(payload), public_key: spki };
    expect(await verifyRecordLocally(record)).toEqual({ valid: true });
    // Stripping the added field breaks the signature: it cannot be removed silently.
    const { owner: _removed, ...stripped } = payload;
    expect(await verifyRecordLocally({ ...record, payload: stripped })).toEqual({
      valid: false,
      reason: 'SIGNATURE_MISMATCH',
    });
  });

  it('rejects a record missing a version-1 field even when the signature covers what is there', async () => {
    const { card_fingerprint: _dropped, ...payload } = payloadFor();
    const record = { payload, sig: await sign(payload), public_key: spki };
    expect(await verifyRecordLocally(record)).toEqual({ valid: false, reason: 'MISSING_FIELD' });
  });

  it('rejects malformed input without throwing', async () => {
    const good = await signed();
    expect(await verifyRecordLocally(null)).toEqual({ valid: false, reason: 'MALFORMED_RECORD' });
    expect(await verifyRecordLocally('record')).toEqual({ valid: false, reason: 'MALFORMED_RECORD' });
    expect(await verifyRecordLocally({ payload: good.payload })).toEqual({ valid: false, reason: 'MALFORMED_RECORD' });
    expect(await verifyRecordLocally({ ...good, payload: { ...good.payload, rule: { nested: 1 } } })).toEqual({
      valid: false,
      reason: 'MALFORMED_RECORD',
    });
    expect(await verifyRecordLocally({ ...good, public_key: undefined })).toEqual({
      valid: false,
      reason: 'MISSING_PUBLIC_KEY',
    });
    expect(await verifyRecordLocally({ ...good, public_key: 'not-a-key' })).toEqual({
      valid: false,
      reason: 'MALFORMED_KEY',
    });
    expect(await verifyRecordLocally({ ...good, sig: '***' })).toEqual({ valid: false, reason: 'MALFORMED_SIG' });
  });
});

describe('listKeyActivity [@security]', () => {
  it('returns only verified records for the key, oldest first, and lists the failures', async () => {
    const later = await signed({ request_id: 'req-3', ts: 1767225700 });
    const earlier = await signed({ request_id: 'req-1', ts: 1767225600 });
    const refused = await signed({ request_id: 'req-2', ts: 1767225650, outcome: 'REFUSED', rule: 'SSRF_BLOCKED' });
    const otherKey = await signed({ key_id: 'key_b', request_id: 'req-b' });
    const forged = await signed({ request_id: 'req-forged' });
    forged.payload = { ...forged.payload, upstream_status: 204 };

    const activity = await listKeyActivity([later, otherKey, forged, earlier, null, 'x', refused], 'key_a');
    expect(activity.keyId).toBe('key_a');
    expect(activity.records.map((r) => r.payload.request_id)).toEqual(['req-1', 'req-2', 'req-3']);
    expect(activity.rejected).toHaveLength(1);
    expect(activity.rejected[0]!.reason).toBe('SIGNATURE_MISMATCH');
  });
});

describe('makeSphyrError carries the refusal record', () => {
  it('passes a well-shaped record through and drops a malformed one', async () => {
    const record = await signed({ outcome: 'REFUSED', rule: 'SSRF_BLOCKED', upstream_status: null });
    const err = makeSphyrError({ error: 'blocked', code: 'SSRF_BLOCKED', record });
    expect(err.record).toEqual(record);
    const bad = makeSphyrError({ error: 'blocked', code: 'SSRF_BLOCKED', record: 'nope' as unknown as ActionRecord });
    expect(bad.record).toBeUndefined();
  });
});

describe('examples/local-quickstart/list-key-activity.mjs', () => {
  const SCRIPT = resolve(import.meta.dirname, '../../../examples/local-quickstart/list-key-activity.mjs');
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'records-'));
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function run(file: string, ...args: string[]) {
    return spawnSync(process.execPath, [SCRIPT, file, ...args], { encoding: 'utf8' });
  }

  it('lists one key from a records file alone', async () => {
    const forwarded = await signed({ request_id: 'req-fwd', ts: 1767225600 });
    const refused = await signed({
      request_id: 'req-ref',
      ts: 1767225660,
      outcome: 'REFUSED',
      rule: 'DESTINATION_NOT_ALLOWED',
      upstream_status: null,
    });
    const file = join(dir, 'one-key.jsonl');
    writeFileSync(file, [refused, forwarded].map((r) => JSON.stringify(r)).join('\n') + '\n');

    const out = run(file, '--trusted-key', spki);
    expect(out.stderr).toBe('');
    expect(out.status).toBe(0);
    const lines = out.stdout.trim().split('\n');
    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe('Key key_a: 2 verified, 0 rejected');
    expect(lines[1]).toContain('2026-01-01T00:00:00.000Z  ALLOWED');
    expect(lines[1]).toContain('status 200');
    expect(lines[1]).toContain('request req-fwd');
    expect(lines[2]).toContain('REFUSED');
    expect(lines[2]).toContain('rule DESTINATION_NOT_ALLOWED');
  });

  it('reports a tampered record and exits 1', async () => {
    const tampered = await signed({ request_id: 'req-t' });
    tampered.payload = { ...tampered.payload, method: 'DELETE' };
    const file = join(dir, 'tampered.jsonl');
    writeFileSync(file, JSON.stringify(tampered) + '\n');
    const out = run(file);
    expect(out.status).toBe(1);
    expect(out.stdout).toContain('Key key_a: 0 verified, 1 rejected');
    expect(out.stdout).toContain('REJECTED (SIGNATURE_MISMATCH)  request req-t');
  });

  it('asks for --key when the file names more than one key', async () => {
    const file = join(dir, 'two-keys.jsonl');
    const lines = [await signed(), await signed({ key_id: 'key_b' })].map((r) => JSON.stringify(r));
    writeFileSync(file, lines.join('\n') + '\n');
    const out = run(file);
    expect(out.status).toBe(2);
    expect(out.stderr).toContain('choose one with --key');
    const chosen = run(file, '--key', 'key_b');
    expect(chosen.status).toBe(0);
    expect(chosen.stdout).toContain('Key key_b: 1 verified, 0 rejected');
  });
});
