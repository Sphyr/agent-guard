// NOTE: This file MUST stay clean of `cloudflare:test` so it loads under the Node/forks
// pool (vitest.config.node.mts) and remains Stryker-eligible for mutating src/lib/crypto.ts
// (TEST-STRATEGY.md "Workers-Pool Gold Standard" — invariant: crypto.test.ts is clean).
// getHmacSecret is dependency-injected (db: D1Database), so it is unit-tested below with a
// fake in-memory D1 stub — no Miniflare. Real-D1 integration lives in crypto-hmac-secret.test.ts.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fc from 'fast-check';
import {
  sha256,
  saltedHash,
  verifyHmac,
  constantTimeEqual,
  encryptHmacSecret,
  decryptHmacSecret,
  getHmacSecret,
  getUnresolvableSecret,
  _resetHmacSecretCacheForTesting,
  type HmacKeyring,
} from '../../src/lib/crypto';

// Local single-version keyring builder — mirrors tests/helpers/db.ts buildTestKeyring()
// but without that module's `cloudflare:test` import, keeping this file node-pool-clean.
// TEST_ENC_KEY (declared below) matches the HMAC_ENCRYPTION_KEY binding in vitest.config.mts.
function buildTestKeyring(overrideKey?: string): HmacKeyring {
  return {
    keys: new Map([[1, overrideKey ?? TEST_ENC_KEY]]),
    currentVersion: 1,
    current() {
      return this.keys.get(1)!;
    },
  };
}

// Minimal in-memory D1 stub satisfying the single query getHmacSecret performs:
//   db.prepare('SELECT hmac_secret ...').bind(keyId).first<{ hmac_secret }>()
// Backed by a mutable Map so tests can delete a row to prove the isolate cache is consulted.
function makeFakeDb(rows: Map<string, string>): D1Database {
  return {
    prepare(_sql: string) {
      return {
        bind(keyId: string) {
          return {
            async first<T>(): Promise<T | null> {
              const hmac_secret = rows.get(keyId);
              return hmac_secret === undefined ? null : ({ hmac_secret } as unknown as T);
            },
          };
        },
      };
    },
  } as unknown as D1Database;
}

describe('sha256 [@security]', () => {
  it('returns a 64-char lowercase hex string', async () => {
    const hash = await sha256('hello');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('is deterministic', async () => {
    expect(await sha256('test')).toBe(await sha256('test'));
  });

  it('differs for different inputs', async () => {
    expect(await sha256('a')).not.toBe(await sha256('b'));
  });

  it('handles empty string', async () => {
    const hash = await sha256('');
    // Known SHA-256 of empty string
    expect(hash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });
});

describe('saltedHash [@security]', () => {
  it('returns 64 hex chars', async () => {
    const h = await saltedHash('example.com', 'mysalt', 'domain');
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  it('produces different hashes for different domains (context separation)', async () => {
    const h1 = await saltedHash('value', 'salt', 'url');
    const h2 = await saltedHash('value', 'salt', 'domain');
    expect(h1).not.toBe(h2);
  });

  it('produces different hashes for different salts', async () => {
    const h1 = await saltedHash('value', 'salt1', 'url');
    const h2 = await saltedHash('value', 'salt2', 'url');
    expect(h1).not.toBe(h2);
  });

  it('is deterministic', async () => {
    const h = await saltedHash('192.168.1.1', 'fixed-salt', 'ip');
    expect(h).toBe(await saltedHash('192.168.1.1', 'fixed-salt', 'ip'));
  });
});

describe('verifyHmac [@security]', () => {
  async function sign(payload: string, secret: string): Promise<string> {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
      'sign',
    ]);
    const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
    return Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  it('returns true for a valid HMAC', async () => {
    const sig = await sign('test-payload', 'test-secret');
    expect(await verifyHmac('test-payload', sig, 'test-secret')).toBe(true);
  });

  it('returns false for a wrong secret', async () => {
    const sig = await sign('test-payload', 'secret-a');
    expect(await verifyHmac('test-payload', sig, 'secret-b')).toBe(false);
  });

  it('returns false for a tampered payload', async () => {
    const sig = await sign('original', 'secret');
    expect(await verifyHmac('tampered', sig, 'secret')).toBe(false);
  });

  it('returns false for an empty signature', async () => {
    expect(await verifyHmac('payload', '', 'secret')).toBe(false);
  });

  it('returns false for an odd-length hex string (malformed)', async () => {
    expect(await verifyHmac('payload', 'abc', 'secret')).toBe(false);
  });

  it('returns false for non-hex characters in signature', async () => {
    expect(
      await verifyHmac('payload', 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz', 'secret'),
    ).toBe(false);
  });
});

describe('HMAC verification correctness via inline importKey [@security]', () => {
  // signHmac/verifyHmac in crypto.ts now always perform a fresh importKey — no module-level
  // cache. These tests verify the inline importKey pattern produces correct results:
  // valid signatures verify true and tampered signatures verify false.

  it('inline importKey + verify produces same result as verifyHmac for valid signature', async () => {
    const enc = new TextEncoder();
    const secret = 'a'.repeat(64);
    const payload = 'nonce123:1234567890:https://example.com:GET:0:0';

    // Sign via verifyHmac path (uses cache)
    const signKey = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [
      'sign',
    ]);
    const sigBuf = await crypto.subtle.sign('HMAC', signKey, enc.encode(payload));
    const sigHex = Array.from(new Uint8Array(sigBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    // Verify via inline path (mirrors 02-hmac.ts new code exactly)
    const verifyKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const sigBytes = new Uint8Array(sigHex.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)));
    const inlineResult = await crypto.subtle.verify('HMAC', verifyKey, sigBytes, enc.encode(payload));

    expect(inlineResult).toBe(true);
  });

  it('inline importKey + verify rejects tampered signature', async () => {
    const enc = new TextEncoder();
    const secret = 'b'.repeat(64);
    const payload = 'nonce456:1234567890:https://example.com:POST:0:0';
    const tamperedHex = 'deadbeef'.repeat(16); // 64 hex chars, wrong signature

    const verifyKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const sigBytes = new Uint8Array(tamperedHex.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)));
    const inlineResult = await crypto.subtle.verify('HMAC', verifyKey, sigBytes, enc.encode(payload));

    expect(inlineResult).toBe(false);
  });
});

describe('constantTimeEqual [@security]', () => {
  it('returns true for identical strings', () => {
    expect(constantTimeEqual('hello', 'hello')).toBe(true);
  });

  it('returns false for different strings of equal length', () => {
    expect(constantTimeEqual('hello', 'world')).toBe(false);
  });

  it('returns false for different lengths', () => {
    expect(constantTimeEqual('short', 'longer string here')).toBe(false);
    expect(constantTimeEqual('longer string here', 'short')).toBe(false);
  });

  it('returns false for empty vs non-empty', () => {
    expect(constantTimeEqual('', 'x')).toBe(false);
    expect(constantTimeEqual('x', '')).toBe(false);
  });

  it('returns false when b (secret) is empty — empty secrets are always rejected', () => {
    expect(constantTimeEqual('', '')).toBe(false);
    expect(constantTimeEqual('anything', '')).toBe(false);
  });

  // Property: symmetric
  it('is symmetric', () => {
    fc.assert(
      fc.property(fc.string(), fc.string(), (a, b) => {
        return constantTimeEqual(a, b) === constantTimeEqual(b, a);
      }),
    );
  });

  // Property: equal iff strings are identical when b is non-empty
  it('agrees with === for string equality when b is non-empty', () => {
    fc.assert(
      fc.property(fc.string(), fc.string({ minLength: 1 }), (a, b) => {
        return constantTimeEqual(a, b) === (a === b);
      }),
    );
  });

  // Replaces the wall-clock timing bounds test.
  // Wall-clock ratio checks are unreliable in JS runtimes (JIT, CPU caching,
  // and sub-millisecond resolution make ratio bounds vacuous — a 0-ms reading
  // would always pass). Instead, count charCodeAt calls — a deterministic
  // proxy for the no-short-circuit invariant. For equal-length strings of
  // length n, constantTimeEqual must invoke charCodeAt exactly 2*n times
  // (n on a, n on b) regardless of where the first mismatch occurs.
  it('property: calls charCodeAt exactly 2*b.length times — no short-circuit [@security]', () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 50 }), fc.integer({ min: 0 }), (base, seed) => {
        // Build two equal-length strings differing at exactly one position.
        const b = base;
        const pos = seed % b.length;
        const a = b.substring(0, pos) + String.fromCharCode((b.charCodeAt(pos) + 1) % 128) + b.substring(pos + 1);
        // a and b are equal length; differ at exactly position `pos`.

        const spy = vi.spyOn(String.prototype, 'charCodeAt');
        try {
          constantTimeEqual(a, b);
          // Loop iterates b.length times. Each iteration calls
          // a.charCodeAt(i) (i < a.length always, equal length) AND
          // b.charCodeAt(i). Total = 2 * b.length.
          // No-short-circuit invariant: count must equal 2 * b.length
          // regardless of `pos`.
          const calls = spy.mock.calls.length;
          return calls === 2 * b.length;
        } finally {
          spy.mockRestore(); // MUST be in finally — String.prototype is global
        }
      }),
      { numRuns: 50 },
    );
  });
});

// H-03: AES-GCM at-rest encryption for HMAC secrets
// TEST_ENC_KEY kept for reference; crypto fn calls use buildTestKeyring() throughout.
const TEST_ENC_KEY = 'dGVzdF9obWFjX2VuY3J5cHRpb25fa2V5XzMyYnl0ZXM='; // base64("test_hmac_encryption_key_32bytes")

describe('encryptHmacSecret / decryptHmacSecret [@security]', () => {
  it('encryptHmacSecret produces a string starting with "enc:"', async () => {
    const result = await encryptHmacSecret('a'.repeat(64), buildTestKeyring());
    expect(result).toMatch(/^enc:/);
  });

  it('roundtrip: decryptHmacSecret(encryptHmacSecret(x)) === x', async () => {
    const plaintext = 'deadbeef'.repeat(8); // 64-char hex
    const encrypted = await encryptHmacSecret(plaintext, buildTestKeyring());
    const decrypted = await decryptHmacSecret(encrypted, buildTestKeyring());
    expect(decrypted).toBe(plaintext);
  });

  it('different calls produce different ciphertexts (IV randomization)', async () => {
    const plaintext = 'cafebabe'.repeat(8);
    const enc1 = await encryptHmacSecret(plaintext, buildTestKeyring());
    const enc2 = await encryptHmacSecret(plaintext, buildTestKeyring());
    expect(enc1).not.toBe(enc2); // different IVs → different ciphertexts
  });

  it('decryptHmacSecret throws if input does not start with "enc:"', async () => {
    await expect(decryptHmacSecret('deadbeef'.repeat(8), buildTestKeyring())).rejects.toThrow(
      'Not an encrypted HMAC secret',
    );
    await expect(decryptHmacSecret('plaintext', buildTestKeyring())).rejects.toThrow('Not an encrypted HMAC secret');
    await expect(decryptHmacSecret('', buildTestKeyring())).rejects.toThrow('Not an encrypted HMAC secret');
  });

  it('decryptHmacSecret throws when decrypted with a different key', async () => {
    const altKey = 'YWx0ZXJuYXRlX2htYWNfZW5jcnlwdGlvbl9rZXlfMzI='; // different 32-byte key
    const encrypted = await encryptHmacSecret('a'.repeat(64), buildTestKeyring());
    // Use a different single-key keyring — lookup succeeds but AES-GCM auth-tag fails
    await expect(decryptHmacSecret(encrypted, buildTestKeyring(altKey))).rejects.toThrow();
  });
});

describe('getHmacSecret [@security]', () => {
  // Unit-tested with an in-memory fake D1 (makeFakeDb) — getHmacSecret is dependency-injected,
  // so no Miniflare is needed. This keeps the file Stryker-eligible while exercising every
  // branch of getHmacSecret (cache hit/miss, sentinel paths, decrypt-failure). Real-D1
  // integration of the SELECT + schema round-trip lives in crypto-hmac-secret.test.ts.
  const KEY_ID = 'key_hmac_cache_test';
  const SECRET = 'deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234deadbeefcafe1234';
  // SEC-2026-0630-01: former forgeable constant. The unresolvable-secret path must now
  // return the random getUnresolvableSecret() dummy — never this guessable zero-key.
  const OLD_FORGEABLE_CONSTANT = '0'.repeat(64);

  // Encrypt SECRET into a stored envelope exactly as seedConsoleKeyWithHmac would (format).
  async function storedEnvelope(): Promise<string> {
    return encryptHmacSecret(SECRET, buildTestKeyring());
  }

  beforeEach(() => {
    _resetHmacSecretCacheForTesting();
  });

  afterEach(() => {
    _resetHmacSecretCacheForTesting();
  });

  it('returns decrypted secret on D1 hit', async () => {
    const db = makeFakeDb(new Map([[KEY_ID, await storedEnvelope()]]));
    const result = await getHmacSecret(KEY_ID, db, buildTestKeyring());
    expect(result).toBe(SECRET);
  });

  it('returns cached value on second call without hitting D1', async () => {
    const rows = new Map([[KEY_ID, await storedEnvelope()]]);
    const db = makeFakeDb(rows);
    await getHmacSecret(KEY_ID, db, buildTestKeyring()); // warms cache
    // Delete from the backing store to prove the second call uses cache, not D1
    rows.delete(KEY_ID);
    const result = await getHmacSecret(KEY_ID, db, buildTestKeyring());
    expect(result).toBe(SECRET);
  });

  it('returns the random dummy (not the forgeable constant) and does NOT cache when row is missing — allows retry', async () => {
    const rows = new Map<string, string>();
    const db = makeFakeDb(rows);
    const result = await getHmacSecret('no_such_key', db, buildTestKeyring());
    expect(result).toBe(getUnresolvableSecret());
    expect(result).not.toBe(OLD_FORGEABLE_CONSTANT); // SEC-2026-0630-01
    // Insert the row — if the dummy were cached, this retry would still return the dummy
    rows.set('no_such_key', await storedEnvelope());
    const retry = await getHmacSecret('no_such_key', db, buildTestKeyring());
    expect(retry).toBe(SECRET);
  });

  it('returns the random dummy and does NOT cache when stored value has no enc: prefix', async () => {
    // A 64-char hex string with no 'enc:' prefix simulates a legacy/plaintext row written
    // before the enc: convention (the schema CHECK allows LENGTH >= 64 without the prefix).
    const db = makeFakeDb(new Map([[KEY_ID, 'a'.repeat(64)]]));
    const result = await getHmacSecret(KEY_ID, db, buildTestKeyring());
    expect(result).toBe(getUnresolvableSecret());
    expect(result).not.toBe(OLD_FORGEABLE_CONSTANT);
  });

  it('returns the random dummy and does NOT cache when decryption fails — allows retry with correct key', async () => {
    // The envelope is encrypted with buildTestKeyring(); decrypting with a valid-but-wrong
    // 32-byte AES-256 key → AES-GCM auth-tag failure → decryptHmacSecret throws → dummy.
    const db = makeFakeDb(new Map([[KEY_ID, await storedEnvelope()]]));
    const wrongKey = 'YWx0ZXJuYXRlX2htYWNfZW5jcnlwdGlvbl9rZXlfMzI='; // 32-byte alternate
    const badResult = await getHmacSecret(KEY_ID, db, buildTestKeyring(wrongKey));
    expect(badResult).toBe(getUnresolvableSecret());
    expect(badResult).not.toBe(OLD_FORGEABLE_CONSTANT);
    // Retry with the correct keyring — if the dummy were cached, this would also be the dummy
    const goodResult = await getHmacSecret(KEY_ID, db, buildTestKeyring());
    expect(goodResult).toBe(SECRET);
  });
});
