import { describe, it, expect, beforeAll } from 'vitest';
import { signEd25519, verifyEd25519, SORTED_KEYS, type DenialPayload } from '../../src/lib/crypto';

let pkcs8B64: string;
let spkiB64: string;
const samplePayload: DenialPayload = {
  block_reason: 'SSRF_BLOCKED',
  kid: 'k1',
  request_id: 'req_abc',
  session_id: 'sess_xyz',
  timestamp: 1714215600,
};

beforeAll(async () => {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pk = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  const sp = await crypto.subtle.exportKey('spki', kp.publicKey);
  pkcs8B64 = btoa(String.fromCharCode(...new Uint8Array(pk as ArrayBuffer)));
  spkiB64  = btoa(String.fromCharCode(...new Uint8Array(sp as ArrayBuffer)));
});

describe('signEd25519 [@security]', () => {
  it('returns an 86-char base64url string (no padding)', async () => {
    const sig = await signEd25519(pkcs8B64, samplePayload);
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
  });
});

describe('verifyEd25519 [@security]', () => {
  it('returns true for a valid signature over the same payload with the matching keypair', async () => {
    const sig = await signEd25519(pkcs8B64, samplePayload);
    expect(await verifyEd25519(spkiB64, sig, samplePayload)).toBe(true);
  });

  it('returns false for a tampered payload (timestamp+1)', async () => {
    const sig = await signEd25519(pkcs8B64, samplePayload);
    const tampered: DenialPayload = { ...samplePayload, timestamp: samplePayload.timestamp + 1 };
    expect(await verifyEd25519(spkiB64, sig, tampered)).toBe(false);
  });

  it('returns false for a wrong (different) SPKI public key', async () => {
    const sig = await signEd25519(pkcs8B64, samplePayload);
    // Generate a different keypair
    const kp2 = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const sp2 = await crypto.subtle.exportKey('spki', kp2.publicKey);
    const wrongSpki = btoa(String.fromCharCode(...new Uint8Array(sp2 as ArrayBuffer)));
    expect(await verifyEd25519(wrongSpki, sig, samplePayload)).toBe(false);
  });

  it('returns false (does not throw) for malformed SPKI input', async () => {
    const sig = await signEd25519(pkcs8B64, samplePayload);
    expect(await verifyEd25519('not-real-base64!!', sig, samplePayload)).toBe(false);
  });
});

describe('Canonical JSON ordering [@security]', () => {
  it('produces identical signatures for payloads with keys in different insertion orders', async () => {
    // payload1: alphabetical insertion order
    const payload1: DenialPayload = {
      block_reason: 'SSRF_BLOCKED',
      kid: 'k1',
      request_id: 'req_abc',
      session_id: 'sess_xyz',
      timestamp: 1714215600,
    };
    // payload2: reversed insertion order
    const payload2: DenialPayload = {
      timestamp: 1714215600,
      session_id: 'sess_xyz',
      request_id: 'req_abc',
      kid: 'k1',
      block_reason: 'SSRF_BLOCKED',
    };
    const sig1 = await signEd25519(pkcs8B64, payload1);
    const sig2 = await signEd25519(pkcs8B64, payload2);
    expect(sig1).toBe(sig2);
  });
});

describe('SORTED_KEYS [@security]', () => {
  it("equals exactly ['block_reason', 'kid', 'request_id', 'session_id', 'timestamp'] in that order", () => {
    expect(SORTED_KEYS).toEqual(['block_reason', 'kid', 'request_id', 'session_id', 'timestamp']);
  });
});
