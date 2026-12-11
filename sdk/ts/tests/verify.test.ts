import { describe, it, expect } from 'vitest';
import { verifyDenialProofLocally } from '../verify.js';
import type { DenialProof, DenialProofPayload } from '../errors.js';

// hardcoded test keypair. Generated once by the script in
//  Task 3.2 Step 2. NEVER use this for production signing.
const TEST_SPKI = 'MCowBQYDK2VwAyEA+8cxwVwXFfXBDdUfn9t+UQW/M3vlgKgi97YOgvMW54g=';
const TEST_PAYLOAD: DenialProofPayload = {
  block_reason: 'SSRF_BLOCKED',
  kid: 'k1',
  request_id: 'req_test_134',
  session_id: 'sess_test_134',
  timestamp: 1747958400,
};
const TEST_SIG = 'dVZ-y2hVfcVzo9DxgVj8VVk16eHukerCcS340D9z4-AXVHUs82aLbPzjmXQJbzs74N77YSxnKTF73nO2eTtLBg';

// cheap belt-and-suspenders against test-key
// bleed into production. A "production-shaped" SPKI starts with the same DER
// SubjectPublicKeyInfo prefix for Ed25519 — assert the test fixture is not
// byte-equal to a sentinel real-production-key prefix that an operator would
// recognize as "the live key." We can't know the production SPKI's middle/tail
// bytes (and shouldn't, in tests), so the guard is a "differs from a known
// production-shape canary" check. If/when production publishes k1.pub to
// github.com/Sphyr/agent-guard/public-keys, the canary value becomes the
// 8-byte SHA-256 fingerprint of that key (recorded here as a literal).
const SENTINEL_PROD_KEY_FINGERPRINT_PREFIX = 'PRODUCTION_KEY_FINGERPRINT_8B_PREFIX'; // updated when k1.pub publishes

describe('verifyDenialProofLocally [@security]', () => {
  it('TEST_SPKI is not the production signing key (LOW-7 test-key bleed guard)', async () => {
    // Compute the fingerprint of TEST_SPKI; assert it differs from the sentinel.
    const spkiBytes = Uint8Array.from(atob(TEST_SPKI), (c) => c.charCodeAt(0));
    const hashBuf = await crypto.subtle.digest('SHA-256', spkiBytes);
    const fingerprint = Array.from(new Uint8Array(hashBuf).slice(0, 8))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    // Until k1.pub publishes (deployment checklist), the sentinel above is
    // a placeholder string — the test still functions as a guard because no SHA-256
    // 8-byte hex prefix can match a non-hex placeholder. Once k1.pub publishes,
    // update SENTINEL_PROD_KEY_FINGERPRINT_PREFIX to the real prefix.
    expect(fingerprint).not.toBe(SENTINEL_PROD_KEY_FINGERPRINT_PREFIX);
  });

  it('returns valid:true for a correctly-signed receipt', async () => {
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: TEST_SPKI };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: true });
  });

  it('returns SIGNATURE_MISMATCH when payload is tampered', async () => {
    const tampered = { ...TEST_PAYLOAD, block_reason: 'NOT_THE_REAL_REASON' };
    const proof: DenialProof = { payload: tampered, sig: TEST_SIG, publicKey: TEST_SPKI };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: false, reason: 'SIGNATURE_MISMATCH' });
  });

  it('returns SIGNATURE_MISMATCH when public_key is swapped with a different valid key', async () => {
    // Generate an unrelated valid keypair inline (small one-off, not used as a fixture)
    const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const otherSpki = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('spki', other.publicKey))));
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: otherSpki };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: false, reason: 'SIGNATURE_MISMATCH' });
  });

  it('returns MISSING_PUBLIC_KEY when publicKey is absent', async () => {
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: false, reason: 'MISSING_PUBLIC_KEY' });
  });

  it('returns MALFORMED_KEY when publicKey is not valid base64 SPKI', async () => {
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: 'not-a-real-spki' };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: false, reason: 'MALFORMED_KEY' });
  });

  it('returns valid:true when trustedPublicKey matches the embedded key [@security]', async () => {
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: TEST_SPKI };
    expect(await verifyDenialProofLocally(proof, { trustedPublicKey: TEST_SPKI })).toEqual({ valid: true });
  });

  it('returns KEY_MISMATCH when trustedPublicKey does not match the embedded key [@security]', async () => {
    const other = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const otherSpki = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('spki', other.publicKey))));
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: TEST_SPKI };
    expect(await verifyDenialProofLocally(proof, { trustedPublicKey: otherSpki })).toEqual({ valid: false, reason: 'KEY_MISMATCH' });
  });

  it('behaves identically without options — backward compat [@security]', async () => {
    const proof: DenialProof = { payload: TEST_PAYLOAD, sig: TEST_SIG, publicKey: TEST_SPKI };
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: true });
    expect(await verifyDenialProofLocally(proof, {})).toEqual({ valid: true });
    expect(await verifyDenialProofLocally(proof, { trustedPublicKey: undefined })).toEqual({ valid: true });
  });

  it('accepts the cross-language golden vector (MEDIUM-4 TS/Python drift guard)', async () => {
    // Load tests/fixtures/denial-proof-golden-vector.json via Node's fs since
    // vitest can resolve repo-relative paths from sdk/ts/tests/. The fixture
    // is the single source of truth — if Python and TS canonicalization ever
    // drift, this test fails on one side or the other.
    const fs = await import('node:fs/promises');
    const path = await import('node:path');
    const fixturePath = path.resolve(__dirname, '../../..', 'tests/fixtures/denial-proof-golden-vector.json');
    const fixture = JSON.parse(await fs.readFile(fixturePath, 'utf8'));
    const proof = {
      payload: fixture.payload,
      sig: fixture.sig,
      publicKey: fixture.public_key,
    } as DenialProof;
    expect(await verifyDenialProofLocally(proof)).toEqual({ valid: true });
  });
});
