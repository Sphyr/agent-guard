// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, expect, it, beforeAll } from 'vitest';
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import app from '../../src/api-entry';
import { signEd25519, type DenialPayload } from '../../src/lib/crypto';

async function callSigningKey(): Promise<Response> {
  const req = new Request('http://localhost/.well-known/sphyr-signing-key.json');
  const ctx = createExecutionContext();
  const res = await app.fetch(req, env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

async function callVerifyDenial(body: unknown, spki?: string): Promise<Response> {
  const req = new Request('http://localhost/v1/verify-denial', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '127.0.0.1' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const ctx = createExecutionContext();
  // The server verifies against the key it publishes (DENIAL_PUBLIC_KEY_SPKI), so tests that
  // sign with their own keypair publish that key for the request.
  const res = await app.fetch(req, spki === undefined ? env : { ...env, DENIAL_PUBLIC_KEY_SPKI: spki }, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

describe('GET /.well-known/sphyr-signing-key.json [@security]', () => {
  it('returns JWK-adjacent shape with kid, alg, kty, crv, x', async () => {
    const res = await callSigningKey();
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.kid).toBe('k1');
    expect(body.alg).toBe('Ed25519');
    expect(body.kty).toBe('OKP');
    expect(body.crv).toBe('Ed25519');
    expect(body.x).toBe(env.DENIAL_PUBLIC_KEY_X);
  });

  it('sets Access-Control-Allow-Origin: * and Cache-Control max-age=3600', async () => {
    const res = await callSigningKey();
    expect(res.headers.get('Access-Control-Allow-Origin')).toBe('*');
    expect(res.headers.get('Cache-Control') ?? '').toMatch(/max-age=3600/);
  });
});

describe('POST /v1/verify-denial [@security]', () => {
  let testPkcs8B64: string;
  let testSpkiB64: string;
  let wrongSpkiB64: string;
  const samplePayload: DenialPayload = {
    block_reason: 'SSRF_BLOCKED',
    kid: 'k1',
    request_id: 'req_test_abc',
    session_id: 'sess_test_xyz',
    timestamp: 1714215600,
  };

  beforeAll(async () => {
    const kp1 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const pk = await crypto.subtle.exportKey('pkcs8', kp1.privateKey) as ArrayBuffer;
    const sp = await crypto.subtle.exportKey('spki', kp1.publicKey) as ArrayBuffer;
    testPkcs8B64 = btoa(String.fromCharCode(...new Uint8Array(pk)));
    testSpkiB64  = btoa(String.fromCharCode(...new Uint8Array(sp)));

    // Different keypair for "wrong key" test
    const kp2 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const sp2 = await crypto.subtle.exportKey('spki', kp2.publicKey) as ArrayBuffer;
    wrongSpkiB64 = btoa(String.fromCharCode(...new Uint8Array(sp2)));
  });

  it('returns { valid: true, verified_at } for a proof signed with the published key', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig, public_key: testSpkiB64 }, testSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(true);
    expect(body.verified_at as string).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  });

  it('accepts a request without public_key and verifies against the published key', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig }, testSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(true);
  });

  it('rejects a forged proof signed with an attacker key, even when the attacker supplies that key', async () => {
    // The attacker signs with their own keypair and sends their own public key.
    // The server publishes a different key, so the proof must not verify.
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig, public_key: testSpkiB64 }, wrongSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('public_key is not the key this server publishes for this kid.');
  });

  it('rejects a forged proof signed with an attacker key when no public_key is supplied', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig }, wrongSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('Signature verification failed.');
  });

  it('rejects a proof whose kid this server does not publish', async () => {
    const payload = { ...samplePayload, kid: 'k9' };
    const sig = await signEd25519(testPkcs8B64, payload);
    const res = await callVerifyDenial({ payload, sig }, testSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('Unknown key id.');
  });

  it('returns { valid: false } for tampered payload (timestamp altered)', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const tampered = { ...samplePayload, timestamp: samplePayload.timestamp + 1 };
    const res = await callVerifyDenial({ payload: tampered, sig }, testSpkiB64);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('Signature verification failed.');
  });

  it('returns { valid: false } when the published key is malformed (no exception bubbles up)', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig }, 'not-real-base64-spki!!');
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
  });

  it('returns 400 when public_key is present but not a string', async () => {
    const sig = await signEd25519(testPkcs8B64, samplePayload);
    const res = await callVerifyDenial({ payload: samplePayload, sig, public_key: 42 }, testSpkiB64);
    expect(res.status).toBe(400);
    const body = await res.json() as Record<string, unknown>;
    expect(body.error).toBe('Malformed request body.');
  });

  it('returns 400 for body missing required fields', async () => {
    const res = await callVerifyDenial({ payload: { block_reason: 'X' }, sig: 'abc', public_key: testSpkiB64 });
    expect(res.status).toBe(400);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('Malformed request body.');
  });

  it('returns 400 for invalid JSON body', async () => {
    const res = await callVerifyDenial('not json {{');
    expect(res.status).toBe(400);
    const body = await res.json() as Record<string, unknown>;
    expect(body.valid).toBe(false);
    expect(body.error).toBe('Invalid JSON body.');
  });
});
