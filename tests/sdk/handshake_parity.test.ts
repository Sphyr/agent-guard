// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { describe, it, expect } from 'vitest';
import { signHmac } from '../../src/lib/crypto';

/**
 * AUTH-08 cross-SDK byte-parity gate — TS side.
 *
 * Inputs MUST exactly match
 * `sdk/python/tests/test_handshake_parity.py::test_handshake_parity_matches_ts_digest`
 * (canonical fixture constants). The payload construction mirrors the AUTH-08 handshake:
 *
 *   payload = `${key_id}:${agent_id}:${ts}:${client_nonce}` (colon-joined, no body/headers hashing)
 *   sig = signHmac(payload, signing_secret)  // lowercase hex HMAC-SHA256
 *
 * Recorded digest captured ONCE during plan 135-02 execution by running:
 *
 *   node -e "
 *   const crypto = require('crypto');
 *   const signing_secret = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
 *   const key_id = '550e8400-e29b-41d4-a716-446655440000';
 *   const agent_id = 'test-agent-01';
 *   const ts = '1700000000';
 *   const client_nonce = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
 *   const payload = key_id + ':' + agent_id + ':' + ts + ':' + client_nonce;
 *   console.log(crypto.createHmac('sha256', signing_secret).update(payload).digest('hex'));
 *   "
 *
 * Two-side parity gate:
 * - A TS-side mutation that changes signHmac() output produces a different digest,
 *   causing THIS test to fail.
 * - A Python-side mutation that breaks parity with TS fails the Python-side test
 *   (which asserts against the same RECORDED_HANDSHAKE_DIGEST).
 *
 * @security
 */
describe('TS ↔ Python handshake HMAC parity [@security]', () => {
  // Recorded from plan 135-02 execution — captured once by running the Node.js
  // HMAC computation above. If this digest changes, either signHmac() in TS
  // or build_handshake_sig() in Python has drifted; one of the two tests will fail.
  const RECORDED_HANDSHAKE_DIGEST = 'aa35cf0aa2cd525c93ffca76870b8486133602b17bb7a7b614d2911a67bc8e0a';

  it('produces the correct HMAC for the canonical AUTH-08 handshake fixture', async () => {
    // Canonical fixture — MUST match sdk/python/tests/test_handshake_parity.py byte-for-byte
    const signing_secret = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    const key_id = '550e8400-e29b-41d4-a716-446655440000';
    const agent_id = 'test-agent-01';
    const ts = '1700000000';
    const client_nonce = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';

    // AUTH-08 payload: colon-join of the four handshake fields.
    // No body/headers hashing — this is a simpler payload than the sphyr_net request sig.
    const payload = `${key_id}:${agent_id}:${ts}:${client_nonce}`;

    // signHmac(payload, secret) — argument order: (payload, secret) per crypto.ts:24
    const sigTs = await signHmac(payload, signing_secret);

    expect(sigTs.toLowerCase()).toBe(RECORDED_HANDSHAKE_DIGEST);
    expect(sigTs).toMatch(/^[0-9a-f]{64}$/);
  });

  it('buildHandshakeSig helper produces the same digest as the inline signHmac call', async () => {
    // Verifies that tests/helpers/hmac.ts buildHandshakeSig() is a consistent
    // wrapper — not a separate implementation that could drift from signHmac directly.
    const { buildHandshakeSig } = await import('../helpers/hmac');

    const signing_secret = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    const key_id = '550e8400-e29b-41d4-a716-446655440000';
    const agent_id = 'test-agent-01';
    const ts = '1700000000';
    const client_nonce = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';

    const sigHelper = await buildHandshakeSig(key_id, agent_id, ts, client_nonce, signing_secret);

    expect(sigHelper.toLowerCase()).toBe(RECORDED_HANDSHAKE_DIGEST);
    expect(sigHelper).toMatch(/^[0-9a-f]{64}$/);
  });
});
