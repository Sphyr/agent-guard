"""
AUTH-08 cross-SDK byte-parity gate — Python side.

Inputs MUST exactly match tests/sdk/handshake_parity.test.ts byte-for-byte
(canonical fixture constants). The payload construction mirrors the AUTH-08 handshake:

  payload = f"{key_id}:{agent_id}:{ts}:{client_nonce}"
  sig = hmac.new(signing_secret.encode('utf-8'), payload.encode('utf-8'), sha256).hexdigest()

Recorded digest captured ONCE from the TS side during plan 135-02 execution:
  RECORDED_TS_DIGEST = 'aa35cf0aa2cd525c93ffca76870b8486133602b17bb7a7b614d2911a67bc8e0a'

Two-side parity gate:
- A Python-side mutation that changes build_handshake_sig() output produces a
  different digest, causing THIS test to fail.
- A TS-side mutation that changes signHmac() output fails the TS-side test
  (which asserts against the same RECORDED_HANDSHAKE_DIGEST).
"""
from __future__ import annotations

import hashlib
import hmac as _hmac

# Canonical fixture — MUST match tests/sdk/handshake_parity.test.ts byte-for-byte
SIGNING_SECRET = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
KEY_ID = '550e8400-e29b-41d4-a716-446655440000'
AGENT_ID = 'test-agent-01'
TS = '1700000000'
CLIENT_NONCE = '6ba7b810-9dad-11d1-80b4-00c04fd430c8'

# Recorded digest from the TS run (plan 135-02 execution).
# Equals: HMAC-SHA256(signing_secret, "550e8400-e29b-41d4-a716-446655440000:test-agent-01:1700000000:6ba7b810-9dad-11d1-80b4-00c04fd430c8").hex()
RECORDED_TS_DIGEST = 'aa35cf0aa2cd525c93ffca76870b8486133602b17bb7a7b614d2911a67bc8e0a'


def build_handshake_sig(key_id: str, agent_id: str, ts: str, client_nonce: str, signing_secret: str) -> str:
    """Build the AUTH-08 handshake HMAC-SHA256 signature.

    Payload: key_id:agent_id:ts:client_nonce (colon-joined, no body/headers hashing).
    Returns lowercase hex digest (64 chars).
    """
    payload = f"{key_id}:{agent_id}:{ts}:{client_nonce}"
    return _hmac.new(
        signing_secret.encode('utf-8'),
        payload.encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()


def test_handshake_parity_matches_ts_digest() -> None:
    """Python HMAC of the canonical AUTH-08 payload must match the TS recorded digest."""
    sig = build_handshake_sig(KEY_ID, AGENT_ID, TS, CLIENT_NONCE, SIGNING_SECRET)
    assert sig == RECORDED_TS_DIGEST, (
        f"Digest mismatch: Python={sig!r} vs TS={RECORDED_TS_DIGEST!r}\n"
        "Either signHmac() in TS or build_handshake_sig() in Python has drifted."
    )
    assert len(sig) == 64
    assert sig == sig.lower()


def test_handshake_sig_hex_format() -> None:
    """Signature must be 64 lowercase hex characters."""
    sig = build_handshake_sig(KEY_ID, AGENT_ID, TS, CLIENT_NONCE, SIGNING_SECRET)
    assert len(sig) == 64
    assert sig == sig.lower()
    assert all(c in '0123456789abcdef' for c in sig)


def test_handshake_sig_payload_field_order() -> None:
    """Changing any payload field produces a different signature (field isolation)."""
    base = build_handshake_sig(KEY_ID, AGENT_ID, TS, CLIENT_NONCE, SIGNING_SECRET)
    # Swap key_id and agent_id positions — must differ (order matters)
    swapped = build_handshake_sig(AGENT_ID, KEY_ID, TS, CLIENT_NONCE, SIGNING_SECRET)
    assert base != swapped, "Field order must be load-bearing: key_id:agent_id:ts:client_nonce"
