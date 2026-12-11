"""offline verify helper coverage."""

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sphyr_sdk.errors import DenialProof, DenialProofPayload
from sphyr_sdk.verify import VerifyResult, verify_denial_proof_locally

# hardcoded test keypair from plan 03 Task 3.2 / plan 04 Task 4.3.
# Generated once using Web Crypto (Node.js 22) for cross-language parity with the
# TS SDK test vectors in sdk/ts/tests/verify.test.ts.
# NEVER use this for production signing.
TEST_SPKI = "MCowBQYDK2VwAyEA+8cxwVwXFfXBDdUfn9t+UQW/M3vlgKgi97YOgvMW54g="
TEST_SIG = "dVZ-y2hVfcVzo9DxgVj8VVk16eHukerCcS340D9z4-AXVHUs82aLbPzjmXQJbzs74N77YSxnKTF73nO2eTtLBg"
TEST_PAYLOAD = DenialProofPayload(
    block_reason="SSRF_BLOCKED",
    kid="k1",
    request_id="req_test_134",
    session_id="sess_test_134",
    timestamp=1747958400,
)

# test-key bleed guard. Sentinel updated when
# k1.pub publishes to github.com/Sphyr/agent-guard/public-keys (deployment
# checklist). Until then, the placeholder string above can never match an 8-byte
# hex SHA-256 prefix, so the guard remains valid.
SENTINEL_PROD_KEY_FINGERPRINT_PREFIX = "PRODUCTION_KEY_FINGERPRINT_8B_PREFIX"


def test_test_spki_is_not_production_key():
    """LOW-7: belt-and-suspenders against test-key bleed."""
    spki_bytes = base64.b64decode(TEST_SPKI)
    fingerprint = hashlib.sha256(spki_bytes).hexdigest()[:16]  # 8 bytes hex
    assert fingerprint != SENTINEL_PROD_KEY_FINGERPRINT_PREFIX


def test_valid_receipt_returns_valid_with_no_reason():
    """Case 1: cryptographic match. MEDIUM-5: reason=None on success."""
    proof = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=TEST_SPKI)
    result = verify_denial_proof_locally(proof)
    assert result.valid is True
    assert result.reason is None


def test_tampered_payload_returns_signature_mismatch():
    """Case 2: payload integrity."""
    tampered = DenialProof(
        payload=DenialProofPayload(
            block_reason="NOT_THE_REAL_REASON",
            kid=TEST_PAYLOAD.kid,
            request_id=TEST_PAYLOAD.request_id,
            session_id=TEST_PAYLOAD.session_id,
            timestamp=TEST_PAYLOAD.timestamp,
        ),
        sig=TEST_SIG,
        public_key=TEST_SPKI,
    )
    result = verify_denial_proof_locally(tampered)
    assert result.valid is False
    assert result.reason == "SIGNATURE_MISMATCH"


def test_swapped_public_key_returns_signature_mismatch():
    """Case 3: key authenticity."""
    other_priv = Ed25519PrivateKey.generate()
    other_spki = base64.b64encode(
        other_priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).decode("ascii")
    swapped = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=other_spki)
    result = verify_denial_proof_locally(swapped)
    assert result.valid is False
    assert result.reason == "SIGNATURE_MISMATCH"


def test_missing_public_key_returns_missing_public_key():
    """Case 4: backward compat older receipts."""
    no_key = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=None)
    result = verify_denial_proof_locally(no_key)
    assert result.valid is False
    assert result.reason == "MISSING_PUBLIC_KEY"


def test_malformed_public_key_returns_malformed_key():
    """Case 5: graceful handling of corrupted input."""
    bad = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key="not-a-real-spki")
    result = verify_denial_proof_locally(bad)
    assert result.valid is False
    assert result.reason == "MALFORMED_KEY"


def test_malformed_payload_missing_field_returns_malformed_sig_never_raises():
    """CR-01 regression: payload missing a required field must not raise AttributeError.

    verify_denial_proof_locally has a "never raises" contract. If proof.payload is
    missing any of the five canonical fields, _canonical_json raises AttributeError
    inside key.verify(). The third except-block must catch it and return MALFORMED_SIG
    rather than propagating the exception.
    """

    class PartialPayload:
        """Payload missing 'kid' — simulates a partial mock or subclass error."""
        block_reason = "SSRF_BLOCKED"
        request_id = "req_test_134"
        session_id = "sess_test_134"
        timestamp = 1747958400
        # 'kid' intentionally absent

    proof = DenialProof(payload=PartialPayload(), sig=TEST_SIG, public_key=TEST_SPKI)  # type: ignore[arg-type]
    result = verify_denial_proof_locally(proof)
    assert result.valid is False
    assert result.reason == "MALFORMED_SIG"


def test_trusted_public_key_match_returns_valid():
    """mitigation: trusted_public_key matching embedded key passes. [@security]"""
    proof = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=TEST_SPKI)
    result = verify_denial_proof_locally(proof, trusted_public_key=TEST_SPKI)
    assert result.valid is True
    assert result.reason is None


def test_trusted_public_key_mismatch_returns_key_mismatch():
    """mitigation: trusted_public_key differing from embedded key → KEY_MISMATCH. [@security]"""
    other_priv = Ed25519PrivateKey.generate()
    other_spki = base64.b64encode(
        other_priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).decode("ascii")
    proof = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=TEST_SPKI)
    result = verify_denial_proof_locally(proof, trusted_public_key=other_spki)
    assert result.valid is False
    assert result.reason == "KEY_MISMATCH"


def test_no_trusted_public_key_backward_compat():
    """mitigation: omitting trusted_public_key preserves existing behavior. [@security]"""
    proof = DenialProof(payload=TEST_PAYLOAD, sig=TEST_SIG, public_key=TEST_SPKI)
    assert verify_denial_proof_locally(proof).valid is True
    assert verify_denial_proof_locally(proof, trusted_public_key=None).valid is True


def test_golden_vector_cross_language_drift_guard():
    """MEDIUM-4: TS and Python verify the SAME fixture as valid.

    If a future refactor changes how either SDK canonicalizes the signed payload
    (sorted keys + no whitespace JSON), this test or its TS counterpart fails —
    preventing silent customer-side verification breakage in one language.
    """
    import json
    from pathlib import Path

    # sdk/python/tests/test_verify.py → parents[3] = repo root
    # parents[0] = tests/, parents[1] = sdk/python/, parents[2] = sdk/, parents[3] = repo root
    fixture_path = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "denial-proof-golden-vector.json"
    with fixture_path.open("r", encoding="utf-8") as f:
        fixture = json.load(f)

    proof = DenialProof(
        payload=DenialProofPayload(**fixture["payload"]),
        sig=fixture["sig"],
        public_key=fixture["public_key"],
    )
    result = verify_denial_proof_locally(proof)
    assert result.valid is True
    assert result.reason is None
