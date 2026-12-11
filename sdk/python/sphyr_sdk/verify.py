# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors
#
# offline verification of denial receipts using the embedded
# public_key. No network call, no Sphyr dependency, no exceptions raised.

"""Local Ed25519 verification of denial receipts."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Literal, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .errors import DenialProof

# MUST match SORTED_KEYS in src/lib/crypto.ts on the gateway. Any drift here
# silently breaks verification of every receipt. The MEDIUM-4 golden-vector
# fixture (tests/fixtures/denial-proof-golden-vector.json) guards against this.
_SORTED_KEYS = ("block_reason", "kid", "request_id", "session_id", "timestamp")

# MEDIUM-5 canonical: reason is Optional and only
# populated on failure. Matches the TS SDK shape ({ valid: true } has no reason).
VerifyReason = Literal[
    "MISSING_PUBLIC_KEY",
    "KEY_MISMATCH",
    "MALFORMED_KEY",
    "MALFORMED_SIG",
    "SIGNATURE_MISMATCH",
]


@dataclass(frozen=True)
class VerifyResult:
    """verify outcome.

    On success: VerifyResult(valid=True, reason=None).
    On failure: VerifyResult(valid=False, reason=<one of VerifyReason>).
    """

    valid: bool
    reason: Optional[VerifyReason] = None


def _canonical_json(payload) -> bytes:
    """Serialize payload using SORTED_KEYS ordering — byte-identical to gateway."""
    ordered = {k: getattr(payload, k) for k in _SORTED_KEYS}
    return json.dumps(ordered, separators=(",", ":")).encode("utf-8")


def verify_denial_proof_locally(
    proof: DenialProof,
    *,
    trusted_public_key: Optional[str] = None,
) -> VerifyResult:
    """Verify a denial receipt offline. No network call.

    Returns VerifyResult(valid=True, reason=None) on cryptographic match.
    All malformed-input paths return VerifyResult(valid=False, reason=...) — never raises.

    Always pass trusted_public_key: the SPKI base64 key of the gateway you trust
    (from its /.well-known/sphyr-signing-key.json or your deployment config, fetched
    once and pinned). Without it, the receipt is checked against the key it carries
    itself, so valid=True only means the receipt is internally consistent: anyone can
    make such a receipt with their own keypair. With it, receipts signed by any other
    key fail with KEY_MISMATCH.
    """
    if not proof.public_key:
        return VerifyResult(valid=False, reason="MISSING_PUBLIC_KEY")
    if trusted_public_key is not None and proof.public_key != trusted_public_key:
        return VerifyResult(valid=False, reason="KEY_MISMATCH")
    try:
        spki_bytes = base64.b64decode(proof.public_key, validate=True)
        key = load_der_public_key(spki_bytes)
        if not isinstance(key, Ed25519PublicKey):
            return VerifyResult(valid=False, reason="MALFORMED_KEY")
    except Exception:
        # cryptography.hazmat can raise ValueError, TypeError, binascii.Error,
        # UnsupportedAlgorithm, etc. Catching all to preserve "never raises" contract.
        return VerifyResult(valid=False, reason="MALFORMED_KEY")
    try:
        # direct stdlib call with padding.
        # Replaces the previous custom _b64url_decode helper — fewer bugs, less surface.
        sig_bytes = base64.urlsafe_b64decode(proof.sig + "=" * (-len(proof.sig) % 4))
    except (ValueError, TypeError):
        return VerifyResult(valid=False, reason="MALFORMED_SIG")
    try:
        key.verify(sig_bytes, _canonical_json(proof.payload))
        return VerifyResult(valid=True, reason=None)
    except InvalidSignature:
        return VerifyResult(valid=False, reason="SIGNATURE_MISMATCH")
    except Exception:
        # Malformed payload (missing field, wrong type, AttributeError, etc.) —
        # treat as MALFORMED_SIG so the "never raises" contract holds for any input.
        return VerifyResult(valid=False, reason="MALFORMED_SIG")
