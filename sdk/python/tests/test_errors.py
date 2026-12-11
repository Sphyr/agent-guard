# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_errors.py

Tests for Python SphyrError snake_case fields and typed Python subclasses
matching the TypeScript hierarchy. Cross-module isinstance and
classify_error tests live in test_parity.py.
"""

from __future__ import annotations

import pytest

from sphyr_sdk.errors import (
    SphyrError,
    SphyrAuthError,
    SphyrRateLimitError,
    SphyrSecurityError,
    SphyrNetworkError,
    SphyrBillingError,
    SphyrConfigError,
    SphyrRequestError,
    DegradedModeError,
    make_sphyr_error,
    DenialProof,
    DenialProofPayload,
)


# ── Base class fields ────────────────────────────────────────────────────────

def test_base_class_has_all_snake_case_fields() -> None:
    err = SphyrError(
        "test error",
        code="SESS_INVALID",
        retryable=False,
        request_id="r-1",
        docs_url="https://sphyr.io/docs/errors/SESS_INVALID",
    )
    assert err.code == "SESS_INVALID"
    assert str(err) == "test error"
    assert err.retryable is False
    assert err.request_id == "r-1"
    assert err.docs_url == "https://sphyr.io/docs/errors/SESS_INVALID"
    assert err.remediation_action is None
    assert err.remediation is None
    assert isinstance(err, Exception)


def test_base_class_carries_remediation_action_and_remediation_dict() -> None:
    remediation = {"action": "BACKOFF", "description": "wait", "parameters": {"retry_after_ms": 5000}}
    err = SphyrError(
        "msg",
        code="RATE_LIMITED",
        retryable=True,
        request_id="",
        docs_url="",
        remediation_action="BACKOFF",
        remediation=remediation,
    )
    assert err.remediation_action == "BACKOFF"
    assert err.remediation == remediation
    assert err.remediation["parameters"]["retry_after_ms"] == 5000


def test_base_class_rejects_positional_code_per_d12() -> None:
    # The new constructor is keyword-only after `message` — the legacy
    # SphyrError("msg", "CODE") signature is intentionally removed.
    with pytest.raises(TypeError):
        SphyrError("msg", "CODE")  # type: ignore[misc]


# ── Typed subclasses ─────────────────────────────────────────────────────────

def test_sphyr_auth_error_extends_base() -> None:
    err = SphyrAuthError("auth fail", code="SESS_INVALID", retryable=False)
    assert isinstance(err, SphyrError)
    assert isinstance(err, SphyrAuthError)
    assert err.code == "SESS_INVALID"


def test_sphyr_rate_limit_error_carries_retry_after_ms() -> None:
    err = SphyrRateLimitError(
        "rate limited",
        code="RATE_LIMITED",
        retryable=True,
        retry_after_ms=1234,
    )
    assert err.retry_after_ms == 1234
    assert isinstance(err, SphyrError)
    assert isinstance(err, SphyrRateLimitError)


def test_sphyr_rate_limit_error_default_retry_after_ms_is_none() -> None:
    err = SphyrRateLimitError("rate limited", code="RATE_LIMITED", retryable=True)
    assert err.retry_after_ms is None


def test_degraded_mode_error_extends_sphyr_network_error_per_d09() -> None:
    err = DegradedModeError("api.example.com")
    assert isinstance(err, SphyrNetworkError)
    assert isinstance(err, SphyrError)
    assert err.code == "GATEWAY_UNREACHABLE"
    assert err.hostname == "api.example.com"
    assert "api.example.com" in str(err)


def test_all_named_subclasses_extend_base_sphyr_error() -> None:
    cases = [
        (SphyrAuthError, "SESS_INVALID"),
        (SphyrSecurityError, "SSRF_BLOCKED"),
        (SphyrNetworkError, "FETCH_ERROR"),
        (SphyrBillingError, "INSUFFICIENT_CREDITS"),
        (SphyrConfigError, "SIG_INVALID"),
        (SphyrRequestError, "INVALID_URL"),
    ]
    for cls, code in cases:
        err = cls("msg", code=code, retryable=False)
        assert isinstance(err, SphyrError), f"{cls.__name__} must extend SphyrError"


# ── make_sphyr_error factory mapping ─────────────────────────────────────────

def test_make_sphyr_error_rate_limited_to_rate_limit_subclass_with_retry_after() -> None:
    err = make_sphyr_error({
        "error": "rate limited",
        "code": "RATE_LIMITED",
        "retryable": True,
        "request_id": "r-2",
        "docs_url": "https://sphyr.io/docs/errors/RATE_LIMITED",
        "remediation": {"action": "BACKOFF", "description": "wait", "parameters": {"retry_after_ms": 5000}},
    })
    assert isinstance(err, SphyrRateLimitError)
    assert isinstance(err, SphyrError)
    assert err.retry_after_ms == 5000
    assert err.remediation_action == "BACKOFF"


def test_make_sphyr_error_global_pause_to_rate_limit_subclass() -> None:
    err = make_sphyr_error({"code": "GLOBAL_PAUSE", "error": "paused", "retryable": True})
    assert isinstance(err, SphyrRateLimitError)


def test_make_sphyr_error_d01_through_d07_mapping() -> None:
    cases = [
        ("SESS_INVALID", SphyrAuthError),
        ("SSRF_BLOCKED", SphyrSecurityError),
        ("FETCH_ERROR", SphyrNetworkError),
        ("INSUFFICIENT_CREDITS", SphyrBillingError),
        ("SIG_INVALID", SphyrConfigError),
        ("INVALID_URL", SphyrRequestError),
    ]
    for code, expected_cls in cases:
        err = make_sphyr_error({"code": code, "error": "x", "retryable": False})
        assert isinstance(err, expected_cls), f"{code} must produce {expected_cls.__name__}, got {type(err).__name__}"


def test_make_sphyr_error_unknown_code_falls_back_to_base() -> None:
    err = make_sphyr_error({"code": "NOT_A_REAL_CODE", "error": "x", "retryable": False})
    assert type(err) is SphyrError  # NOT a subclass


def test_make_sphyr_error_synthesizes_default_docs_url() -> None:
    err = make_sphyr_error({"code": "AUTH_FAILED", "error": "x", "retryable": False})
    assert err.docs_url == "https://sphyr.io/docs/errors/AUTH_FAILED"


# ─── SphyrError.denial_proof ─────────────────────────────────────────────────

SAMPLE_DENIAL_PROOF = {
    "payload": {
        "block_reason": "SSRF_BLOCKED",
        "kid": "k1",
        "request_id": "req_abc",
        "session_id": "sess_xyz",
        "timestamp": 1714215600,
    },
    "sig": "fake-base64url-sig",
}


def test_make_sphyr_error_populates_denial_proof() -> None:
    """denial_proof field parsed from server envelope."""
    err = make_sphyr_error({
        "error": "SSRF target is blocked.",
        "code": "SSRF_BLOCKED",
        "retryable": False,
        "request_id": "req_abc",
        "docs_url": "https://sphyr.io/docs/errors/SSRF_BLOCKED",
        "denial_proof": SAMPLE_DENIAL_PROOF,
    })
    assert err.denial_proof is not None
    assert isinstance(err.denial_proof, DenialProof)
    assert err.denial_proof.payload.block_reason == "SSRF_BLOCKED"
    assert err.denial_proof.payload.kid == "k1"
    assert err.denial_proof.payload.session_id == "sess_xyz"
    assert err.denial_proof.payload.timestamp == 1714215600
    assert err.denial_proof.sig == "fake-base64url-sig"


def test_make_sphyr_error_denial_proof_absent_is_none() -> None:
    """denial_proof remains None when server omits the field."""
    err = make_sphyr_error({
        "error": "X",
        "code": "SSRF_BLOCKED",
        "retryable": False,
    })
    assert err.denial_proof is None


def test_make_sphyr_error_malformed_denial_proof_silent() -> None:
    """malformed denial_proof (e.g. string) does not raise."""
    err = make_sphyr_error({
        "error": "X",
        "code": "SSRF_BLOCKED",
        "retryable": False,
        "denial_proof": "not a dict",  # malformed input
    })
    assert isinstance(err, SphyrError)
    assert err.denial_proof is None


def test_denial_proof_dataclasses_exported() -> None:
    """DenialProof and DenialProofPayload importable from public surface."""
    # Imports at top of file already prove this; extra runtime sanity:
    proof = DenialProof(
        payload=DenialProofPayload(
            block_reason="X", kid="k1", request_id="r", session_id="s", timestamp=1,
        ),
        sig="abc",
    )
    assert proof.sig == "abc"
    assert proof.payload.kid == "k1"


# ── H-06-R: GATEWAY_UNREACHABLE must not leak hostname via __cause__ ──────────

import json as _json
from unittest.mock import AsyncMock, patch
from urllib.error import URLError

from sphyr_sdk.client import AgentGuardClient, AsyncAgentGuardClient


_API_KEY     = "ak_test"
_HMAC_SECRET = "b" * 64
_MCP_URL     = "https://gateway.internal.example.com:8787/mcp"
_WHITELISTED = "https://api.openai.com/v1/chat/completions"
_RAW_EXC_IP  = "getaddrinfo ENOENT 10.0.0.1:8787"


def test_sync_gateway_unreachable_cause_is_none() -> None:
    """@security H-06-R — sync GATEWAY_UNREACHABLE __cause__ must be None (no hostname leak)."""
    client = AgentGuardClient(
        api_key=_API_KEY, hmac_secret=_HMAC_SECRET, mcp_url=_MCP_URL,
        allow_degraded_mode=False,
    )
    gateway_exc = URLError(_RAW_EXC_IP)

    with patch.object(client, "get_session", return_value="sess-token"), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", side_effect=gateway_exc):
        with pytest.raises(SphyrNetworkError) as exc_info:
            client.sphyr_net(_WHITELISTED, "GET")

    assert exc_info.value.__cause__ is None, (
        "GATEWAY_UNREACHABLE __cause__ must be None to prevent hostname leak via traceback"
    )
    assert exc_info.value.code == "GATEWAY_UNREACHABLE"


async def test_async_gateway_unreachable_cause_is_none() -> None:
    """@security H-06-R — async GATEWAY_UNREACHABLE __cause__ must be None (no hostname leak)."""
    client = AsyncAgentGuardClient(
        api_key=_API_KEY, hmac_secret=_HMAC_SECRET, mcp_url=_MCP_URL,
        allow_degraded_mode=False,
    )
    gateway_exc = client._httpx.ConnectError(_RAW_EXC_IP)

    with patch.object(client, "get_session", new=AsyncMock(return_value="sess-token")), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", new=AsyncMock(side_effect=gateway_exc)):
        with pytest.raises(SphyrNetworkError) as exc_info:
            await client.sphyr_net(_WHITELISTED, "GET")

    assert exc_info.value.__cause__ is None, (
        "Async GATEWAY_UNREACHABLE __cause__ must be None to prevent hostname leak via traceback"
    )
    assert exc_info.value.code == "GATEWAY_UNREACHABLE"


def test_json_decode_error_still_chains_cause() -> None:
    """@security H-06-R — non-gateway errors (JSON decode) must retain __cause__ for debugging."""
    # _parse_result raises SphyrError from exc for MALFORMED_RESPONSE — verify chain preserved.
    result = {"content": [{"text": "not-valid-json!!!"}]}
    with pytest.raises(SphyrError) as exc_info:
        AgentGuardClient._parse_result(result)
    assert exc_info.value.code == "MALFORMED_RESPONSE"
    assert isinstance(exc_info.value.__cause__, _json.JSONDecodeError), (
        "MALFORMED_RESPONSE must still chain the JSONDecodeError for debugging"
    )


# ── DenialProof public_key and key_url fields ───────────────

def test_denial_proof_parses_public_key_and_key_url():
    """parser populates new envelope fields."""
    data = {
        "code": "SSRF_BLOCKED",
        "denial_proof": {
            "payload": {
                "block_reason": "SSRF_BLOCKED",
                "kid": "k1",
                "request_id": "req_123",
                "session_id": "sess_456",
                "timestamp": 1747958400,
            },
            "sig": "A" * 86,
            "public_key": "SPKI_BASE64_FAKE",
            "key_url": "https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub",
        },
    }
    err = make_sphyr_error(data)
    assert err.denial_proof is not None
    assert err.denial_proof.public_key == "SPKI_BASE64_FAKE"
    assert err.denial_proof.key_url == "https://github.com/Sphyr/agent-guard/blob/main/public-keys/k1.pub"


def test_package_exports_verify_denial_proof_locally():
    """helper is exported from package root."""
    import sphyr_sdk
    assert callable(sphyr_sdk.verify_denial_proof_locally)
    assert hasattr(sphyr_sdk, "VerifyResult")


def test_denial_proof_tolerates_missing_public_key_and_key_url():
    """backward compat for older receipts."""
    data = {
        "code": "SSRF_BLOCKED",
        "denial_proof": {
            "payload": {
                "block_reason": "SSRF_BLOCKED",
                "kid": "k1",
                "request_id": "req_123",
                "session_id": "sess_456",
                "timestamp": 1747958400,
            },
            "sig": "A" * 86,
        },
    }
    err = make_sphyr_error(data)
    assert err.denial_proof is not None
    assert err.denial_proof.public_key is None
    assert err.denial_proof.key_url is None
    assert err.denial_proof.sig == "A" * 86
