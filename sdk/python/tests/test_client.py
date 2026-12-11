# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_client.py

Unit tests for SphyrClient and AsyncSphyrClient using mock transport
injection (transport= constructor param). No HTTP, no subprocesses.

asyncio_mode = "auto" is set in sdk/python/pyproject.toml — async tests
do NOT need @pytest.mark.asyncio decorator.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from pydantic import ValidationError

from sphyr_sdk.client import (
    SphyrClient,
    AsyncSphyrClient,
    _to_wire_request,
)

# ─── Test constants ─────────────────────────────────────────────────────────

# Minimal valid ContractResponse — required fields per generated_models.py:55-65
MOCK_RESPONSE: Dict[str, Any] = {
    "ok": True,
    "status": 200,
    "outcome": "ALLOWED",
}

# All inputs MUST be https:// — ContractRequest.url uses AnyHttpUrl with
# an https_required validator (generated_models.py:15-19).
WRITE_URL = "https://api.example.com/topup/credits"   # "topup" → write path
READ_URL  = "https://api.example.com/items/list"       # no keyword → non-write path


# ─── Sync happy path ────────────────────────────────────────────────────────

def test_sync_client_call_happy_path():
    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    result = client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})
    assert result["ok"] is True
    assert result["outcome"] == "ALLOWED"


# ─── Async happy path (no @pytest.mark.asyncio per asyncio_mode=auto) ───────

async def test_async_client_call_happy_path():
    async def async_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    client = AsyncSphyrClient(transport=async_transport)
    result = await client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})
    assert result["ok"] is True
    assert result["outcome"] == "ALLOWED"


# ─── Idempotency key injection (sync) ───────────────────────────────────────

def test_idempotency_key_injected_for_post_write_path():
    received_headers: Dict[str, str] = {}

    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        received_headers.update(req.get("headers", {}))
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    client.call({"url": WRITE_URL, "mthd": "POST", "cat": "api-call"})
    assert "Idempotency-Key" in received_headers
    assert len(received_headers["Idempotency-Key"]) == 64  # SHA256 hex


def test_idempotency_key_absent_for_get():
    received_headers: Dict[str, str] = {}

    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        received_headers.update(req.get("headers", {}))
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    # GET to a write-path URL — method governs, no header should be injected
    client.call({"url": WRITE_URL, "mthd": "GET", "cat": "api-call"})
    assert "Idempotency-Key" not in received_headers


# ─── Custom idempotency override ────────────────────────────────────────────

def test_custom_idempotency_key_override_injected():
    received_headers: Dict[str, str] = {}

    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        received_headers.update(req.get("headers", {}))
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    # GET would normally skip the header; custom override forces it
    client.call({
        "url": READ_URL, "mthd": "GET", "cat": "api-call",
        "idempotency_key": "my-custom-key",
    })
    assert received_headers.get("Idempotency-Key") == "my-custom-key"


# ─── _to_wire_request normalization ─────────────────────────────────────────

def test_to_wire_request_aliases_dry_run():
    result = _to_wire_request({"dryRun": True, "url": "https://x.com", "mthd": "GET"})
    assert "dry_run" in result
    assert result["dry_run"] is True
    assert "dryRun" not in result


def test_to_wire_request_strips_idempotency_key():
    result = _to_wire_request({
        "idempotencyKey": "custom",
        "idempotency_key": "also-stripped",
        "url": "https://x.com",
    })
    assert "idempotencyKey" not in result
    assert "idempotency_key" not in result


# ─── Contract validation rejection ──────────────────────────────────────────

def test_malformed_response_raises_validation_error():
    def bad_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        # Missing required `ok` and `status`; "completely_wrong" violates extra="forbid"
        return {"completely_wrong": "shape"}

    client = SphyrClient(transport=bad_transport)
    with pytest.raises(ValidationError):
        client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})


# ─── Async idempotency parity (covers AsyncSphyrClient.call header path) ────

async def test_async_idempotency_key_injected_for_post_write_path():
    received_headers: Dict[str, str] = {}

    async def async_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        received_headers.update(req.get("headers", {}))
        return MOCK_RESPONSE.copy()

    client = AsyncSphyrClient(transport=async_transport)
    await client.call({"url": WRITE_URL, "mthd": "POST", "cat": "api-call"})
    assert "Idempotency-Key" in received_headers
    assert len(received_headers["Idempotency-Key"]) == 64


# ─── Async context manager ───────────────────────────────────────────────────

async def test_async_client_supports_async_context_manager():
    """AsyncSphyrClient must work with `async with` — not just `with`."""
    async def async_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    async with AsyncSphyrClient(transport=async_transport) as client:
        result = await client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})
    assert result["ok"] is True


def test_sync_client_supports_sync_context_manager():
    """SphyrClient sync `with` still works after async CM addition."""
    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    with SphyrClient(transport=mock_transport) as client:
        result = client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})
    assert result["ok"] is True


# ─── Session property tests ────────────────────────────────────────

# Full audit_sess response dict matching AuditSessResponse model from plan 04.
# agent_id uses non-UUID 'test-agent-01' (matches ^[A-Za-z0-9_-]{1,64}$ regex).
_AUDIT_SESS_PAYLOAD: Dict[str, Any] = {
    "sess_token": "t",
    "nonce": "n",
    "expires_in_sec": 1800,
    "expires_at": "2026-05-30T12:30:00Z",
    "key_id": "test-key",
    "issued_at": "2026-05-30T10:30:00Z",
    "balance": 47.0,
    "agent_id": "test-agent-01",
}


def test_session_properties_none_before_handshake():
    """Freshly constructed SphyrClient has all three session properties None."""
    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    # No call — no legacy client injection — properties must be None from __init__
    assert client.session_balance is None
    assert client.agent_id is None
    assert client.session_expires_at is None


def test_session_properties_populated_from_legacy_capture():
    """After a call where legacy._last_audit_sess_response is set, properties are populated."""
    from types import SimpleNamespace as _SN

    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    # Inject a fake legacy client that already has a completed audit_sess capture
    client._legacy_client = _SN(
        _last_audit_sess_response=_AUDIT_SESS_PAYLOAD.copy(),
        _tool_drift_mode="LOG",
    )
    client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})

    assert client.session_balance == 47.0
    assert client.agent_id == "test-agent-01"
    assert client.session_expires_at == "2026-05-30T12:30:00Z"


def test_session_properties_degrade_on_malformed_legacy_capture(capsys: Any) -> None:
    """A malformed _last_audit_sess_response leaves properties None and emits a stderr warning."""
    from types import SimpleNamespace as _SN

    def mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
        return MOCK_RESPONSE.copy()

    client = SphyrClient(transport=mock_transport)
    # Inject a fake legacy client with a bad audit_sess shape (missing required fields)
    client._legacy_client = _SN(
        _last_audit_sess_response={"bad": "shape"},
        _tool_drift_mode="LOG",
    )
    client.call({"url": READ_URL, "mthd": "GET", "cat": "api-call"})

    assert client.session_balance is None
    assert client.agent_id is None
    assert client.session_expires_at is None
    captured = capsys.readouterr()
    assert "[sphyr-sdk] warn:" in captured.err
