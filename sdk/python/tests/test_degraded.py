# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_degraded.py

Regression tests for AgentGuardClient / AsyncAgentGuardClient degraded-mode
fallback (H-06 security fix). Verifies that sphyr_error in the return value
is always a stable error code — never raw exception text containing internal
IPs, hostnames, or connection details.

Two test layers:

  1. Unit tests on _degraded_fallback directly — structural contract: the
     function stores the error_code param as sphyr_error and propagates
     status/ok correctly from the upstream response.

  2. Integration tests through sphyr_net — the true H-06 regression guard:
     a real network exception (containing an internal IP) is injected at
     _call_tool, and we assert the error code, not the exception text,
     reaches the caller. These are the tests that would fail if the call
     site reverted to str(exc).

asyncio_mode = "auto" is set in sdk/python/pyproject.toml — async tests
do NOT need @pytest.mark.asyncio decorator.
"""

from __future__ import annotations

from urllib.error import URLError
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# AgentGuardClient is imported by sphyr_sdk.client; pulling it from there
# avoids the circular import that arises when sphyr_sdk.agent_guard_utils is loaded
# before sphyr_sdk is initialised.
from sphyr_sdk.client import AgentGuardClient, AsyncAgentGuardClient
from sphyr_sdk.errors import DegradedModeError

# ─── Test constants ──────────────────────────────────────────────────────────

API_KEY     = "ak_test_key"
HMAC_SECRET = "a" * 64
MCP_URL     = "https://localhost:8787/mcp"
WHITELISTED = "https://api.openai.com/v1/chat/completions"
BLOCKED     = "https://evil.example.com/data"
ERROR_CODE  = "GATEWAY_UNREACHABLE"

# Exception string that would expose internal infrastructure if leaked.
RAW_EXC_WITH_IP = "getaddrinfo ENOENT 10.0.0.1:8787"

# ─── Helpers ─────────────────────────────────────────────────────────────────

def _sync_client(**kwargs: Any) -> AgentGuardClient:
    return AgentGuardClient(
        api_key=API_KEY,
        hmac_secret=HMAC_SECRET,
        mcp_url=MCP_URL,
        allow_degraded_mode=True,
        degraded_whitelist=frozenset(["api.openai.com"]),
        **kwargs,
    )


def _async_client(**kwargs: Any) -> AsyncAgentGuardClient:
    return AsyncAgentGuardClient(
        api_key=API_KEY,
        hmac_secret=HMAC_SECRET,
        mcp_url=MCP_URL,
        allow_degraded_mode=True,
        degraded_whitelist=frozenset(["api.openai.com"]),
        **kwargs,
    )


def _mock_urlopen(status: int = 200, body: bytes = b"{}") -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=None)
    return resp


def _mock_httpx_client(status: int = 200, text: str = "{}") -> MagicMock:
    mock_resp = MagicMock(status_code=status, text=text)
    mock_session = AsyncMock()
    mock_session.request.return_value = mock_resp
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_session)
    mock_cm.__aexit__ = AsyncMock(return_value=False)
    return mock_cm


# ─── Unit: _degraded_fallback contract ───────────────────────────────────────
# These tests verify the function's structural behaviour — that it passes
# through the error_code parameter and correctly reads upstream status/ok.
# They do NOT guard against the call-site regression; see integration tests.

def test_sync_fallback_returns_given_error_code() -> None:
    client = _sync_client()
    with patch("sphyr_sdk.agent_guard_utils.urlopen", return_value=_mock_urlopen()):
        result = client._degraded_fallback(WHITELISTED, "GET", None, {}, ERROR_CODE)
    assert result["sphyr_error"] == ERROR_CODE


def test_sync_fallback_sets_degraded_mode_flag() -> None:
    client = _sync_client()
    with patch("sphyr_sdk.agent_guard_utils.urlopen", return_value=_mock_urlopen()):
        result = client._degraded_fallback(WHITELISTED, "GET", None, {}, ERROR_CODE)
    assert result["degraded_mode"] is True


def test_sync_fallback_propagates_upstream_status() -> None:
    client = _sync_client()
    with patch("sphyr_sdk.agent_guard_utils.urlopen", return_value=_mock_urlopen(status=201)):
        result = client._degraded_fallback(WHITELISTED, "POST", '{"x":1}', {}, ERROR_CODE)
    assert result["status"] == 201
    assert result["ok"] is True


def test_sync_fallback_raises_for_non_whitelisted_host() -> None:
    client = _sync_client()
    with pytest.raises(DegradedModeError):
        client._degraded_fallback(BLOCKED, "GET", None, {}, ERROR_CODE)


async def test_async_fallback_returns_given_error_code() -> None:
    client = _async_client()
    with patch.object(client._httpx, "AsyncClient", return_value=_mock_httpx_client()):
        result = await client._degraded_fallback(WHITELISTED, "GET", None, {}, ERROR_CODE)
    assert result["sphyr_error"] == ERROR_CODE


async def test_async_fallback_sets_degraded_mode_flag() -> None:
    client = _async_client()
    with patch.object(client._httpx, "AsyncClient", return_value=_mock_httpx_client()):
        result = await client._degraded_fallback(WHITELISTED, "GET", None, {}, ERROR_CODE)
    assert result["degraded_mode"] is True


async def test_async_fallback_propagates_upstream_status() -> None:
    client = _async_client()
    with patch.object(client._httpx, "AsyncClient", return_value=_mock_httpx_client(status=201)):
        result = await client._degraded_fallback(WHITELISTED, "POST", '{"x":1}', {}, ERROR_CODE)
    assert result["status"] == 201
    assert result["ok"] is True


async def test_async_fallback_raises_for_non_whitelisted_host() -> None:
    client = _async_client()
    with pytest.raises(DegradedModeError):
        await client._degraded_fallback(BLOCKED, "GET", None, {}, ERROR_CODE)


# ─── Integration: sphyr_net call-site regression (H-06) ──────────────────────
# These are the true regression guards. They inject a network exception with
# internal infrastructure details at _call_tool and assert that sphyr_error
# in the result is the stable error code, not the raw exception string.
# If the call site ever reverts to str(exc), these tests fail.

def test_sync_sphyr_net_network_failure_produces_stable_error_code() -> None:
    """H-06: raw exc text with internal IP must not appear in sphyr_error."""
    client = _sync_client()
    gateway_exc = URLError(RAW_EXC_WITH_IP)

    with patch.object(client, "get_session", return_value="sess-token"), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", side_effect=gateway_exc), \
         patch("sphyr_sdk.agent_guard_utils.urlopen", return_value=_mock_urlopen()):
        result = client.sphyr_net(WHITELISTED, "GET")

    assert result["sphyr_error"] == "GATEWAY_UNREACHABLE"
    assert RAW_EXC_WITH_IP not in str(result)


async def test_async_sphyr_net_network_failure_produces_stable_error_code() -> None:
    """H-06: raw exc text with internal IP must not appear in sphyr_error."""
    client = _async_client()
    gateway_exc = client._httpx.ConnectError(RAW_EXC_WITH_IP)

    with patch.object(client, "get_session", new=AsyncMock(return_value="sess-token")), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", new=AsyncMock(side_effect=gateway_exc)), \
         patch.object(client._httpx, "AsyncClient", return_value=_mock_httpx_client()):
        result = await client.sphyr_net(WHITELISTED, "GET")

    assert result["sphyr_error"] == "GATEWAY_UNREACHABLE"
    assert RAW_EXC_WITH_IP not in str(result)


# ─── H-06-R: non-degraded path message sanitization ─────────────────────────

def test_sync_non_degraded_error_does_not_leak_exc_message() -> None:
    """H-06-R: SphyrNetworkError.args[0] must not contain internal host/IP details."""
    client = AgentGuardClient(
        api_key=API_KEY, hmac_secret=HMAC_SECRET, mcp_url=MCP_URL,
        allow_degraded_mode=False,
    )
    gateway_exc = URLError(RAW_EXC_WITH_IP)

    with patch.object(client, "get_session", return_value="sess-token"), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", side_effect=gateway_exc):
        with pytest.raises(Exception) as exc_info:
            client.sphyr_net(WHITELISTED, "GET")

    from sphyr_sdk.errors import SphyrNetworkError as SNE
    assert isinstance(exc_info.value, SNE)
    assert RAW_EXC_WITH_IP not in str(exc_info.value.args[0])
    assert RAW_EXC_WITH_IP not in str(exc_info.value)
    assert exc_info.value.code == "GATEWAY_UNREACHABLE"


async def test_async_non_degraded_error_does_not_leak_exc_message() -> None:
    """H-06-R: async path — SphyrNetworkError must not contain raw exc string."""
    client = AsyncAgentGuardClient(
        api_key=API_KEY, hmac_secret=HMAC_SECRET, mcp_url=MCP_URL,
        allow_degraded_mode=False,
    )
    gateway_exc = client._httpx.ConnectError(RAW_EXC_WITH_IP)

    with patch.object(client, "get_session", new=AsyncMock(return_value="sess-token")), \
         patch.object(client, "sign", return_value="fake-sig"), \
         patch.object(client, "_call_tool", new=AsyncMock(side_effect=gateway_exc)):
        with pytest.raises(Exception) as exc_info:
            await client.sphyr_net(WHITELISTED, "GET")

    from sphyr_sdk.errors import SphyrNetworkError as SNE
    assert isinstance(exc_info.value, SNE)
    assert RAW_EXC_WITH_IP not in str(exc_info.value.args[0])
    assert RAW_EXC_WITH_IP not in str(exc_info.value)
    assert exc_info.value.code == "GATEWAY_UNREACHABLE"
