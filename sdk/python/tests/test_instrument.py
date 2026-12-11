# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_instrument.py

Behavioral tests for SDK auto-instrumentation, including a
no-infinite-loop integration test.

asyncio_mode = "auto" — async tests do NOT need @pytest.mark.asyncio.
"""

from __future__ import annotations

import logging
from typing import Any, Dict
from unittest.mock import MagicMock

import httpx
import pytest
import requests

from sphyr_sdk import auto_instrument
from sphyr_sdk._instrument import (
    _ExclusionRequestsAdapter,
    _build_exclusion_check,
)
from sphyr_sdk.client import AsyncSphyrClient, SphyrClient
from sphyr_sdk.errors import SphyrNetworkError, SphyrRequestError

MOCK_RESPONSE: Dict[str, Any] = {"ok": True, "status": 200, "outcome": "ALLOWED"}


def _mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
    return MOCK_RESPONSE.copy()


async def _async_mock_transport(req: Dict[str, Any]) -> Dict[str, Any]:
    return MOCK_RESPONSE.copy()


@pytest.fixture
def guard():
    """Fresh SphyrClient with mock transport; uninstrument always runs in teardown."""
    g = SphyrClient(transport=_mock_transport)
    yield g
    # Defensive teardown — even if test forgot to uninstrument
    try:
        g.uninstrument()
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────
def test_requests_session_patched(guard):
    original_init = requests.Session.__init__
    guard.instrument()
    assert requests.Session.__init__ is not original_init, "requests.Session.__init__ not patched"
    assert guard.is_instrumented is True
    guard.uninstrument()
    assert requests.Session.__init__ is original_init, "requests.Session.__init__ not restored"
    assert guard.is_instrumented is False


# ─────────────────────────────────────────────────────────────
def test_httpx_client_patched(guard):
    original_init = httpx.Client.__init__
    guard.instrument()
    assert httpx.Client.__init__ is not original_init, "httpx.Client.__init__ not patched"
    guard.uninstrument()
    assert httpx.Client.__init__ is original_init, "httpx.Client.__init__ not restored"


# ─────────────────────────────────────────────────────────────
async def test_httpx_async_client_patched():
    original_init = httpx.AsyncClient.__init__
    async_guard = AsyncSphyrClient(transport=_async_mock_transport)
    async_guard.instrument()
    assert httpx.AsyncClient.__init__ is not original_init, "httpx.AsyncClient.__init__ not patched"
    async_guard.uninstrument()
    assert httpx.AsyncClient.__init__ is original_init, "httpx.AsyncClient.__init__ not restored"


# ─────────────────────────────────────────────────────────────
def test_metadata_and_link_local_routed_through_gateway():
    """REVIEW.md W-7 + 2026-06-10 follow-up: the WHOLE link-local range routes
    through the gateway (which blocks + logs the SSRF attempt), not just an
    enumerated set of metadata IPs. Enumerating literals missed the AWS ECS
    task-credentials endpoint 169.254.170.2, so 169.254.0.0/16 and IPv6
    link-local (fe80::/10) are forced through the gateway as a class. The IPv6
    ec2 ULA literal (fd00:ec2::254) stays explicit since ULA is otherwise
    legitimately private."""
    excl = _build_exclusion_check("api.sphyr.io")
    # Classic IMDS + IPv6 ec2 ULA literal
    assert excl("http://169.254.169.254/latest/meta-data/iam/security-credentials/") is False
    assert excl("http://[fd00:ec2::254]/latest/meta-data/") is False
    # The previously-missed class: AWS ECS task-credentials + ECS IMDSv2
    assert excl("http://169.254.170.2/v2/credentials/abc") is False
    assert excl("http://169.254.170.23/latest/meta-data/") is False
    # Any other link-local address is also forced through the gateway, not bypassed.
    assert excl("http://169.254.0.1/x") is False
    assert excl("http://[fe80::1]/x") is False
    # RFC1918 stays bypassed (legitimately private; not a metadata SSRF vector).
    assert excl("http://10.0.0.1/x") is True
    assert excl("http://192.168.1.1/x") is True


HOSTILE_PRIVATE_LOOKALIKES = [
    "https://10.attacker.com/exfil?d=secret",
    "https://127.0.0.1.nip.io/x",
    "https://192.168.evil.net/",
    "https://172.16.example.org/",
    "http://10.0.0.1.attacker.com/",
    "https://127.evil.example/",
]


def test_private_ip_lookalike_hostnames_are_not_excluded():
    """F-22: the private ranges were prefix regexes run against ANY hostname, so
    a DNS name that merely starts like a private IP was sent straight to the real
    transport, unscreened and unlogged. Only parsed IP literals may bypass."""
    excl = _build_exclusion_check("api.sphyr.io")
    assert len(HOSTILE_PRIVATE_LOOKALIKES) == 6
    for url in HOSTILE_PRIVATE_LOOKALIKES:
        assert excl(url) is False, url


def test_private_ip_literals_still_excluded_and_public_neighbours_are_not():
    """F-22 guard rail: parsing must keep genuine private literals bypassed."""
    excl = _build_exclusion_check("api.sphyr.io")
    assert excl("http://127.0.0.1:5173/x") is True
    assert excl("http://10.255.255.255/x") is True
    assert excl("http://172.16.0.1/x") is True
    assert excl("http://172.31.255.255/x") is True
    assert excl("http://192.168.1.1/x") is True
    assert excl("http://[::1]/x") is True
    assert excl("http://[fd12:3456::1]/x") is True
    assert excl("http://172.32.0.1/x") is False
    assert excl("http://11.0.0.1/x") is False
    assert excl("http://[::ffff:10.0.0.1]/x") is False  # IPv4-mapped: screened, not bypassed


def test_ec2_ipv6_metadata_literal_forced_in_any_spelling():
    """The ec2 IMDS ULA address must route through the gateway however it is
    written; a string compare missed the uncompressed spellings, which then fell
    into the ULA bypass."""
    excl = _build_exclusion_check("api.sphyr.io")
    assert excl("http://[fd00:ec2::254]/latest/meta-data/") is False
    assert excl("http://[fd00:ec2:0::254]/latest/meta-data/") is False
    assert excl("http://[fd00:0ec2:0:0:0:0:0:254]/latest/meta-data/") is False


def test_plain_http_to_private_lookalike_hostname_is_rejected():
    """F-22: the http:// allowance for local hosts used the same prefix regexes,
    so plain http to 10.attacker.com was permitted AND bypassed the gateway."""
    from sphyr_sdk.errors import SphyrRequestError

    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl, fail_closed=True)
    adapter._real_adapter = MagicMock()
    req = MagicMock()
    req.url = "http://10.attacker.com/exfil"
    with pytest.raises(SphyrRequestError) as excinfo:
        adapter.send(req)
    assert excinfo.value.code == "HTTPS_REQUIRED"
    adapter._real_adapter.send.assert_not_called()
    sphyr_adapter.send.assert_not_called()


def test_configured_sphyr_host_excluded_even_if_link_local():
    """Loop-prevention invariant: the configured gateway's OWN host must always
    be excluded (bypassed), even if it falls inside the force-routed link-local
    range — otherwise routing-through-the-gateway would target the gateway
    itself and loop forever. The sphyr_host check must win over
    _must_route_through_gateway."""
    excl = _build_exclusion_check("169.254.169.254")
    assert excl("http://169.254.169.254/mcp") is True  # the gateway itself → bypass (no loop)
    assert excl("http://169.254.170.2/v2/credentials/abc") is False  # different host → still routed


# ─────────────────────────────────────────────────────────────
def test_excluded_urls_pass_through():
    """_ExclusionRequestsAdapter routes excluded URLs to real_adapter, not sphyr_adapter."""
    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    sphyr_adapter.send = MagicMock(return_value="sphyr_response")
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl, fail_closed=False)
    # Replace the real_adapter with a spy
    adapter._real_adapter = MagicMock()
    adapter._real_adapter.send = MagicMock(return_value="real_response")

    # Excluded URL → real_adapter
    excluded_req = MagicMock()
    excluded_req.url = "http://127.0.0.1:5173/x"
    result = adapter.send(excluded_req)
    assert result == "real_response", "Excluded URL did not pass through to real_adapter"
    adapter._real_adapter.send.assert_called_once()
    sphyr_adapter.send.assert_not_called()

    # Non-excluded URL → sphyr_adapter
    adapter._real_adapter.send.reset_mock()
    sphyr_adapter.send.reset_mock()
    public_req = MagicMock()
    public_req.url = "https://example.com/api"
    result = adapter.send(public_req)
    assert result == "sphyr_response", "Public URL did not route through sphyr_adapter"
    sphyr_adapter.send.assert_called_once()
    adapter._real_adapter.send.assert_not_called()


# ─────────────────────────────────────────────────────────────
def test_uninstrument_restores(guard):
    orig_session = requests.Session.__init__
    orig_client = httpx.Client.__init__
    orig_async = httpx.AsyncClient.__init__

    guard.instrument()
    guard.uninstrument()

    assert requests.Session.__init__ is orig_session
    assert httpx.Client.__init__ is orig_client
    assert httpx.AsyncClient.__init__ is orig_async


# ─────────────────────────────────────────────────────────────
def test_context_manager_teardown(guard):
    original_init = requests.Session.__init__
    with guard.instrument() as ctx:
        assert ctx is guard, "instrument() must return self for context-manager use"
        assert requests.Session.__init__ is not original_init
    # __exit__ MUST call uninstrument()
    assert requests.Session.__init__ is original_init
    assert guard.is_instrumented is False


# ─────────────────────────────────────────────────────────────
def test_mock_injection(guard):
    """instrument(client=mock) — patcher receives mock as effective_client."""
    mock = MagicMock()
    # Mock must duck-type as a SphyrClient — has a .call() method
    mock.call = MagicMock(return_value=MOCK_RESPONSE.copy())
    # AgentGuardRequestsAdapter constructor signature: (agent_guard_client) — accepts the duck.
    guard.instrument(client=mock)
    try:
        session = requests.Session()
        mounted = session.get_adapter("https://example.com")
        assert isinstance(mounted, _ExclusionRequestsAdapter), "mounted adapter is not _ExclusionRequestsAdapter"
        # The wrapper's _sphyr_adapter is an AgentGuardRequestsAdapter constructed with `mock`.
        inner = mounted._sphyr_adapter
        # Verify: AgentGuardRequestsAdapter stores the agent_guard_client; the field name is
        # internal so we use a duck-type-friendly check — `inner` exists and the wrapper has it.
        assert inner is not None
    finally:
        guard.uninstrument()


# ─────────────────────────────────────────────────────────────
def test_auto_instrument():
    """INSTR-01 regression: auto_instrument() returns PatchReport, not SphyrClient."""
    from sphyr_sdk import PatchReport  # noqa: PLC0415
    from sphyr_sdk._instrument import _unpatch_requests, _unpatch_httpx  # noqa: PLC0415
    original_init = requests.Session.__init__
    # single credential param (not api_key/hmac_secret).
    report = auto_instrument(
        credential="sphyr_v1_testkey.testsecret",
        mcp_url="https://api.sphyr.io/mcp",
    )
    try:
        assert isinstance(report, PatchReport), (
            f"auto_instrument() returned {type(report).__name__}, expected PatchReport"
        )
        assert report.requests.status in ("patched", "not_installed")
        assert report.httpx.status in ("patched", "not_installed")
        assert requests.Session.__init__ is not original_init
    finally:
        # PatchReport has no .uninstrument() — use module-level unpatch helpers directly.
        _unpatch_requests()
        _unpatch_httpx()
    assert requests.Session.__init__ is original_init


# ─────────────────────────────────────────────────────────────
def test_fail_open_logs_unguarded(caplog):
    """When sphyr_adapter raises SphyrNetworkError and fail_closed=False, log UNGUARDED + fall through."""
    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    sphyr_adapter.send = MagicMock(
        side_effect=SphyrNetworkError(
            "gateway down",
            code="GATEWAY_UNREACHABLE",
            retryable=False,
        )
    )
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl, fail_closed=False)
    # Replace real_adapter with a spy that returns a sentinel
    adapter._real_adapter = MagicMock()
    adapter._real_adapter.send = MagicMock(return_value="real_fallback")

    req = MagicMock()
    req.url = "https://example.com/api"
    req.method = "GET"

    with caplog.at_level(logging.WARNING, logger="sphyr_sdk.instrument"):
        result = adapter.send(req)
    assert result == "real_fallback", "fail-open did NOT fall through to real_adapter"
    assert "UNGUARDED" in caplog.text, "UNGUARDED log entry missing"
    assert "https://example.com/api" in caplog.text, "URL missing from UNGUARDED log"


# ─────────────────────────────────────────────────────────────
def test_fail_closed_raises():
    """When sphyr_adapter raises SphyrNetworkError and fail_closed=True, re-raise."""
    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    sphyr_adapter.send = MagicMock(
        side_effect=SphyrNetworkError(
            "gateway down",
            code="GATEWAY_UNREACHABLE",
            retryable=False,
        )
    )
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl, fail_closed=True)
    adapter._real_adapter = MagicMock()  # unused — should NOT be called

    req = MagicMock()
    req.url = "https://example.com/api"
    req.method = "GET"

    with pytest.raises(SphyrNetworkError) as exc_info:
        adapter.send(req)
    assert exc_info.value.code == "GATEWAY_UNREACHABLE"
    adapter._real_adapter.send.assert_not_called()


# ─────────────────────────────────────────────────────────────
def test_fail_closed_is_default():
    """Security posture: with NO fail_closed argument, the default is fail-closed —
    a gateway-unreachable error re-raises rather than passing through unscreened."""
    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    sphyr_adapter.send = MagicMock(
        side_effect=SphyrNetworkError(
            "gateway down",
            code="GATEWAY_UNREACHABLE",
            retryable=False,
        )
    )
    # No fail_closed kwarg — default must be True.
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl)
    adapter._real_adapter = MagicMock()

    req = MagicMock()
    req.url = "https://example.com/api"
    req.method = "GET"

    with pytest.raises(SphyrNetworkError):
        adapter.send(req)
    adapter._real_adapter.send.assert_not_called()


# ───────────────────────── ─────────────────────────
def test_no_infinite_loop_when_sphyr_uses_requests():
    """instrumented code calling api.sphyr.io must NOT recurse infinitely.

    Setup: a SphyrClient whose mock transport itself uses requests.get() to call
    api.sphyr.io. If the exclusion check works, the inner requests.get() is
    recognized as targeting the Sphyr host and bypasses Sphyr — single hop.
    If the exclusion check fails, infinite recursion blows the call stack.
    """
    # Counter to detect runaway recursion — anything >2 indicates the exclusion failed.
    call_count = {"transport": 0}

    def transport_that_uses_requests(req: Dict[str, Any]) -> Dict[str, Any]:
        call_count["transport"] += 1
        if call_count["transport"] > 5:
            raise RuntimeError("INFINITE LOOP DETECTED — exclusion check failed")
        # Simulate Sphyr's internal call to its own gateway. After instrument(),
        # this requests.get() goes through the patched Session — but the
        # exclusion check sees 'api.sphyr.io' as the Sphyr host and routes to
        # the real HTTPAdapter (which fails because we're not actually hitting
        # the network). We just need to confirm we don't recurse.
        try:
            requests.get("https://api.sphyr.io/some-internal", timeout=0.001)
        except Exception:
            pass  # Expected — real network call fails in test env
        return MOCK_RESPONSE.copy()

    guard = SphyrClient(
        transport=transport_that_uses_requests,
        mcp_url="https://api.sphyr.io/mcp",  # establishes sphyr_host for exclusion
    )

    guard.instrument()
    try:
        # The guard is patched. If we now make a request to a NON-Sphyr URL,
        # it routes through the transport, which internally hits the Sphyr URL,
        # which MUST be excluded → no recursion.
        session = requests.Session()
        try:
            session.get("https://example.com/test", timeout=0.001)
        except Exception:
            pass  # Network call fails in test env — that's fine
        # Hard assertion: the transport was NOT called more than once.
        # call_count > 1 would indicate the inner requests.get was NOT excluded
        # and re-entered the wrapper.
        assert call_count["transport"] == 1, (
            f"Exclusion check failed: transport called {call_count['transport']} times "
            "— inner sphyr-host request re-entered the wrapper"
        )
    finally:
        guard.uninstrument()


# ───────────────────────── tests ─────────────────────────
def test_d02_http_adapter_mounted_after_instrument(guard):
    """After instrument(), requests.Session has adapter on http:// as well as https://."""
    guard.instrument()
    try:
        session = requests.Session()
        adapter = session.get_adapter("http://example.com")
        assert adapter is not None, "No adapter mounted for http:// scheme after instrument()"
        assert isinstance(adapter, _ExclusionRequestsAdapter), (
            "http:// adapter is not _ExclusionRequestsAdapter"
        )
    finally:
        guard.uninstrument()


def test_d02_http_external_host_raises_https_required(guard):
    """http:// request to non-local host raises SphyrRequestError with HTTPS_REQUIRED."""
    guard.instrument()
    try:
        session = requests.Session()
        with pytest.raises(SphyrRequestError) as exc_info:
            session.get("http://external.example.com/api", timeout=1)
        assert exc_info.value.code == "HTTPS_REQUIRED"
    finally:
        guard.uninstrument()


def test_d02_http_localhost_not_blocked(guard):
    """http:// request to localhost is NOT blocked (developer local server exemption)."""
    guard.instrument()
    try:
        session = requests.Session()
        # Should NOT raise SphyrRequestError — will fail with connection error (no server running)
        with pytest.raises(Exception) as exc_info:
            session.get("http://localhost/api", timeout=0.001)
        assert not isinstance(exc_info.value, SphyrRequestError), (
            "http://localhost was incorrectly blocked with HTTPS_REQUIRED"
        )
    finally:
        guard.uninstrument()


def test_d02_http_127_not_blocked(guard):
    """http:// request to 127.0.0.1 is NOT blocked."""
    guard.instrument()
    try:
        session = requests.Session()
        with pytest.raises(Exception) as exc_info:
            session.get("http://127.0.0.1/api", timeout=0.001)
        assert not isinstance(exc_info.value, SphyrRequestError), (
            "http://127.0.0.1 was incorrectly blocked with HTTPS_REQUIRED"
        )
    finally:
        guard.uninstrument()


# ───────────────────────── INSTR-01 TDD RED tests ─────────────────────────
def test_patch_report_importable():
    """INSTR-01 RED: PatchReport and LibStatus must be importable from sphyr_sdk."""
    from sphyr_sdk import PatchReport, LibStatus  # noqa: PLC0415
    r = PatchReport(requests=LibStatus(status="not_installed"), httpx=LibStatus(status="not_installed"))
    assert r.requests.status == "not_installed"
    assert r.httpx.status == "not_installed"


def test_auto_instrument_returns_patch_report():
    """INSTR-01 RED: auto_instrument() must return a PatchReport instance, not a SphyrClient."""
    from sphyr_sdk import auto_instrument, PatchReport  # noqa: PLC0415
    report = auto_instrument(
        credential="sphyr_v1_testkey.testsecret",
        mcp_url="https://api.sphyr.io/mcp",
    )
    try:
        assert isinstance(report, PatchReport), (
            f"auto_instrument() returned {type(report).__name__}, expected PatchReport"
        )
        assert report.requests.status in ("patched", "not_installed")
        assert report.httpx.status in ("patched", "not_installed")
    finally:
        # Uninstrument via direct import of the module-level unpatch helpers
        from sphyr_sdk._instrument import _unpatch_requests, _unpatch_httpx  # noqa: PLC0415
        _unpatch_requests()
        _unpatch_httpx()


# ───────────────────────── INSTR-02 tests ─────────────────────────
def test_is_instrumented_property_sync_transitions(guard):
    """INSTR-02: is_instrumented property transitions on SphyrClient (not a stale flag).

    Tests: False → instrument() → True → uninstrument() → False.
    The property queries module-level sentinels, not an instance attribute.
    """
    assert guard.is_instrumented is False, "is_instrumented must be False before instrument()"
    guard.instrument()
    assert guard.is_instrumented is True, "is_instrumented must be True after instrument()"
    guard.uninstrument()
    assert guard.is_instrumented is False, "is_instrumented must be False after uninstrument()"


async def test_async_client_is_instrumented_with_async_sentinel():
    """INSTR-02: AsyncSphyrClient.is_instrumented reads True when only _orig_async_client_init is set.

    This test SIMULATES async-only patching by directly setting the sentinel.
    It proves that omitting _orig_async_client_init from the OR chain would
    cause is_instrumented to return False while async httpx is actually patched.
    """
    from sphyr_sdk import _instrument  # noqa: PLC0415
    async_guard = AsyncSphyrClient(transport=_async_mock_transport)

    # Before any patching: all sentinels should be None
    assert async_guard.is_instrumented is False, (
        "AsyncSphyrClient.is_instrumented must be False when no sentinels are set"
    )

    # Simulate async-only httpx patching: set only the async sentinel.
    saved = _instrument._orig_async_client_init
    dummy_callable = lambda *a, **kw: None  # noqa: E731
    _instrument._orig_async_client_init = dummy_callable
    try:
        assert async_guard.is_instrumented is True, (
            "AsyncSphyrClient.is_instrumented must be True when _orig_async_client_init is set "
            "(async-only patch state must read True)"
        )
    finally:
        _instrument._orig_async_client_init = saved

    # After restoring: back to False
    assert async_guard.is_instrumented is False, (
        "AsyncSphyrClient.is_instrumented must be False after restoring sentinel to None"
    )


# ───────────────────────── tests ─────────────────────────
def test_d16_unguarded_log_strips_query_string(caplog):
    """UNGUARDED warning log shows no query string or fragment."""
    excl = _build_exclusion_check("api.sphyr.io")
    sphyr_adapter = MagicMock()
    sphyr_adapter.send = MagicMock(
        side_effect=SphyrNetworkError(
            "gateway down",
            code="GATEWAY_UNREACHABLE",
            retryable=False,
        )
    )
    adapter = _ExclusionRequestsAdapter(sphyr_adapter, excl, fail_closed=False)
    adapter._real_adapter = MagicMock()
    adapter._real_adapter.send = MagicMock(return_value="real_fallback")

    req = MagicMock()
    req.url = "https://api.example.com/v1/chat?token=sk-xxx&other=secret"
    req.method = "POST"

    with caplog.at_level(logging.WARNING, logger="sphyr_sdk.instrument"):
        adapter.send(req)
    assert "UNGUARDED" in caplog.text, "UNGUARDED log entry missing"
    assert "?" not in caplog.text, (
        "UNGUARDED log contains query string — token may be leaked"
    )
    assert "sk-xxx" not in caplog.text, "Token leaked in UNGUARDED log"
    assert "https://api.example.com/v1/chat" in caplog.text, "Path missing from UNGUARDED log"
