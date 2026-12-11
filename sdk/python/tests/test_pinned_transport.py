# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_pinned_transport.py

Connection pinning for AsyncAgentGuardClient. Concurrent gateway fan-out must ride
ONE persistent HTTP/2 connection so every request presents the same egress IP and
cannot trip the server's session-IP binding on NAT/CGNAT hosts.

These tests exercise _get_client()'s wiring and lifecycle with a fake httpx module
(no sockets opened): connection reuse within a loop, per-event-loop recreation
(the asyncio.run() singleton hazard), the h2-absent / non-https gates, aclose(),
that the degraded path stays per-call, and that the AsyncSphyrClient wrapper acloses
the legacy client on __aexit__. Clients are built via __new__ + attribute injection,
matching test_trace_id_autogen.py.
"""

from __future__ import annotations

import asyncio
import types
from typing import Any

import httpx
import pytest

from sphyr_sdk.agent_guard_utils import AsyncAgentGuardClient


def _make_pinnable(*, h2: bool = True, pin: bool = True, https: bool = True) -> AsyncAgentGuardClient:
    c = AsyncAgentGuardClient.__new__(AsyncAgentGuardClient)
    c._httpx = httpx
    c._timeout = 30.0
    c._pin_connection = pin
    c._is_https = https
    c._h2_available = h2
    c._client = None
    c._client_loop = None
    return c


def _fake_httpx(record: dict[str, Any] | None = None, counter: dict[str, int] | None = None) -> types.SimpleNamespace:
    """A stand-in httpx module whose AsyncClient records ctor kwargs / counts constructions
    and never opens a socket. Real httpx.Limits is reused so its fields stay inspectable."""

    class FakeAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            if record is not None:
                record.clear()
                record.update(kwargs)
            if counter is not None:
                counter["n"] = counter.get("n", 0) + 1

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            pass

        async def request(self, **_kwargs: Any) -> Any:
            return types.SimpleNamespace(status_code=200, text="ok")

        async def aclose(self) -> None:
            if counter is not None:
                counter["closed"] = counter.get("closed", 0) + 1

    return types.SimpleNamespace(AsyncClient=FakeAsyncClient, Limits=httpx.Limits)


async def test_persistent_client_reused_within_one_loop():
    c = _make_pinnable()
    c._httpx = _fake_httpx()
    a = c._get_client()
    b = c._get_client()
    assert a is b, "the pinned client must be reused across calls within a loop"
    await c.aclose()


async def test_pinned_construction_uses_http2_and_single_connection():
    record: dict[str, Any] = {}
    c = _make_pinnable()
    c._httpx = _fake_httpx(record=record)
    c._get_client()
    assert record["http2"] is True
    limits = record["limits"]
    assert limits.max_connections == 1
    assert limits.max_keepalive_connections == 1


async def test_no_pin_when_h2_absent():
    record: dict[str, Any] = {}
    c = _make_pinnable(h2=False)
    c._httpx = _fake_httpx(record=record)
    c._get_client()
    # h2-absent: a persistent client with DEFAULT limits, never a serializing h1 pin.
    assert "http2" not in record
    assert "limits" not in record


async def test_no_pin_for_non_https():
    record: dict[str, Any] = {}
    c = _make_pinnable(https=False)
    c._httpx = _fake_httpx(record=record)
    c._get_client()
    assert "http2" not in record
    assert "limits" not in record


def test_client_recreated_across_event_loops():
    # A module-level singleton reused across separate asyncio.run() calls binds a stale
    # client to a dead loop; _get_client must transparently recreate it (else the second
    # run raises "Event loop is closed"). This is the regression the design guards against.
    c = _make_pinnable()
    c._httpx = _fake_httpx()

    async def grab() -> Any:
        return c._get_client()

    a = asyncio.run(grab())
    b = asyncio.run(grab())  # must not raise; must produce a fresh client
    assert a is not b, "client must be recreated on a new event loop"


async def test_aclose_releases_and_clears_client():
    counter: dict[str, int] = {}
    c = _make_pinnable()
    c._httpx = _fake_httpx(counter=counter)
    c._get_client()
    await c.aclose()
    assert counter.get("closed") == 1
    assert c._client is None
    assert c._client_loop is None
    # Idempotent — a second aclose is a harmless no-op.
    await c.aclose()
    assert counter.get("closed") == 1


async def test_degraded_fallback_constructs_per_call_and_never_pins():
    counter: dict[str, int] = {}
    c = _make_pinnable()
    c._whitelist = frozenset({"api.openai.com"})
    c._httpx = _fake_httpx(counter=counter)

    def _boom() -> Any:
        raise AssertionError("degraded fallback must not use the pinned client")

    c._get_client = _boom  # type: ignore[method-assign]

    with pytest.warns(RuntimeWarning):
        await c._degraded_fallback("https://api.openai.com/x", "GET", None, {}, "GATEWAY_UNREACHABLE")
        await c._degraded_fallback("https://api.openai.com/x", "GET", None, {}, "GATEWAY_UNREACHABLE")
    assert counter.get("n") == 2, "degraded fallback constructs a fresh client per call"


async def test_async_wrapper_aexit_acloses_legacy_client():
    from sphyr_sdk.client import AsyncSphyrClient

    wrapper = AsyncSphyrClient.__new__(AsyncSphyrClient)
    closed = {"v": False}

    class FakeLegacy:
        async def aclose(self) -> None:
            closed["v"] = True

    wrapper._legacy_client = FakeLegacy()
    wrapper.uninstrument = lambda: None  # type: ignore[method-assign]

    async with wrapper:
        pass
    assert closed["v"] is True, "__aexit__ must aclose the legacy client to release sockets"
