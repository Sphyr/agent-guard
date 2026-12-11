# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_trace_id_autogen.py

Per-request trace_id auto-generation (replay-collision fix).

The v2 request signature's only per-call entropy is `ts` (seconds). The gateway
replay cache keys on the sig alone, so two byte-identical requests in the same
second collide -> SIG_INVALID. Fix: default `trace_id` to a fresh UUID4 per
request (trace_id is a signed AND transmitted payload field, so a fresh UUID
makes each sig unique).

Tests both SphyrClient's underlying AgentGuardClient (sync) and
AsyncAgentGuardClient (async). We construct clients via ``__new__`` (as
test_signing_edge_parity.py does) and stub the session/nonce + _call_tool so no
HTTP/subprocess is involved. asyncio_mode = "auto" (pyproject.toml) -> async
tests need no decorator.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List

import pytest

from sphyr_sdk.agent_guard_utils import AgentGuardClient, AsyncAgentGuardClient
from sphyr_sdk._signing import sign_request
from sphyr_sdk.errors import SphyrAuthError

SECRET = "test-signing-secret"
NONCE = "session-nonce-1"
URL = "https://api.example.com/items"


def _wrap(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Wrap a parsed dict in the raw MCP tool-result envelope _parse_result reads."""
    return {"content": [{"text": json.dumps(obj)}]}


def _is_uuid4(value: str) -> None:
    """Assert `value` is a real UUID4 (raises ValueError otherwise)."""
    parsed = uuid.UUID(value, version=4)
    # uuid.UUID(x, version=4) coerces the version bits; re-stringify + compare to
    # prove the input already WAS a v4, not merely coercible to one.
    assert str(parsed) == value
    assert parsed.version == 4


# ─── Sync harness ────────────────────────────────────────────────────────────

def _make_sync(responses: List[Dict[str, Any]]) -> tuple[AgentGuardClient, List[Dict[str, Any]]]:
    """Build a sync client whose _call_tool returns `responses` in order and
    records a snapshot of the args dict for each sphyr_net call."""
    client = AgentGuardClient.__new__(AgentGuardClient)
    client._secret = SECRET
    client._sess_nonce = NONCE
    client._allow_degraded = False
    calls: List[Dict[str, Any]] = []
    it = iter(responses)

    def _call_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        # Snapshot: the args dict is mutated in place across a retry, so copy now.
        calls.append(dict(arguments))
        return _wrap(next(it))

    def _get_session() -> str:
        return "sess-token-A"

    def _refresh_session() -> str:
        # A real refresh mints a NEW session nonce; mutate so the retry sig differs.
        client._sess_nonce = "session-nonce-2"
        return "sess-token-B"

    client.get_session = _get_session
    client.refresh_session = _refresh_session
    client._call_tool = _call_tool
    return client, calls


# ─── Async harness ───────────────────────────────────────────────────────────

def _make_async(responses: List[Dict[str, Any]]) -> tuple[AsyncAgentGuardClient, List[Dict[str, Any]]]:
    import httpx

    client = AsyncAgentGuardClient.__new__(AsyncAgentGuardClient)
    client._secret = SECRET
    client._sess_nonce = NONCE
    client._allow_degraded = False
    # sphyr_net's except clause references self._httpx.{ConnectError,TimeoutException};
    # Python evaluates it whenever anything raises inside the try (e.g. a bounded-retry
    # SphyrAuthError), so the harness must carry a real httpx module.
    client._httpx = httpx
    calls: List[Dict[str, Any]] = []
    it = iter(responses)

    async def _call_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        calls.append(dict(arguments))
        return _wrap(next(it))

    async def _get_session() -> str:
        return "sess-token-A"

    async def _refresh_session() -> str:
        client._sess_nonce = "session-nonce-2"
        return "sess-token-B"

    client.get_session = _get_session
    client.refresh_session = _refresh_session
    client._call_tool = _call_tool
    return client, calls


_OK = {"ok": True, "status": 200}


# ─── Sync tests ──────────────────────────────────────────────────────────────

def test_sync_absent_trace_id_is_generated_uuid4():
    client, calls = _make_sync([_OK])
    client.sphyr_net(URL)
    assert len(calls) == 1
    _is_uuid4(calls[0]["trace_id"])


def test_sync_two_calls_get_distinct_trace_ids_and_sigs():
    client, calls = _make_sync([_OK, _OK])
    client.sphyr_net(URL)
    client.sphyr_net(URL)
    assert len(calls) == 2
    t0, t1 = calls[0]["trace_id"], calls[1]["trace_id"]
    _is_uuid4(t0)
    _is_uuid4(t1)
    assert t0 != t1, "each request must get a fresh trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "distinct trace_id -> distinct sig"


def test_sync_supplied_trace_id_is_passed_through_unchanged():
    client, calls = _make_sync([_OK])
    client.sphyr_net(URL, trace_id="user-supplied-trace")
    assert len(calls) == 1
    assert calls[0]["trace_id"] == "user-supplied-trace"


def test_sync_sig_commits_the_generated_trace_id():
    client, calls = _make_sync([_OK])
    client.sphyr_net(URL, method="GET", category="api-call")
    assert len(calls) == 1
    args = calls[0]
    recomputed = sign_request(
        SECRET,
        nonce=NONCE,
        ts=str(args["ts"]),
        url=URL,
        method="GET",
        body=None,
        headers=None,
        cat="api-call",
        trace_id=args["trace_id"],
    )
    assert args["sig"] == recomputed, "sig must commit the generated trace_id"


def test_sync_preflight_path_gets_a_uuid4():
    client, calls = _make_sync([_OK])
    client.sphyr_net(URL, preflight=True)
    assert len(calls) == 1
    assert calls[0]["preflight"] is True
    _is_uuid4(calls[0]["trace_id"])


def test_sync_sess_invalid_retry_reuses_same_trace_id_new_sig():
    client, calls = _make_sync([{"code": "SESS_INVALID"}, _OK])
    client.sphyr_net(URL)
    assert len(calls) == 2, "expected one retry after SESS_INVALID"
    _is_uuid4(calls[0]["trace_id"])
    assert calls[0]["trace_id"] == calls[1]["trace_id"], "retry reuses the same trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "retry sig differs (fresh nonce/ts)"


def test_sync_sess_ip_mismatch_retry_reuses_same_trace_id_new_sig():
    # A NAT/CGNAT egress-IP shift yields SESS_IP_MISMATCH; the SDK must refresh and
    # retry once, exactly like SESS_INVALID.
    client, calls = _make_sync([{"code": "SESS_IP_MISMATCH"}, _OK])
    client.sphyr_net(URL)
    assert len(calls) == 2, "expected one retry after SESS_IP_MISMATCH"
    _is_uuid4(calls[0]["trace_id"])
    assert calls[0]["trace_id"] == calls[1]["trace_id"], "retry reuses the same trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "retry sig differs (fresh nonce/ts)"


def test_sync_sess_ip_mismatch_retry_is_bounded():
    # Both the original call AND the retry come back SESS_IP_MISMATCH — the SDK must
    # give up after one retry (raise), never loop.
    mismatch = {"code": "SESS_IP_MISMATCH", "error": "Session IP mismatch. Re-authenticate via audit_sess."}
    client, calls = _make_sync([mismatch, mismatch])
    with pytest.raises(SphyrAuthError) as exc:
        client.sphyr_net(URL)
    assert exc.value.code == "SESS_IP_MISMATCH"
    assert len(calls) == 2, "bounded to exactly one retry (original + retry)"


# ─── Async tests ─────────────────────────────────────────────────────────────

async def test_async_absent_trace_id_is_generated_uuid4():
    client, calls = _make_async([_OK])
    await client.sphyr_net(URL)
    assert len(calls) == 1
    _is_uuid4(calls[0]["trace_id"])


async def test_async_two_calls_get_distinct_trace_ids_and_sigs():
    client, calls = _make_async([_OK, _OK])
    await client.sphyr_net(URL)
    await client.sphyr_net(URL)
    assert len(calls) == 2
    t0, t1 = calls[0]["trace_id"], calls[1]["trace_id"]
    _is_uuid4(t0)
    _is_uuid4(t1)
    assert t0 != t1, "each request must get a fresh trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "distinct trace_id -> distinct sig"


async def test_async_supplied_trace_id_is_passed_through_unchanged():
    client, calls = _make_async([_OK])
    await client.sphyr_net(URL, trace_id="user-supplied-trace")
    assert len(calls) == 1
    assert calls[0]["trace_id"] == "user-supplied-trace"


async def test_async_sig_commits_the_generated_trace_id():
    client, calls = _make_async([_OK])
    await client.sphyr_net(URL, method="GET", category="api-call")
    assert len(calls) == 1
    args = calls[0]
    recomputed = sign_request(
        SECRET,
        nonce=NONCE,
        ts=str(args["ts"]),
        url=URL,
        method="GET",
        body=None,
        headers=None,
        cat="api-call",
        trace_id=args["trace_id"],
    )
    assert args["sig"] == recomputed, "sig must commit the generated trace_id"


async def test_async_preflight_path_gets_a_uuid4():
    client, calls = _make_async([_OK])
    await client.sphyr_net(URL, preflight=True)
    assert len(calls) == 1
    assert calls[0]["preflight"] is True
    _is_uuid4(calls[0]["trace_id"])


async def test_async_sess_invalid_retry_reuses_same_trace_id_new_sig():
    client, calls = _make_async([{"code": "SESS_INVALID"}, _OK])
    await client.sphyr_net(URL)
    assert len(calls) == 2, "expected one retry after SESS_INVALID"
    _is_uuid4(calls[0]["trace_id"])
    assert calls[0]["trace_id"] == calls[1]["trace_id"], "retry reuses the same trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "retry sig differs (fresh nonce/ts)"


async def test_async_sess_ip_mismatch_retry_reuses_same_trace_id_new_sig():
    client, calls = _make_async([{"code": "SESS_IP_MISMATCH"}, _OK])
    await client.sphyr_net(URL)
    assert len(calls) == 2, "expected one retry after SESS_IP_MISMATCH"
    _is_uuid4(calls[0]["trace_id"])
    assert calls[0]["trace_id"] == calls[1]["trace_id"], "retry reuses the same trace_id"
    assert calls[0]["sig"] != calls[1]["sig"], "retry sig differs (fresh nonce/ts)"


async def test_async_sess_ip_mismatch_retry_is_bounded():
    mismatch = {"code": "SESS_IP_MISMATCH", "error": "Session IP mismatch. Re-authenticate via audit_sess."}
    client, calls = _make_async([mismatch, mismatch])
    with pytest.raises(SphyrAuthError) as exc:
        await client.sphyr_net(URL)
    assert exc.value.code == "SESS_IP_MISMATCH"
    assert len(calls) == 2, "bounded to exactly one retry (original + retry)"
