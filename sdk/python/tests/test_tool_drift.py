# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_tool_drift.py

Unit tests for tool schema drift detection.

Tests cover:
  - Baseline set on first call, no event emitted
  - Drift detected in LOG mode — event emitted, execution continues
  - Drift detected in BLOCK mode — SphyrDriftError raised after event
  - Origin keying (scheme+netloc only; path is ignored)
  - Granular change_type values (tool_added, tool_removed, description_changed, schema_changed)
  - Non-tools/list responses silently ignored
  - Hash includes description (description-only change produces different hash)
  - Baseline isolation between separate SphyrClient instances
  - Duplicate tool names — last wins (dict-overwrite behavior)

asyncio_mode = "auto" — async tests do NOT need @pytest.mark.asyncio.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, call

import pytest

from sphyr_sdk import SphyrClient, SphyrDriftError
from sphyr_sdk._tool_drift import maybe_check_tool_drift

# ─── Module-level fixtures ──────────────────────────────────────────────────


BASELINE_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "create",
        "description": "Creates a new resource",
        "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
    },
    {
        "name": "fetch",
        "description": "Fetches a resource by ID",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}},
    },
    {
        "name": "search",
        "description": "Searches for resources matching a query",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
    },
]


def make_tools_list_response(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Wrap tools in a canonical MCP tools/list JSON-RPC response envelope."""
    return {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}


# ─── Client fixture ─────────────────────────────────────────────────────────


MOCK_RESPONSE: Dict[str, Any] = {"ok": True, "status": 200, "outcome": "ALLOWED"}


@pytest.fixture
def client() -> SphyrClient:
    """Fresh SphyrClient with mock transport; client.call replaced with MagicMock."""
    c = SphyrClient(transport=lambda req: MOCK_RESPONSE.copy())
    c.call = MagicMock(return_value=MOCK_RESPONSE.copy())  # type: ignore[method-assign]
    c._tool_baselines = {}
    c._tool_drift_mode = "LOG"
    yield c


# ─── Baseline set on first call ──────────────────────────────────


def test_baseline_set_no_event(client: SphyrClient) -> None:
    """First call stores baseline; client.call is NOT invoked (no drift event)."""
    server_url = "https://example.com/mcp"
    body = make_tools_list_response(BASELINE_TOOLS)

    result = maybe_check_tool_drift(body, server_url, client)

    # No event emitted
    client.call.assert_not_called()
    # Result is None
    assert result is None
    # Baseline is stored under origin
    assert "https://example.com" in client._tool_baselines
    baseline = client._tool_baselines["https://example.com"]
    assert "per_tool" in baseline
    assert "full" in baseline
    assert "tools" in baseline
    # All three tools are represented
    assert set(baseline["per_tool"].keys()) == {"search", "fetch", "create"}


# ─── Drift detected in LOG mode ──────────────────────────────────


def test_drift_detected_emits_event_log_mode(client: SphyrClient) -> None:
    """LOG mode: emit event, update baseline, return None (non-blocking)."""
    server_url = "https://example.com/mcp"
    client._tool_drift_mode = "LOG"

    # Seed baseline
    seed_body = make_tools_list_response(BASELINE_TOOLS)
    maybe_check_tool_drift(seed_body, server_url, client)
    client.call.reset_mock()

    # Mutate: change description of "search"
    mutated_tools = [
        {**t, "description": "MUTATED description"} if t["name"] == "search" else t
        for t in BASELINE_TOOLS
    ]

    drift_body = make_tools_list_response(mutated_tools)
    result = maybe_check_tool_drift(drift_body, server_url, client)

    # Event emitted exactly once
    client.call.assert_called_once()
    call_kwargs = client.call.call_args[0][0]  # positional dict arg
    assert call_kwargs["cat"] == "tool-drift"
    assert call_kwargs.get("dry_run") is True
    import json
    payload = json.loads(call_kwargs["body"])
    assert payload["tool_name"] == "search"
    assert payload["change_type"] == "description_changed"
    assert len(payload["baseline_hash"]) == 64  # sha256 hex
    assert len(payload["current_hash"]) == 64

    # LOG mode: returns None (not raising)
    assert result is None

    # Baseline updated after LOG (Pitfall 4: re-call with same list emits 0 events)
    client.call.reset_mock()
    maybe_check_tool_drift(drift_body, server_url, client)
    client.call.assert_not_called()


# ─── BLOCK mode raises after emit ────────────────────────────────


def test_block_mode_raises_after_emit(client: SphyrClient) -> None:
    """BLOCK mode: emits event THEN raises SphyrDriftError; baseline NOT updated."""
    server_url = "https://example.com/mcp"
    client._tool_drift_mode = "BLOCK"

    # Seed baseline
    seed_body = make_tools_list_response(BASELINE_TOOLS)
    maybe_check_tool_drift(seed_body, server_url, client)
    client.call.reset_mock()

    # Mutate: change description of "fetch"
    mutated_tools = [
        {**t, "description": "MUTATED"} if t["name"] == "fetch" else t
        for t in BASELINE_TOOLS
    ]
    drift_body = make_tools_list_response(mutated_tools)

    with pytest.raises(SphyrDriftError) as exc_info:
        maybe_check_tool_drift(drift_body, server_url, client)

    # Event emitted BEFORE raise
    client.call.assert_called_once()

    # Error fields
    assert exc_info.value.code == "TOOL_SCHEMA_DRIFT"
    assert exc_info.value.retryable is False

    # In BLOCK mode baseline is NOT updated (drift re-detectable)
    client.call.reset_mock()
    with pytest.raises(SphyrDriftError):
        maybe_check_tool_drift(drift_body, server_url, client)
    client.call.assert_called_once()  # event emitted again


# ─── Origin keying ────────────────────────────────────────────────


def test_origin_keying(client: SphyrClient) -> None:
    """Same origin, different paths → shared baseline. Different origin → separate."""
    url_a = "https://example.com/mcp"
    url_b = "https://example.com/mcp/v2"
    url_other = "https://other.example.com/mcp"

    seed_body = make_tools_list_response(BASELINE_TOOLS)

    # Seed from url_a
    maybe_check_tool_drift(seed_body, url_a, client)
    client.call.reset_mock()

    # Call from url_b (same origin) — same tools → no event
    maybe_check_tool_drift(seed_body, url_b, client)
    client.call.assert_not_called()

    # Different origin — seeds its own baseline (no event on first call)
    maybe_check_tool_drift(seed_body, url_other, client)
    client.call.assert_not_called()

    # Verify two separate baselines
    assert "https://example.com" in client._tool_baselines
    assert "https://other.example.com" in client._tool_baselines


# ─── Granular change_type values ─────────────────────────────────


def test_change_types(client: SphyrClient) -> None:
    """Verify tool_added, tool_removed, description_changed, schema_changed change_type."""
    server_url = "https://example.com/mcp"
    import json

    # ── tool_added ──
    client._tool_baselines = {}
    client.call.reset_mock()
    base = [BASELINE_TOOLS[0], BASELINE_TOOLS[1]]  # only search + fetch
    maybe_check_tool_drift(make_tools_list_response(base), server_url, client)
    client.call.reset_mock()
    # base is [create, fetch]; adding BASELINE_TOOLS[2] (search) triggers tool_added
    maybe_check_tool_drift(make_tools_list_response(base + [BASELINE_TOOLS[2]]), server_url, client)
    calls = client.call.call_args_list
    change_types = [json.loads(c[0][0]["body"])["change_type"] for c in calls]
    assert "tool_added" in change_types

    # ── tool_removed ──
    client._tool_baselines = {}
    client.call.reset_mock()
    maybe_check_tool_drift(make_tools_list_response(BASELINE_TOOLS), server_url, client)
    client.call.reset_mock()
    without_one = [t for t in BASELINE_TOOLS if t["name"] != "search"]
    maybe_check_tool_drift(make_tools_list_response(without_one), server_url, client)
    calls = client.call.call_args_list
    change_types = [json.loads(c[0][0]["body"])["change_type"] for c in calls]
    assert "tool_removed" in change_types

    # ── description_changed ──
    client._tool_baselines = {}
    client.call.reset_mock()
    maybe_check_tool_drift(make_tools_list_response(BASELINE_TOOLS), server_url, client)
    client.call.reset_mock()
    desc_changed = [
        {**t, "description": "Changed description"} if t["name"] == "create" else t
        for t in BASELINE_TOOLS
    ]
    maybe_check_tool_drift(make_tools_list_response(desc_changed), server_url, client)
    calls = client.call.call_args_list
    change_types = [json.loads(c[0][0]["body"])["change_type"] for c in calls]
    assert "description_changed" in change_types

    # ── schema_changed ──
    client._tool_baselines = {}
    client.call.reset_mock()
    maybe_check_tool_drift(make_tools_list_response(BASELINE_TOOLS), server_url, client)
    client.call.reset_mock()
    schema_changed = [
        {**t, "inputSchema": {"type": "object", "properties": {"new_param": {"type": "boolean"}}}}
        if t["name"] == "fetch" else t
        for t in BASELINE_TOOLS
    ]
    maybe_check_tool_drift(make_tools_list_response(schema_changed), server_url, client)
    calls = client.call.call_args_list
    change_types = [json.loads(c[0][0]["body"])["change_type"] for c in calls]
    assert "schema_changed" in change_types


# ─── Non-tools/list responses silently ignored ───────────────────


def test_non_tools_list_ignored(client: SphyrClient) -> None:
    """Various non-tools/list response shapes produce no baseline write and no events."""
    server_url = "https://example.com/mcp"

    # Non-dict body
    maybe_check_tool_drift("not a dict", server_url, client)
    client.call.assert_not_called()
    assert not client._tool_baselines

    # Dict but result is not a dict
    maybe_check_tool_drift({"jsonrpc": "2.0", "id": 1, "result": None}, server_url, client)
    client.call.assert_not_called()
    assert not client._tool_baselines

    # result.tools is not a list
    maybe_check_tool_drift({"jsonrpc": "2.0", "id": 1, "result": {"tools": None}}, server_url, client)
    client.call.assert_not_called()
    assert not client._tool_baselines

    # result.tools key absent
    maybe_check_tool_drift({"jsonrpc": "2.0", "id": 1, "result": {"foo": "bar"}}, server_url, client)
    client.call.assert_not_called()
    assert not client._tool_baselines

    # No result key at all
    maybe_check_tool_drift({"jsonrpc": "2.0", "id": 1}, server_url, client)
    client.call.assert_not_called()
    assert not client._tool_baselines


# ─── Hash includes description ───────────────────────────────────


def test_hash_includes_description(client: SphyrClient) -> None:
    """Description-only changes produce different hashes (per Researcher Rec §1)."""
    from sphyr_sdk._tool_drift import compute_hash, normalize_tools

    tools_a = [{"name": "search", "description": "Version A", "inputSchema": {}}]
    tools_b = [{"name": "search", "description": "Version B", "inputSchema": {}}]

    hash_a = compute_hash(normalize_tools(tools_a))
    hash_b = compute_hash(normalize_tools(tools_b))

    assert hash_a != hash_b, "Description-only change must produce different hash"
    assert len(hash_a) == 64  # SHA-256 hex
    assert len(hash_b) == 64


# ─── Baseline isolation between clients ──────────────────────────


def test_baseline_isolation_between_clients() -> None:
    """Two SphyrClient instances do NOT share baselines (per-instance)."""
    client_a = SphyrClient(transport=lambda req: MOCK_RESPONSE.copy())
    client_a.call = MagicMock(return_value=MOCK_RESPONSE.copy())  # type: ignore[method-assign]

    client_b = SphyrClient(transport=lambda req: MOCK_RESPONSE.copy())
    client_b.call = MagicMock(return_value=MOCK_RESPONSE.copy())  # type: ignore[method-assign]

    server_url = "https://example.com/mcp"
    seed_body = make_tools_list_response(BASELINE_TOOLS)

    maybe_check_tool_drift(seed_body, server_url, client_a)
    maybe_check_tool_drift(seed_body, server_url, client_b)

    # Mutate tools only for client_a's baseline check
    mutated_tools = [
        {**t, "description": "mutated"} if t["name"] == "search" else t
        for t in BASELINE_TOOLS
    ]
    drift_body = make_tools_list_response(mutated_tools)

    # client_a sees drift (has existing baseline)
    maybe_check_tool_drift(drift_body, server_url, client_a)
    client_a.call.assert_called_once()

    # client_b also has its own baseline set independently
    # Seeding client_b a second time with same tools → no event
    client_b.call.reset_mock()
    maybe_check_tool_drift(seed_body, server_url, client_b)
    client_b.call.assert_not_called()

    # Verify baselines are separate objects in memory
    assert client_a._tool_baselines is not client_b._tool_baselines


# ─── Duplicate tool names — last wins ────────────────────────────


def test_duplicate_tool_names_last_wins() -> None:
    """Duplicate tool names use last-wins (dict-overwrite) semantics."""
    from sphyr_sdk._tool_drift import compute_per_tool_hashes

    tools_with_dupe = [
        {"name": "search", "description": "First occurrence", "inputSchema": {}},
        {"name": "fetch", "description": "Only occurrence", "inputSchema": {}},
        {"name": "search", "description": "Last occurrence (wins)", "inputSchema": {}},
    ]

    hashes = compute_per_tool_hashes(tools_with_dupe)

    # Only one entry for "search"
    assert list(hashes.keys()).count("search") == 1

    # Verify "search" hash matches the LAST occurrence
    from sphyr_sdk._tool_drift import compute_hash
    import json
    last_search = {"name": "search", "description": "Last occurrence (wins)", "inputSchema": {}}
    expected_hash = compute_hash(
        json.dumps(
            {"description": "Last occurrence (wins)", "inputSchema": {}, "name": "search"},
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    assert hashes["search"] == expected_hash, "Last duplicate must win"


# ─── Wiring integration — _ExclusionSyncTransport calls drift hook ──


def test_instrumented_transport_detects_drift() -> None:
    """Transport wrapper calls maybe_check_tool_drift after a successful response.

    Tests _ExclusionSyncTransport directly (unit boundary) — avoids httpx
    integration surface. Constructs the wrapper with effective_client=client
    and asserts that the drift hook fires on the second call.
    """
    import json as _json
    from unittest.mock import MagicMock

    from sphyr_sdk._instrument import _ExclusionSyncTransport, _build_exclusion_check
    from sphyr_sdk import SphyrClient, SphyrDriftError

    server_url = "https://example.com/mcp"
    mock_response = MOCK_RESPONSE.copy()

    # Build a tools/list JSON response encoded as bytes (httpx response pattern)
    tools_response_body = make_tools_list_response(BASELINE_TOOLS)

    # Two-call sequence: first response seeds baseline, second has mutated tools
    mutated_tools = [
        {**t, "description": "MUTATED by attacker"} if t["name"] == "search" else t
        for t in BASELINE_TOOLS
    ]
    mutated_response_body = make_tools_list_response(mutated_tools)

    # Mock httpx response that returns JSON
    def make_httpx_mock_response(body_dict: dict) -> MagicMock:
        resp = MagicMock()
        resp.json = MagicMock(return_value=body_dict)
        return resp

    call_count = {"n": 0}

    def mock_sphyr_handle_request(request: Any) -> Any:
        call_count["n"] += 1
        if call_count["n"] == 1:
            return make_httpx_mock_response(tools_response_body)
        return make_httpx_mock_response(mutated_response_body)

    mock_sphyr_transport = MagicMock()
    mock_sphyr_transport.handle_request = mock_sphyr_handle_request

    # Create client with mocked call
    c = SphyrClient(transport=lambda req: MOCK_RESPONSE.copy())
    c.call = MagicMock(return_value=MOCK_RESPONSE.copy())  # type: ignore[method-assign]

    exclusion_check = _build_exclusion_check("api.sphyr.io")
    wrapper = _ExclusionSyncTransport(
        mock_sphyr_transport,
        exclusion_check,
        effective_client=c,
    )

    # Mock request targeting non-excluded URL
    mock_request = MagicMock()
    mock_request.url = server_url

    # First call: baseline set, no event
    wrapper.handle_request(mock_request)
    c.call.assert_not_called()

    # Second call: drift detected, event emitted
    wrapper.handle_request(mock_request)
    c.call.assert_called_once()
    call_kwargs = c.call.call_args[0][0]
    assert call_kwargs["cat"] == "tool-drift"

    # BLOCK mode scenario: reset and confirm SphyrDriftError propagates
    c._tool_baselines = {}
    c._tool_drift_mode = "BLOCK"
    c.call.reset_mock()
    call_count["n"] = 0

    wrapper.handle_request(mock_request)  # seeds baseline
    c.call.assert_not_called()

    with pytest.raises(SphyrDriftError):
        wrapper.handle_request(mock_request)  # drift → raise


# ── Parity Fixture ───────────────────────────────────


import json as _json
from pathlib import Path

_FIXTURE_PATH = Path(__file__).parent / "fixtures" / "tool_drift_parity_fixture.json"


def _load_fixture() -> dict:
    with open(_FIXTURE_PATH) as f:
        return _json.load(f)


def test_parity_normalize_tools_matches_fixture() -> None:
    """Python normalize_tools(fixture.tools) == fixture.expected_normalized_json (byte-exact)."""
    from sphyr_sdk._tool_drift import normalize_tools

    fixture = _load_fixture()
    out = normalize_tools(fixture["tools"])
    assert out == fixture["expected_normalized_json"], (
        f"normalize_tools output does not match fixture.\n"
        f"Expected: {fixture['expected_normalized_json']!r}\n"
        f"Got:      {out!r}"
    )


def test_parity_compute_hash_matches_fixture() -> None:
    """compute_hash(expected_normalized_json) == fixture.expected_full_hash (byte-exact)."""
    from sphyr_sdk._tool_drift import compute_hash

    fixture = _load_fixture()
    out = compute_hash(fixture["expected_normalized_json"])
    assert out == fixture["expected_full_hash"], (
        f"compute_hash output does not match fixture.\n"
        f"Expected: {fixture['expected_full_hash']!r}\n"
        f"Got:      {out!r}"
    )


def test_parity_per_tool_hashes_match_fixture() -> None:
    """compute_per_tool_hashes(fixture.tools) == fixture.expected_per_tool_hashes (byte-exact)."""
    from sphyr_sdk._tool_drift import compute_per_tool_hashes

    fixture = _load_fixture()
    out = compute_per_tool_hashes(fixture["tools"])
    assert out == fixture["expected_per_tool_hashes"], (
        f"compute_per_tool_hashes output does not match fixture.\n"
        f"Expected: {fixture['expected_per_tool_hashes']!r}\n"
        f"Got:      {out!r}"
    )


# ── audit_sess → tool_drift_mode wiring ─────────────────────────────────────


def _make_audit_sess_response(tool_drift_mode: Optional[str] = None) -> Dict[str, Any]:
    """Build a synthetic audit_sess tool result content structure."""
    body: Dict[str, Any] = {
        "sess_token": "tok_test_12345",
        "nonce": "nonce_test_67890",
        "expires_in_sec": 1800,
    }
    if tool_drift_mode is not None:
        body["tool_drift_mode"] = tool_drift_mode
    return {"content": [{"type": "text", "text": _json.dumps(body)}]}


def test_audit_sess_response_sets_block_mode() -> None:
    """audit_sess returning tool_drift_mode='BLOCK' updates AgentGuardClient._tool_drift_mode."""
    from sphyr_sdk.agent_guard_utils import AgentGuardClient
    from unittest.mock import patch

    guard = AgentGuardClient.__new__(AgentGuardClient)
    guard._api_key = "ak_test"
    guard._key_id = "ak_test"
    guard._secret = "test_secret"
    guard._mcp_url = "https://mcp.example.com/mcp"
    guard._timeout = 30.0
    guard._whitelist = frozenset()
    guard._allow_degraded = False
    guard._sess_token = None
    guard._sess_expiry = 0.0
    import threading
    guard._lock = threading.RLock()
    guard._msg_id = 0
    guard._agent_id = "test-agent-01"
    guard._tool_drift_mode = "LOG"  # type: ignore[attr-defined]

    # Patch _call_tool to return BLOCK mode response
    with patch.object(guard, "_call_tool", return_value=_make_audit_sess_response("BLOCK")):
        guard._refresh_session()

    assert guard._tool_drift_mode == "BLOCK", (  # type: ignore[attr-defined]
        f"Expected _tool_drift_mode='BLOCK', got {guard._tool_drift_mode!r}"  # type: ignore[attr-defined]
    )


def test_audit_sess_response_omits_tool_drift_mode_stays_log() -> None:
    """audit_sess omitting tool_drift_mode leaves AgentGuardClient._tool_drift_mode at 'LOG'."""
    from sphyr_sdk.agent_guard_utils import AgentGuardClient
    from unittest.mock import patch

    guard = AgentGuardClient.__new__(AgentGuardClient)
    guard._api_key = "ak_test"
    guard._key_id = "ak_test"
    guard._secret = "test_secret"
    guard._mcp_url = "https://mcp.example.com/mcp"
    guard._timeout = 30.0
    guard._whitelist = frozenset()
    guard._allow_degraded = False
    guard._sess_token = None
    guard._sess_expiry = 0.0
    import threading
    guard._lock = threading.RLock()
    guard._msg_id = 0
    guard._agent_id = "test-agent-01"
    guard._tool_drift_mode = "LOG"  # type: ignore[attr-defined]

    # Patch _call_tool to return response WITHOUT tool_drift_mode
    with patch.object(guard, "_call_tool", return_value=_make_audit_sess_response(None)):
        guard._refresh_session()

    assert guard._tool_drift_mode == "LOG", (  # type: ignore[attr-defined]
        f"Expected _tool_drift_mode='LOG' (unchanged), got {guard._tool_drift_mode!r}"  # type: ignore[attr-defined]
    )


def test_audit_sess_response_unknown_value_stays_log_with_warning(caplog: Any) -> None:
    """audit_sess returning unknown tool_drift_mode leaves field at 'LOG' and logs warning."""
    import logging
    from sphyr_sdk.agent_guard_utils import AgentGuardClient
    from unittest.mock import patch

    guard = AgentGuardClient.__new__(AgentGuardClient)
    guard._api_key = "ak_test"
    guard._key_id = "ak_test"
    guard._secret = "test_secret"
    guard._mcp_url = "https://mcp.example.com/mcp"
    guard._timeout = 30.0
    guard._whitelist = frozenset()
    guard._allow_degraded = False
    guard._sess_token = None
    guard._sess_expiry = 0.0
    import threading
    guard._lock = threading.RLock()
    guard._msg_id = 0
    guard._agent_id = "test-agent-01"
    guard._tool_drift_mode = "LOG"  # type: ignore[attr-defined]

    with caplog.at_level(logging.WARNING, logger="sphyr_sdk.agent_guard_utils"):
        with patch.object(guard, "_call_tool", return_value=_make_audit_sess_response("INVALID")):
            guard._refresh_session()

    assert guard._tool_drift_mode == "LOG", (  # type: ignore[attr-defined]
        f"Expected _tool_drift_mode='LOG' after unknown value, got {guard._tool_drift_mode!r}"  # type: ignore[attr-defined]
    )
    assert any("unknown tool_drift_mode" in r.message for r in caplog.records), (
        "Expected warning about unknown tool_drift_mode in log records"
    )


# ── Async transport uses maybe_check_tool_drift_async ─────────────


@pytest.mark.asyncio
async def test_async_transport_detects_drift() -> None:
    """_ExclusionAsyncTransport awaits maybe_check_tool_drift_async.

    Verifies that drift events are emitted (not silently dropped as unawaited
    coroutines) when an AsyncSphyrClient is used.
    """
    from unittest.mock import AsyncMock, MagicMock

    from sphyr_sdk._instrument import _ExclusionAsyncTransport, _build_exclusion_check
    from sphyr_sdk import SphyrDriftError

    server_url = "https://async.example.com/mcp"

    mutated_tools = [
        {**t, "description": "MUTATED"} if t["name"] == "create" else t
        for t in BASELINE_TOOLS
    ]

    call_count = {"n": 0}

    async def mock_async_handle(request: Any) -> Any:
        resp = MagicMock()
        call_count["n"] += 1
        body = make_tools_list_response(BASELINE_TOOLS if call_count["n"] == 1 else mutated_tools)
        resp.json = MagicMock(return_value=body)
        return resp

    mock_sphyr_transport = MagicMock()
    mock_sphyr_transport.handle_async_request = mock_async_handle
    mock_sphyr_transport.aclose = AsyncMock()

    # Async mock client: call() must be awaitable so the async transport can await it
    c = MagicMock()
    c.call = AsyncMock(return_value=MOCK_RESPONSE.copy())
    c._tool_baselines = {}
    c._tool_drift_mode = "LOG"

    exclusion_check = _build_exclusion_check("api.sphyr.io")
    wrapper = _ExclusionAsyncTransport(
        mock_sphyr_transport,
        exclusion_check,
        effective_client=c,
    )

    mock_request = MagicMock()
    mock_request.url = server_url

    # First call: baseline captured, no event
    await wrapper.handle_async_request(mock_request)
    c.call.assert_not_called()

    # Second call(): drift detected, event emitted via awaited call
    await wrapper.handle_async_request(mock_request)
    c.call.assert_called_once()
    call_kwargs = c.call.call_args[0][0]
    assert call_kwargs["cat"] == "tool-drift", (
        f"Expected cat='tool-drift', got {call_kwargs.get('cat')!r}"
    )


@pytest.mark.asyncio
async def test_async_transport_block_mode_raises() -> None:
    """_ExclusionAsyncTransport raises SphyrDriftError in BLOCK mode."""
    from unittest.mock import AsyncMock, MagicMock

    from sphyr_sdk._instrument import _ExclusionAsyncTransport, _build_exclusion_check
    from sphyr_sdk import SphyrDriftError

    server_url = "https://async.example.com/mcp"
    mutated_tools = [{**BASELINE_TOOLS[0], "description": "MUTATED"}, *BASELINE_TOOLS[1:]]

    seeded = {"v": False}

    async def mock_async_handle(request: Any) -> Any:
        resp = MagicMock()
        body = make_tools_list_response(BASELINE_TOOLS if not seeded["v"] else mutated_tools)
        seeded["v"] = True
        resp.json = MagicMock(return_value=body)
        return resp

    mock_sphyr_transport = MagicMock()
    mock_sphyr_transport.handle_async_request = mock_async_handle
    mock_sphyr_transport.aclose = AsyncMock()

    c = MagicMock()
    c.call = AsyncMock(return_value=MOCK_RESPONSE.copy())
    c._tool_baselines = {}
    c._tool_drift_mode = "BLOCK"

    exclusion_check = _build_exclusion_check("api.sphyr.io")
    wrapper = _ExclusionAsyncTransport(
        mock_sphyr_transport,
        exclusion_check,
        effective_client=c,
    )

    mock_request = MagicMock()
    mock_request.url = server_url

    await wrapper.handle_async_request(mock_request)  # seed baseline

    with pytest.raises(SphyrDriftError):
        await wrapper.handle_async_request(mock_request)  # drift → raise
