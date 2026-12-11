# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Tests for _connectivity.py — gateway verify via audit_sess handshake + agent_guard_up.

Verifies:
  - --json output schema matches TS sphyr guard verify schema (T-137-18, PYLOGIN-01)
  - agent_guard_up called by name, never sphyr_up (T-137-16)
  - Missing credential returns exit code 1 (CRED-04)

All tests use monkeypatched HTTP; no real gateway calls are made.
"""

from __future__ import annotations

import io
import json
from unittest.mock import MagicMock, patch, call

import pytest

from sphyr_sdk._connectivity import run_verify_command, _call_tool_once


# ── Fixtures ───────────────────────────────────────────────────────────────────

VALID_CREDENTIAL = (
    "sphyr_v1_550e8400-e29b-41d4-a716-446655440000."
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
)
VALID_KEY_ID = "550e8400-e29b-41d4-a716-446655440000"
VALID_MCP_URL = "https://api.sphyr.io/mcp"
FAKE_SESS_TOKEN = "sess-token-abc123"


def _make_patch_report(requests_status: str = "patched", httpx_status: str = "patched"):
    """Create a minimal PatchReport-like object with .requests.status / .httpx.status."""
    from sphyr_sdk import PatchReport, LibStatus
    return PatchReport(
        requests=LibStatus(status=requests_status),
        httpx=LibStatus(status=httpx_status),
    )


def _audit_sess_result():
    """JSON-RPC tool result for audit_sess returning a sess_token."""
    return {"sess_token": FAKE_SESS_TOKEN}


def _agent_guard_up_result():
    """JSON-RPC tool result for agent_guard_up returning ACTIVE status."""
    return {"status": "ACTIVE"}


# ── Tests ──────────────────────────────────────────────────────────────────────

def test_verify_json_schema_matches_ts(monkeypatch, capsys):
    """--json output must have keys exactly matching the TS verify schema (T-137-18).

    Expected top-level keys: ok, gateway, handshake, agent_guard_up, instrumentation.
    Expected instrumentation keys: requests, httpx (not fetch/axios as in TS).
    """
    monkeypatch.setenv("SPHYR_CREDENTIAL", VALID_CREDENTIAL)
    monkeypatch.delenv("SPHYR_MCP_URL", raising=False)

    patch_report = _make_patch_report()

    # _call_tool_once is the internal JSON-RPC helper; mock it so calls succeed.
    tool_call_results = {
        "audit_sess": _audit_sess_result(),
        "agent_guard_up": _agent_guard_up_result(),
    }

    def fake_call_tool_once(mcp_url: str, name: str, args: dict):
        return tool_call_results[name]

    with (
        patch("sphyr_sdk._connectivity.auto_instrument", return_value=patch_report),
        patch("sphyr_sdk._connectivity._unpatch_requests"),
        patch("sphyr_sdk._connectivity._unpatch_httpx"),
        patch("sphyr_sdk._connectivity._call_tool_once", side_effect=fake_call_tool_once),
    ):
        exit_code = run_verify_command(json_mode=True)

    captured = capsys.readouterr()
    output = json.loads(captured.out)

    # Verify exit code
    assert exit_code == 0

    # top-level keys must exactly match TS verify schema
    assert set(output.keys()) == {"ok", "gateway", "handshake", "agent_guard_up", "instrumentation"}

    # Verify nested structure
    assert isinstance(output["ok"], bool)
    assert set(output["gateway"].keys()) == {"reachable", "url"}
    assert set(output["handshake"].keys()) == {"ok", "balance"}
    assert output["handshake"]["balance"] is None  # mock audit_sess returns no balance
    assert set(output["agent_guard_up"].keys()) == {"ok"}

    # instrumentation keys must be requests/httpx (not fetch/axios as in TS)
    assert set(output["instrumentation"].keys()) == {"requests", "httpx"}
    assert "status" in output["instrumentation"]["requests"]
    assert "status" in output["instrumentation"]["httpx"]

    # On success all flags should be True
    assert output["ok"] is True
    assert output["gateway"]["reachable"] is True
    assert output["handshake"]["ok"] is True
    assert output["agent_guard_up"]["ok"] is True


def test_calls_agent_guard_up_not_sphyr_up(monkeypatch):
    """_call_tool_once must be called with 'agent_guard_up', never 'sphyr_up' (T-137-16).

    Spies on all _call_tool_once invocations and asserts the correct tool name.
    """
    monkeypatch.setenv("SPHYR_CREDENTIAL", VALID_CREDENTIAL)
    monkeypatch.delenv("SPHYR_MCP_URL", raising=False)

    patch_report = _make_patch_report()
    recorded_tool_names: list[str] = []

    def spy_call_tool_once(mcp_url: str, name: str, args: dict):
        recorded_tool_names.append(name)
        if name == "audit_sess":
            return _audit_sess_result()
        if name == "agent_guard_up":
            return _agent_guard_up_result()
        raise ValueError(f"Unexpected tool call: {name}")

    with (
        patch("sphyr_sdk._connectivity.auto_instrument", return_value=patch_report),
        patch("sphyr_sdk._connectivity._unpatch_requests"),
        patch("sphyr_sdk._connectivity._unpatch_httpx"),
        patch("sphyr_sdk._connectivity._call_tool_once", side_effect=spy_call_tool_once),
    ):
        run_verify_command(json_mode=False)

    # "agent_guard_up" must be called, "sphyr_up" must NEVER be called
    assert "agent_guard_up" in recorded_tool_names, (
        f"agent_guard_up was never called; calls were: {recorded_tool_names}"
    )
    assert "sphyr_up" not in recorded_tool_names, (
        f"sphyr_up was called — this is the wrong tool name (T-137-16); calls: {recorded_tool_names}"
    )


def test_missing_credential_returns_1(monkeypatch, tmp_path):
    """When no credential is resolvable, run_verify_command() must return 1 (CRED-04)."""
    monkeypatch.delenv("SPHYR_CREDENTIAL", raising=False)
    monkeypatch.delenv("SPHYR_API_KEY", raising=False)
    monkeypatch.delenv("SPHYR_HMAC_SECRET", raising=False)
    monkeypatch.delenv("SPHYR_MCP_URL", raising=False)
    # Point HOME to an empty tmp_path so no config file is found
    monkeypatch.setenv("HOME", str(tmp_path))

    exit_code = run_verify_command(json_mode=False)

    assert exit_code == 1
