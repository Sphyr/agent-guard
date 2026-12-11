# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_login.py

Tests for sphyr_sdk._login — mocked RFC 8628 device-flow login.

Covers:
  - PYLOGIN-01: pending→success poll sequence returns the credential
  - PYLOGIN-01: slow_down increases interval and caps at 60
  - PYLOGIN-02: _write_sphyr_config writes 0600 file with correct JSON keys
  - existing credential triggers warning but login still proceeds
  - _get_api_base strips path correctly

All HTTP calls are mocked (monkeypatch on httpx.post). No real network hit.
webbrowser.open is patched to return False (no real browser launched).

Server contract reference (verified against the server):
  POST /v1/device_auth        -> 200 {device_code, user_code, verification_uri, interval, ...}
  POST /v1/device_auth/token  -> 200 {credential}  on success
                              -> non-200 {error: "..."}  on pending/slow_down/denied/expired
"""

from __future__ import annotations

import json
import os
import stat

import pytest

from sphyr_sdk._login import (
    _get_api_base,
    _write_sphyr_config,
    run_login,
    run_login_command,
)


# ── Constants ─────────────────────────────────────────────────────────────────

# A stable fake credential for test assertions
FAKE_CREDENTIAL = (
    "sphyr_v1_550e8400-e29b-41d4-a716-446655440000"
    ".abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
)

# Device-auth init response body (POST /v1/device_auth → 200)
DEVICE_AUTH_INIT_BODY = {
    "device_code": "dev_code_abc123",
    "user_code": "ABCD-1234",
    "verification_uri": "https://sphyr.io/activate",
    "expires_in": 900,
    "interval": 5,
}


# ── Minimal httpx.Response stand-in ───────────────────────────────────────────

class _FakeResponse:
    """Minimal httpx.Response stand-in for test mocking.

    The device-token endpoint uses HTTP status to distinguish success from errors:
      200  → {credential}   success
      4xx  → {error: "..."}  authorization_pending / slow_down / access_denied / expired_token
    """

    def __init__(self, status_code: int, body: dict) -> None:
        self.status_code = status_code
        self._body = body

    def raise_for_status(self) -> None:
        """Raise only for ≥400 (mirrors httpx.Response.raise_for_status)."""
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")

    def json(self) -> dict:
        return self._body


# ── Pre-built response objects ────────────────────────────────────────────────

_INIT_RESP = _FakeResponse(200, DEVICE_AUTH_INIT_BODY)
_SUCCESS_RESP = _FakeResponse(200, {"credential": FAKE_CREDENTIAL})
_PENDING_RESP = _FakeResponse(400, {"error": "authorization_pending"})
_SLOW_DOWN_RESP = _FakeResponse(400, {"error": "slow_down"})


def _queue_mock(responses: list[_FakeResponse]):
    """Return a mock httpx.post callable that yields responses in order."""
    idx = {"i": 0}

    def _mock(url: str, **kwargs):  # noqa: ANN001,ANN003
        i = idx["i"]
        idx["i"] += 1
        if i < len(responses):
            return responses[i]
        # Default: return success so tests don't hang
        return _SUCCESS_RESP

    return _mock


# ── Test 1: pending → success returns the credential ──────────────────────────

def test_run_login_returns_credential_after_pending(monkeypatch):
    """Poll sequence: init → authorization_pending (4xx) → 200 returns the credential.

    Verifies PYLOGIN-01: run_login polls the token endpoint and returns the
    credential string on success after one pending response.

    Server contract: 4xx body {"error": "authorization_pending"} means keep polling;
    200 body {"credential": "..."} means authorized.
    """
    mock = _queue_mock([
        _INIT_RESP,     # POST /v1/device_auth → 200
        _PENDING_RESP,  # POST /v1/device_auth/token → 400 authorization_pending
        _SUCCESS_RESP,  # POST /v1/device_auth/token → 200 success
    ])
    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: False)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", lambda s: None)

    credential = run_login("https://api.sphyr.io", "https://api.sphyr.io/mcp")
    assert credential == FAKE_CREDENTIAL


# ── Test 2: slow_down increases interval and caps at 60 ──────────────────────

def test_slow_down_caps_interval(monkeypatch):
    """slow_down response raises the poll interval; it never exceeds 60.

    Verifies RFC 8628 §3.5 slow_down handling and DoS guard.
    Starting interval = 5 (from DEVICE_AUTH_INIT_BODY).
    Each slow_down adds 5: 5 → 10 → 15 → ... → 60 (capped).
    After (60-5)//5 = 11 slow_downs, interval is capped at 60.
    Sending 13 slow_downs ensures the cap is definitely hit.
    """
    sleep_durations: list[float] = []

    # 1 init + 13 slow_downs + 1 success = 15 responses
    mock = _queue_mock([
        _INIT_RESP,
        *[_SLOW_DOWN_RESP] * 13,
        _SUCCESS_RESP,
    ])

    def _track_sleep(s: float) -> None:
        sleep_durations.append(s)

    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: False)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", _track_sleep)

    credential = run_login("https://api.sphyr.io", "https://api.sphyr.io/mcp")
    assert credential == FAKE_CREDENTIAL

    # Expected sleep sequence:
    #   sleep(5) → slow_down → interval=10
    #   sleep(10) → slow_down → interval=15
    #   ...
    #   sleep(55) → slow_down → interval=min(60,60)=60
    #   sleep(60) × remaining → success
    assert sleep_durations[0] == 5, f"First sleep should be 5, got {sleep_durations[0]}"
    # Cap must be reached
    assert max(sleep_durations) == 60, f"Interval cap should be 60, max was {max(sleep_durations)}"
    # No sleep should exceed 60 (DoS guard)
    assert all(d <= 60 for d in sleep_durations), "All sleeps must be ≤60 seconds"
    # Enough ticks: 13 slow_downs + 1 success = 14 total ticks
    assert len(sleep_durations) == 14, f"Expected 14 sleeps, got {len(sleep_durations)}"


# ── Test 3: _write_sphyr_config writes 0600 file with both keys ──────────────

def test_write_config_0600(monkeypatch, tmp_path):
    """_write_sphyr_config creates ~/.sphyr/config.json with 0600 permissions.

    Verifies PYLOGIN-02 and file mode is exactly 0o600 and JSON
    contains both 'credential' and 'mcp_url' keys.
    Uses tmp_path as HOME so the real ~/.sphyr is never touched.
    """
    monkeypatch.setenv("HOME", str(tmp_path))

    test_mcp_url = "https://api.sphyr.io/mcp"
    _write_sphyr_config(FAKE_CREDENTIAL, test_mcp_url)

    config_path = tmp_path / ".sphyr" / "config.json"
    assert config_path.exists(), "config.json should exist after _write_sphyr_config"

    # File mode must be exactly 0o600 (permission enforcement)
    file_mode = stat.S_IMODE(os.stat(str(config_path)).st_mode)
    assert file_mode == 0o600, f"Expected 0o600 mode, got {oct(file_mode)}"

    # JSON must contain both credential and mcp_url
    with open(str(config_path), "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert "credential" in data, "config.json must have 'credential' key"
    assert "mcp_url" in data, "config.json must have 'mcp_url' key"
    assert data["credential"] == FAKE_CREDENTIAL
    assert data["mcp_url"] == test_mcp_url


# ── Test 4: existing credential triggers warning but login still proceeds ─────

def test_existing_credential_warns_not_blocks(monkeypatch, tmp_path, capsys):
    """With a pre-existing config credential, run_login_command prints the
    replace-warning and still completes the login successfully.

    Verifies existing credential does not block login.
    """
    # Set up a pre-existing config file with a credential
    sphyr_dir = tmp_path / ".sphyr"
    sphyr_dir.mkdir()
    config_file = sphyr_dir / "config.json"
    config_file.write_text(json.dumps({
        "credential": "sphyr_v1_old-key.oldsecret",
        "mcp_url": "https://api.sphyr.io/mcp",
    }))
    config_file.chmod(0o600)

    monkeypatch.setenv("HOME", str(tmp_path))

    # One init → one success (no pending, fast path)
    mock = _queue_mock([_INIT_RESP, _SUCCESS_RESP])
    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: False)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", lambda s: None)

    result = run_login_command("https://api.sphyr.io/mcp")
    assert result == 0, "run_login_command should return 0 on success"

    # Replace-warning must appear in stdout (existing-cred behavior)
    captured = capsys.readouterr()
    assert "already saved" in captured.out, (
        f"Expected replace-warning in stdout. Got: {captured.out!r}"
    )

    # New credential must overwrite the old one on disk
    with open(str(config_file), "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["credential"] == FAKE_CREDENTIAL, "New credential should overwrite the old one"


# ── Test G-02: webbrowser.open returns False → fallback message printed ───────

def test_browser_not_opened_prints_fallback_message(monkeypatch, capsys):
    """When webbrowser.open returns False, run_login prints the fallback visit message.

    Verifies WR-03 fix: the fallback message appears when the browser did not open.
    The check is `if not opened:` — so False triggers the print.
    """
    mock = _queue_mock([_INIT_RESP, _SUCCESS_RESP])
    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: False)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", lambda s: None)

    run_login("https://api.sphyr.io", "https://api.sphyr.io/mcp")

    captured = capsys.readouterr()
    assert "If your browser didn't open automatically" in captured.out, (
        f"Expected fallback message in stdout when browser didn't open. Got: {captured.out!r}"
    )


# ── Test G-03: webbrowser.open returns True → fallback message NOT printed ────

def test_browser_opened_suppresses_fallback_message(monkeypatch, capsys):
    """When webbrowser.open returns True, run_login must NOT print the fallback message.

    Verifies WR-03 fix: the fallback message is suppressed when the browser opened.
    The check is `if not opened:` — so True suppresses the print.
    """
    mock = _queue_mock([_INIT_RESP, _SUCCESS_RESP])
    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: True)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", lambda s: None)

    run_login("https://api.sphyr.io", "https://api.sphyr.io/mcp")

    captured = capsys.readouterr()
    assert "If your browser didn't open automatically" not in captured.out, (
        f"Fallback message must NOT appear when browser opened. Got: {captured.out!r}"
    )


# ── Test G-04: non-JSON poll response raises SystemExit with "non-JSON response" ─

class _BadJsonResponse:
    """Stub for a poll response whose .json() raises (non-JSON body from server).

    Uses status_code=400 so the implementation reaches the `try: body = poll_resp.json()`
    block (the non-JSON guard only applies to non-200 responses — 200 takes the success path
    and calls .json()["credential"] directly without a guard).
    """

    status_code = 400

    def raise_for_status(self) -> None:
        pass  # let the polling loop handle it (non-200 but not raised here)

    def json(self):
        raise ValueError("No JSON object could be decoded")


def test_non_json_poll_response_raises_system_exit(monkeypatch):
    """When the poll response body is not valid JSON, run_login raises SystemExit.

    Verifies CR-02 fix: a non-JSON response from the token endpoint raises
    SystemExit with a message containing "non-JSON response".
    """
    mock = _queue_mock([_INIT_RESP, _BadJsonResponse()])
    monkeypatch.setattr("sphyr_sdk._login.httpx.post", mock)
    monkeypatch.setattr("sphyr_sdk._login.webbrowser.open", lambda url: False)
    monkeypatch.setattr("sphyr_sdk._login.time.sleep", lambda s: None)

    with pytest.raises(SystemExit) as exc_info:
        run_login("https://api.sphyr.io", "https://api.sphyr.io/mcp")

    assert "non-JSON response" in str(exc_info.value), (
        f"Expected 'non-JSON response' in SystemExit message. Got: {exc_info.value!r}"
    )


# ── Test 5: _get_api_base strips the path correctly ──────────────────────────

def test_get_api_base_strips_path():
    """_get_api_base correctly strips the path from various mcp_url forms.

    Verifies URL derivation: f'{scheme}://{netloc}' with no trailing path.
    """
    # Standard case: production URL
    assert _get_api_base("https://api.sphyr.io/mcp") == "https://api.sphyr.io"

    # Deeper path
    assert _get_api_base("https://api.example.com/v1/mcp") == "https://api.example.com"

    # Localhost with port
    assert _get_api_base("http://localhost:8787/mcp") == "http://localhost:8787"

    # Trailing slash only — no path segment
    assert _get_api_base("https://api.sphyr.io/") == "https://api.sphyr.io"

    # No path at all
    assert _get_api_base("https://api.sphyr.io") == "https://api.sphyr.io"
