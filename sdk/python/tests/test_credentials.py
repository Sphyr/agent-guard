# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Credential resolution precedence for SphyrClient:
explicit credential arg > SPHYR_CREDENTIAL env > ~/.sphyr/config.json credential field.
Uses monkeypatched HOME / tmp_path so the real ~/.sphyr/config.json is never touched.

CRED-03: parseCredential raises on malformed input (no prefix, no '.', empty halves)
CRED-04: precedence arg > env > config file
CRED-05: config file uses single `credential` field at 0600; 0600 permissions enforced
"""

import json
import os
import stat

import pytest

from sphyr_sdk.client import SphyrClient, _resolve_credentials, _parse_credential


# A valid sphyr_v1_ credential fixture
VALID_CREDENTIAL = "sphyr_v1_550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
VALID_CREDENTIAL_2 = "sphyr_v1_aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _clear_env(monkeypatch):
    monkeypatch.delenv("SPHYR_CREDENTIAL", raising=False)
    monkeypatch.delenv("SPHYR_API_KEY", raising=False)
    monkeypatch.delenv("SPHYR_HMAC_SECRET", raising=False)
    monkeypatch.delenv("SPHYR_MCP_URL", raising=False)


# ── _parse_credential unit tests ─────────────────────────────────────

def test_parse_credential_valid():
    """Valid sphyr_v1_ credential parses into (key_id, signing_secret)."""
    key_id, signing_secret = _parse_credential(VALID_CREDENTIAL)
    assert key_id == "550e8400-e29b-41d4-a716-446655440000"
    assert signing_secret == "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    assert len(signing_secret) == 64


def test_parse_credential_missing_prefix():
    """Missing sphyr_v1_ prefix raises a descriptive error (CRED-03)."""
    with pytest.raises((ValueError, Exception), match="sphyr_v1_"):
        _parse_credential("550e8400-e29b-41d4-a716-446655440000.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")


def test_parse_credential_no_dot():
    """No dot separator raises a descriptive error (CRED-03)."""
    with pytest.raises((ValueError, Exception), match=r"malformed|invalid|format"):
        _parse_credential("sphyr_v1_550e8400-e29b-41d4-a716-446655440000abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")


def test_parse_credential_empty_key_id():
    """Empty key_id half raises a descriptive error (CRED-03)."""
    with pytest.raises((ValueError, Exception), match=r"malformed|invalid|empty"):
        _parse_credential("sphyr_v1_.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")


def test_parse_credential_empty_secret():
    """Empty signing_secret half raises a descriptive error (CRED-03)."""
    with pytest.raises((ValueError, Exception), match=r"malformed|invalid|empty"):
        _parse_credential("sphyr_v1_550e8400-e29b-41d4-a716-446655440000.")


# ── _resolve_credentials unit tests ─────────────────────────────────

def test_missing_credentials_raises(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))  # empty home — no config file
    with pytest.raises((ValueError, Exception), match="credentials missing"):
        SphyrClient()


def test_env_var_resolves(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SPHYR_CREDENTIAL", VALID_CREDENTIAL)
    credential, mcp_url = _resolve_credentials(None, None)
    assert credential == VALID_CREDENTIAL
    assert mcp_url == "https://api.sphyr.io/mcp"  # defaulted


def test_config_file_credential_field_resolves(monkeypatch, tmp_path):
    """Config file must use `credential` key, not api_key/hmac_secret (CRED-05)."""
    _clear_env(monkeypatch)
    cfg_dir = tmp_path / ".sphyr"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.json"
    cfg_file.write_text(
        json.dumps({"credential": VALID_CREDENTIAL, "mcp_url": "https://x.example/mcp"})
    )
    cfg_file.chmod(0o600)
    monkeypatch.setenv("HOME", str(tmp_path))
    credential, mcp_url = _resolve_credentials(None, None)
    assert credential == VALID_CREDENTIAL
    assert mcp_url == "https://x.example/mcp"


def test_explicit_arg_wins_over_env(monkeypatch, tmp_path):
    """Explicit credential arg wins over SPHYR_CREDENTIAL env (CRED-04 precedence)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SPHYR_CREDENTIAL", VALID_CREDENTIAL_2)
    credential, _ = _resolve_credentials(VALID_CREDENTIAL, None)
    assert credential == VALID_CREDENTIAL


def test_sphyr_client_raises_on_missing_credentials(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises((ValueError, Exception), match="SPHYR_CREDENTIAL"):
        SphyrClient()


def test_sphyr_client_resolves_from_env(monkeypatch, tmp_path):
    _clear_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SPHYR_CREDENTIAL", VALID_CREDENTIAL)
    # Should not raise
    SphyrClient()
