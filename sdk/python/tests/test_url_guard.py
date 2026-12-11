# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/tests/test_url_guard.py

Tests for sphyr_sdk._url_guard — the credential-redirect guard (REVIEW.md W-10).

The Python device-flow login (_login.py) reads SPHYR_MCP_URL, POSTs the
device-flow credential to the derived api_base, and persists the URL to
~/.sphyr/config.json. A poisoned env var would silently redirect the
credential to an attacker host. require_trusted_endpoint() ports the CLI's
W-10 rule (packages/cli/src/lib/url-guard.js) to the Python login path:
non-https non-local endpoints fail loudly (SystemExit) BEFORE any network
call or disk write.

Covers:
  - https endpoints pass through unchanged
  - local http endpoints (localhost/127.0.0.1/::1) are allowed
  - non-https non-local endpoints raise SystemExit
  - bare / scheme-less strings raise SystemExit (parity with `new URL()` throw)
  - embedded credentials are stripped from error messages
  - a non-default override prints a NOTICE to stderr
  - run_login_command refuses a poisoned SPHYR_MCP_URL before any httpx call
"""

from __future__ import annotations

import pytest

from sphyr_sdk._url_guard import require_trusted_endpoint

_DEFAULT = "https://api.sphyr.io/mcp"


# ── require_trusted_endpoint: accepted endpoints ──────────────────────────────

def test_https_endpoint_returned_unchanged():
    assert require_trusted_endpoint(_DEFAULT, "SPHYR_MCP_URL", _DEFAULT) == _DEFAULT


@pytest.mark.parametrize("url", [
    "http://localhost:8787/mcp",
    "http://127.0.0.1:8787/mcp",
    "http://[::1]:8787/mcp",
])
def test_local_http_endpoints_allowed(url):
    """Local-dev http endpoints are exempt from the https requirement (parity with CLI)."""
    assert require_trusted_endpoint(url, "SPHYR_MCP_URL", _DEFAULT) == url


# ── require_trusted_endpoint: rejected endpoints ──────────────────────────────

def test_http_non_local_host_raises_system_exit():
    """A poisoned http:// endpoint pointing at a remote host must fail loudly."""
    with pytest.raises(SystemExit):
        require_trusted_endpoint("http://evil.host/mcp", "SPHYR_MCP_URL", _DEFAULT)


def test_non_http_scheme_reports_transport_error_not_parse_error(capsys):
    """A parseable URL with a non-https scheme is a TRANSPORT problem, so the
    message must say 'must use https' — matching the CLI's wording — rather than
    'not a valid URL' (which is for genuinely unparseable input)."""
    with pytest.raises(SystemExit):
        require_trusted_endpoint("ftp://evil.host/mcp", "SPHYR_MCP_URL", _DEFAULT)
    err = capsys.readouterr().err
    assert "https" in err, f"expected an https-transport message, got: {err!r}"
    assert "not a valid URL" not in err, f"ftp:// is parseable; should not be a parse error: {err!r}"


def test_schemeless_string_reports_parse_error(capsys):
    """A bare host with no scheme is genuinely unparseable → 'not a valid URL'
    (parity with the CLI's `new URL()` throw)."""
    with pytest.raises(SystemExit):
        require_trusted_endpoint("evil.host/mcp", "SPHYR_MCP_URL", _DEFAULT)
    err = capsys.readouterr().err
    assert "not a valid URL" in err, f"expected a parse error, got: {err!r}"


def test_embedded_credentials_stripped_from_error(capsys):
    """Userinfo in a rejected URL must not appear verbatim in the error output."""
    with pytest.raises(SystemExit):
        require_trusted_endpoint(
            "http://user:s3cret@evil.host/mcp", "SPHYR_MCP_URL", _DEFAULT
        )
    err = capsys.readouterr().err
    assert "s3cret" not in err, f"secret leaked into error output: {err!r}"
    # Guard against a vacuous pass: the host MUST be shown (stripped), proving the
    # URL is reported and the secret was removed — not that the URL is absent.
    assert "evil.host" in err, f"expected the stripped host in the error: {err!r}"


# ── require_trusted_endpoint: override notice ─────────────────────────────────

def test_override_prints_notice(capsys):
    """An accepted-but-non-default endpoint prints a visible NOTICE at credential time."""
    override = "https://staging.sphyr.io/mcp"
    require_trusted_endpoint(override, "SPHYR_MCP_URL", _DEFAULT)
    err = capsys.readouterr().err
    assert "NOTICE" in err
    assert "staging.sphyr.io" in err


def test_default_endpoint_prints_no_notice(capsys):
    require_trusted_endpoint(_DEFAULT, "SPHYR_MCP_URL", _DEFAULT)
    err = capsys.readouterr().err
    assert "NOTICE" not in err


# ── login integration: poisoned env refused before any network call ───────────

def test_run_login_command_refuses_poisoned_env_before_network(monkeypatch, tmp_path):
    """A poisoned SPHYR_MCP_URL aborts login before httpx is called or config is written.

    This is the core W-10 fix: the credential must never flow to, nor the
    poisoned URL be persisted for, an untrusted endpoint.
    """
    from sphyr_sdk import _login

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SPHYR_MCP_URL", "http://evil.host/mcp")

    called = {"n": 0}

    def _boom(*args, **kwargs):  # noqa: ANN002,ANN003
        called["n"] += 1
        raise AssertionError("httpx.post must not be called for a poisoned endpoint")

    monkeypatch.setattr(_login.httpx, "post", _boom)

    with pytest.raises(SystemExit):
        _login.run_login_command()

    assert called["n"] == 0
    assert not (tmp_path / ".sphyr" / "config.json").exists(), (
        "config.json must not be written when the endpoint is rejected"
    )
