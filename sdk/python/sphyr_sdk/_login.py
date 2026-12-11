# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/sphyr_sdk/_login.py

Python-native RFC 8628 device-flow login for Sphyr Agent Guard.

Implements the full device-flow client: initiate device auth, print URL + user_code,
silently attempt a browser open, poll the token endpoint, and write the single credential
to ~/.sphyr/config.json (0600). No Node dependency, no new packages — uses only
stdlib (os, stat, json, time, webbrowser, urllib.parse) and the existing httpx dep.

Entry point for `python -m sphyr_sdk login`: run_login_command().
"""

from __future__ import annotations

import json
import os
import stat
import time
import webbrowser
from typing import Optional
from urllib.parse import urlparse

import httpx

from sphyr_sdk._url_guard import require_trusted_endpoint

_DEFAULT_MCP_URL = "https://api.sphyr.io/mcp"


def _get_api_base(mcp_url: Optional[str] = None) -> str:
    """Derive the API base URL from an mcp_url by stripping the path component.

    Precedence: mcp_url arg > SPHYR_MCP_URL env > default https://api.sphyr.io/mcp.
    Returns scheme://netloc (no trailing slash, no path).

    Example: _get_api_base('https://api.sphyr.io/mcp') == 'https://api.sphyr.io'
    """
    url = mcp_url or os.environ.get("SPHYR_MCP_URL") or _DEFAULT_MCP_URL
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _write_sphyr_config(credential: str, mcp_url: str) -> None:
    """Write credential + mcp_url to ~/.sphyr/config.json with 0600 permissions.

    Creates the ~/.sphyr directory (mode 0700) if it does not already exist.
    Writes both 'credential' and 'mcp_url' keys — _resolve_credentials() reads
    mcp_url from config so omitting it would break the next run.
    explicit os.chmod(0600) enforces permission even if umask is permissive.
    the credential value is written to disk only — never logged or printed.
    """
    config_dir = os.path.join(os.path.expanduser("~"), ".sphyr")
    os.makedirs(config_dir, mode=0o700, exist_ok=True)
    config_path = os.path.join(config_dir, "config.json")
    data = {"credential": credential, "mcp_url": mcp_url}
    with open(config_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.chmod(config_path, stat.S_IRUSR | stat.S_IWUSR)  # 0600


def run_login(api_base: str, mcp_url: str) -> str:  # noqa: PLR0912,PLR0915 -- sequential device-flow protocol; ordering invariants (print-before-open, poll-state machine) break if split
    """Execute the RFC 8628 device-flow login and return the credential string on success.

    Protocol sequence:
      1. POST {api_base}/v1/device_auth to get device_code + display URI
      2. Print display URI (always before any browser open attempt)
      3. Print user_code on its own line (visually distinct for user verification —)
      4. Attempt webbrowser.open() wrapped in try/except (Pitfall 5: print first, open second)
      5. Poll {api_base}/v1/device_auth/token every `interval` seconds
         - authorization_pending -> continue
         - slow_down -> interval = min(interval + 5, 60) per RFC 8628 §3.5 ( DoS guard)
         - access_denied / expired_token -> SystemExit with clear message
         - other error -> SystemExit
         - 200 -> return credential (never print the credential)

    Args:
        api_base: Scheme + host with no path, e.g. 'https://api.sphyr.io'
        mcp_url: Full MCP URL (used for context only in messages)

    Returns:
        The raw credential string on successful authorization.

    Raises:
        SystemExit: On access_denied, expired_token, or unexpected error codes.
        httpx.HTTPError: On network failures during initiation or polling.
    """
    # Step 1: Initiate device authorization
    init_resp = httpx.post(f"{api_base}/v1/device_auth", timeout=15)
    init_resp.raise_for_status()
    data = init_resp.json()

    device_code: str = data["device_code"]
    user_code: str = data["user_code"]
    verification_uri: str = data["verification_uri"]
    # Forward-compat for prefer verification_uri_complete when present
    display_uri: str = data.get("verification_uri_complete") or verification_uri
    interval: int = int(data.get("interval", 5))

    # Step 2 & 3: Always print before any browser open (Pitfall 5 ordering —)
    # Print display URI first so it's always visible in the terminal
    print(display_uri)
    # user_code on its own line for visual distinction
    print(f"\nYour code: {user_code}\n")

    # Step 4: Silently attempt browser open — failure is non-fatal (Pitfall 5)
    opened = False
    try:
        opened = webbrowser.open(display_uri)
    except Exception:  # OSError, NotImplementedError, etc. in headless envs
        pass

    if not opened:
        print("If your browser didn't open automatically, visit the URL above.")

    # Step 5: Poll for authorization
    print("Waiting for browser approval...", end="", flush=True)
    while True:
        time.sleep(interval)
        print(".", end="", flush=True)

        poll_resp = httpx.post(
            f"{api_base}/v1/device_auth/token",
            json={"device_code": device_code},
            timeout=15,
        )

        if poll_resp.status_code == 200:
            # credential returned as value, never printed or logged
            return poll_resp.json()["credential"]

        try:
            body = poll_resp.json()
        except Exception:
            raise SystemExit(f"\nLogin failed: server returned non-JSON response (HTTP {poll_resp.status_code})")
        error = body.get("error", "unknown")

        if error == "authorization_pending":
            # RFC 8628 §3.5: normal state, continue polling
            continue
        elif error == "slow_down":
            # RFC 8628 §3.5: increase interval by 5s, capped at 60s (DoS guard)
            interval = min(interval + 5, 60)
        elif error == "access_denied":
            raise SystemExit("\nAccess denied. The user rejected the authorization request.")
        elif error == "expired_token":
            raise SystemExit("\nDevice code expired. Please re-run the login command.")
        else:
            raise SystemExit(f"\nUnexpected error during login: {error}")


def run_login_command(mcp_url: Optional[str] = None) -> int:
    """Orchestrate the full device-flow login and persist the credential to disk.

    Checks for an existing saved credential and prints a warning (but does not block
    login). On success writes ~/.sphyr/config.json (0600) with both
    'credential' and 'mcp_url' fields. Returns 0 on success.

    Args:
        mcp_url: Optional override for the MCP URL. Falls back to SPHYR_MCP_URL env
                 or the default https://api.sphyr.io/mcp.

    Returns:
        0 on success (SystemExit is raised on failure paths in run_login).
    """
    # Import here to avoid circular imports (_login is used by __main__, not client)
    from sphyr_sdk.client import _load_sphyr_config_file  # noqa: PLC0415

    # Check for existing credential — warn but do not block
    existing = _load_sphyr_config_file()
    if existing.get("credential"):
        print("A credential is already saved. Continuing will replace it.")

    # Resolve mcp_url: arg > env > default
    resolved_mcp_url = mcp_url or os.environ.get("SPHYR_MCP_URL") or _DEFAULT_MCP_URL
    # W-10: validate the endpoint BEFORE any network call or config write — the
    # device flow POSTs the credential to api_base and persists mcp_url to disk,
    # so a poisoned SPHYR_MCP_URL must fail loudly here, not silently redirect.
    require_trusted_endpoint(resolved_mcp_url, "SPHYR_MCP_URL", _DEFAULT_MCP_URL)
    api_base = _get_api_base(resolved_mcp_url)

    # Run device-flow login — raises SystemExit on failure
    credential = run_login(api_base, resolved_mcp_url)

    # Write config — credential never printed here, only persisted to disk
    _write_sphyr_config(credential, resolved_mcp_url)
    print("\nLogin successful. Credential saved to ~/.sphyr/config.json")
    return 0
