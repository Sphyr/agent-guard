# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/sphyr_sdk/_url_guard.py

Credential-redirect guard (REVIEW.md W-10).

The Python device-flow login (_login.py) reads SPHYR_MCP_URL, derives an
api_base, POSTs the device-flow credential to it, and persists the URL into
~/.sphyr/config.json — where the SDK then reads it for credentialed traffic
indefinitely. A poisoned env var at login time would silently redirect the
credential to an attacker-controlled host.

This ports the same rule the CLI enforces in packages/cli/src/lib/url-guard.js
(plus the SDK's local-host exception) to the Python login path. The check runs
BEFORE any network call or disk write, so a poisoned endpoint fails loudly.

Library call paths (agent_guard_utils.AgentGuardClient) already raise
SphyrConfigError on a non-https mcp_url at construction; this module is the
login-CLI counterpart and so fails with SystemExit (matching the rest of
_login.py and the CLI's process.exit(1)).
"""

from __future__ import annotations

import sys
from urllib.parse import urlparse, urlunparse

# Hosts exempt from the https requirement — local development only. urlparse
# strips the brackets from an IPv6 literal, so "[::1]" arrives here as "::1".
_LOCAL_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def _safe_url(raw: str) -> str:
    """Strip userinfo so a URL can be printed in errors without leaking credentials."""
    try:
        parsed = urlparse(raw)
        netloc = parsed.hostname or ""
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
        return urlunparse(parsed._replace(netloc=netloc)) or "<invalid url>"
    except Exception:
        return "<invalid url>"


def _fatal(message: str) -> None:
    """Write a fatal message to stderr and exit non-zero (login-CLI failure path)."""
    sys.stderr.write(message)
    raise SystemExit(1)


def require_trusted_endpoint(value: str, env_name: str, default_value: str) -> str:
    """Validate an endpoint URL sourced from an env var before credentials flow to it.

    Exits the process on a non-https non-local URL (or an unparseable one); prints
    a loud NOTICE to stderr when a non-default endpoint is in effect so an
    unexpected override is visible at the moment credentials flow.

    Args:
        value:         the URL in effect (env override or default)
        env_name:      the env var name, for messages
        default_value: the built-in default endpoint

    Returns:
        value, unchanged, for assignment convenience.

    Raises:
        SystemExit: on a non-https non-local or unparseable endpoint.
    """
    # Two stages, mirroring the CLI's url-guard.js exactly: a missing scheme/host
    # is a PARSE error ("not a valid URL", like `new URL()` throwing); a parseable
    # URL on the wrong transport is an https error ("must use https"). Keeping the
    # two distinct gives the user an accurate, CLI-consistent message.
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.hostname:
        _fatal(f"[sphyr] Fatal: {env_name} is not a valid URL: {_safe_url(value)}\n")

    if parsed.scheme != "https" and parsed.hostname not in _LOCAL_HOSTNAMES:
        _fatal(
            f"[sphyr] Fatal: {env_name} must use https:// for non-local hosts "
            f"(got: {_safe_url(value)}). Credentials will not be sent over an "
            f"insecure or unexpected transport.\n"
        )

    if value != default_value:
        sys.stderr.write(
            f"[sphyr] NOTICE: {env_name} is overridden — credentials will flow to "
            f"{_safe_url(value)} (default: {default_value}).\n"
        )
    return value
