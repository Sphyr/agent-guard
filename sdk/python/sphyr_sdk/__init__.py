# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""Python SDK package for Sphyr Agent Guard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional

from sphyr_sdk.client import SphyrClient, AsyncSphyrClient
from sphyr_sdk._session_models import AuditSessResponse
from sphyr_sdk.errors import (
    SphyrError,
    SphyrAuthError,
    SphyrRateLimitError,
    SphyrSecurityError,
    SphyrDriftError,
    SphyrNetworkError,
    SphyrBillingError,
    SphyrConfigError,
    SphyrRequestError,
    DegradedModeError,
    make_sphyr_error,
)
from sphyr_sdk.verify import verify_denial_proof_locally, VerifyResult

# _signing is intentionally excluded — it is an internal primitive, not public API.


@dataclass
class LibStatus:
    """Per-library instrumentation status returned by auto_instrument().

    status:
        'patched'       — the HTTP library was found and successfully patched.
        'not_installed' — the library is not installed in this environment.
    reason:
        Optional human-readable note (e.g. an edge-case explanation). None in
        the common cases — 'not_installed' is self-explanatory.
    """

    status: Literal["patched", "not_installed"]
    reason: Optional[str] = None


@dataclass
class PatchReport:
    """Structured report of which HTTP libraries were patched by auto_instrument().

    Breaking change (v0.27.0): auto_instrument() now returns a PatchReport
    instead of a SphyrClient. Callers that did `client = auto_instrument(...)`
    must update — uninstrumentation is via the module-level sentinels in
    sphyr_sdk._instrument, or by constructing a SphyrClient and calling
    .uninstrument() directly.

    Attributes:
        requests: Status of the `requests` library patch.
        httpx:    Status of the `httpx` library patch (covers both sync and async clients).
    """

    requests: LibStatus
    httpx: LibStatus


def auto_instrument(
    *,
    credential: Optional[str] = None,
    mcp_url: Optional[str] = None,
    fail_closed: bool = True,
) -> PatchReport:
    """One-line Sphyr setup: patches all HTTP libraries and returns a PatchReport.

    Mirrors the sentry_sdk.init() pattern. After this call, every outbound
    request via `requests` or `httpx` is automatically signed, scanned, and
    audited through Sphyr.

    Credential resolves inside SphyrClient with precedence: explicit credential >
    SPHYR_CREDENTIAL env > ~/.sphyr/config.json. So `auto_instrument()` with no
    arguments works after `npx sphyr login`.

    Args:
        credential: Single sphyr_v1_<keyId>.<signingSecret> credential string.
                    Optional — falls back to SPHYR_CREDENTIAL env, then config file.
        mcp_url: Sphyr MCP gateway URL. Optional — falls back to SPHYR_MCP_URL, config file, then public endpoint.
        fail_closed: If True (default), raise SphyrNetworkError when the gateway is
                     unreachable so nothing leaves unscreened. Set False to log an
                     UNGUARDED warning and pass through (uptime over strict enforcement).

    Returns:
        PatchReport — per-library instrumentation status. Use to confirm which
        HTTP libraries were patched. The internal SphyrClient is NOT returned;
        use SphyrClient(...).instrument() directly if you need a client reference.

    Example:
        >>> from sphyr_sdk import auto_instrument
        >>> report = auto_instrument(
        ...     credential=os.environ["SPHYR_CREDENTIAL"],
        ... )
        >>> print(report.requests.status)  # 'patched' or 'not_installed'
        >>> # Every requests.get() / httpx.get() call is now signed automatically.
    """
    # warn if instrumentation is already active so silent credential-rotation
    # bugs are detectable. Lazy import mirrors the pattern below.
    import warnings  # noqa: PLC0415
    from sphyr_sdk import _instrument as _instr_check  # noqa: PLC0415
    if _instr_check._orig_session_init is not None or _instr_check._orig_client_init is not None:
        warnings.warn(
            "[sphyr] auto_instrument() called while instrumentation is already active. "
            "New credentials ignored — call uninstrument() first if you need to re-instrument.",
            stacklevel=2,
        )
    client = SphyrClient(credential=credential, mcp_url=mcp_url)
    client.instrument(fail_closed=fail_closed)
    # Query actual module-level sentinels to determine which libs were patched.
    # Lazy import avoids top-level import cycle (client.py also imports _instrument lazily).
    from sphyr_sdk import _instrument  # noqa: PLC0415
    req_status: Literal["patched", "not_installed"] = (
        "patched" if _instrument._orig_session_init is not None else "not_installed"
    )
    httpx_status: Literal["patched", "not_installed"] = (
        "patched" if _instrument._orig_client_init is not None else "not_installed"
    )
    return PatchReport(
        requests=LibStatus(status=req_status),
        httpx=LibStatus(status=httpx_status),
    )


__all__ = [
    "SphyrClient",
    "AsyncSphyrClient",
    "AuditSessResponse",
    "SphyrError",
    "SphyrAuthError",
    "SphyrRateLimitError",
    "SphyrSecurityError",
    "SphyrDriftError",
    "SphyrNetworkError",
    "SphyrBillingError",
    "SphyrConfigError",
    "SphyrRequestError",
    "DegradedModeError",
    "make_sphyr_error",
    "auto_instrument",
    "verify_denial_proof_locally",
    "VerifyResult",
    "LibStatus",
    "PatchReport",
]
