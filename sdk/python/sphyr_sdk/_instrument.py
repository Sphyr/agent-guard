# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/sphyr_sdk/_instrument.py

HTTP library auto-instrumentation. Implements the patcher primitives that
SphyrClient.instrument() / .uninstrument() delegate to.

_ExclusionRequestsAdapter, _ExclusionSyncTransport, _ExclusionAsyncTransport
WRAP the existing AgentGuardRequestsAdapter / AgentGuardSyncHTTPXTransport /
AgentGuardHTTPXTransport from sphyr_sdk/agent_guard_utils.py. They add ONLY:
(1) URL exclusion check (loopback, RFC1918, Sphyr host) — bypasses
    Sphyr for those URLs.
(2) Fail-closed re-raise of SphyrNetworkError (default) — nothing leaves unscreened.
(3) Fail-open UNGUARDED logging on SphyrNetworkError (opt-in via fail_closed=False).

Critical research findings:
  - 'transport' not in kwargs (NOT kwargs.get('transport') is None) —
    a user explicitly passing transport=None must NOT get Sphyr injected.
  - Module-level sentinels (_orig_session_init, _orig_client_init,
    _orig_async_client_init) prevent double-patch corruption.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Callable, Optional
from urllib.parse import urlparse

_logger = logging.getLogger("sphyr_sdk.instrument")

# Module-level sentinels for original __init__ functions (set by _patch_*).
# Module-scope (not instance-scope) because Python class methods are global.
_orig_session_init: Any = None
_orig_client_init: Any = None
_orig_async_client_init: Any = None

# Ranges that bypass the gateway (routed directly to the real transport):
# loopback, RFC 1918 and IPv6 ULA. Link-local is absent on purpose — see
# _must_route_through_gateway below, which forces it through the gateway.
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),     # loopback
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918 class A
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918 class B
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 class C
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),        # IPv6 ULA
)


def _parse_ip_literal(hostname: str) -> Any:
    """Return the parsed address when `hostname` is an IP literal, else None."""
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _is_private_ip_literal(hostname: str) -> bool:
    """True only for a private-range IP literal.

    The hostname is PARSED, never prefix-matched: prefix regexes let DNS names
    such as ``10.attacker.com`` or ``127.0.0.1.nip.io`` bypass the gateway.
    """
    ip = _parse_ip_literal(hostname)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in _PRIVATE_NETWORKS)


# REVIEW.md W-7 (2026-06-09) + 2026-06-10 follow-up: link-local addresses are
# deliberately NOT excluded even though they fall inside the ranges above. The
# exclusion list exists to prevent gateway loops and keep local-dev traffic
# working — but link-local is where cloud metadata services live (the #1 SSRF
# target an injected agent probes). Routing them through sphyr_net means the
# gateway BLOCKS and LOGS the attempt instead of silently handing it to the real
# transport unguarded.
#
# Enumerating individual metadata IPs proved fragile: 169.254.169.254 (IMDS) was
# covered, but the AWS ECS task-credentials endpoint 169.254.170.2 (and ECS
# IMDSv2 169.254.170.23) fell through to the link-local *bypass* and reached the
# real transport unscreened. So the WHOLE link-local range is forced through the
# gateway: IPv4 169.254.0.0/16 and IPv6 fe80::/10. IPv6 ULA (fc00::/7) stays
# bypassed since it is otherwise legitimately private, with the ec2 IMDS ULA
# literal carved back in explicitly. Mirrored in sdk/ts/instrument.ts (parity).
_GATEWAY_FORCED_PATTERNS = [
    re.compile(r"^169\.254\."),            # IPv4 link-local 169.254.0.0/16 (all metadata)
    re.compile(r"^fe80:", re.IGNORECASE),  # IPv6 link-local fe80::/10
]
_GATEWAY_FORCED_ADDRESSES = frozenset({ipaddress.ip_address("fd00:ec2::254")})  # ec2 IMDS IPv6 ULA


def _must_route_through_gateway(hostname: str) -> bool:
    """True when a hostname is link-local or a known cloud-metadata literal and
    must therefore be routed through the gateway (never bypassed)."""
    # Compare the parsed address so alternate spellings (fd00:ec2:0::254) still match.
    return _parse_ip_literal(hostname) in _GATEWAY_FORCED_ADDRESSES or any(
        p.match(hostname) for p in _GATEWAY_FORCED_PATTERNS
    )


def _build_exclusion_check(sphyr_host: str) -> Callable[[str], bool]:
    """Return a predicate `is_excluded(url)` that returns True when the URL
    targets the Sphyr gateway, localhost, or any RFC1918 IP.

    Excluded URLs MUST pass through to the original transport without
    routing through Sphyr — prevents infinite loops and SSRF self-tests.

    Exception (W-7): link-local addresses and cloud metadata literals are
    never excluded — they route through the gateway so the SSRF attempt is
    blocked and audited (see _must_route_through_gateway).
    """

    def is_excluded(url: str) -> bool:
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
        except Exception:
            return False
        if not hostname:
            # No hostname — could be a relative URL, bare path, or unparseable string.
            # Treat as not excluded (route through Sphyr for policy evaluation).
            return False
        # The configured gateway's own host always bypasses — checked FIRST so it
        # wins over _must_route_through_gateway, preventing a self-loop if the
        # gateway is ever hosted on a link-local address.
        if hostname == sphyr_host:
            return True
        if _must_route_through_gateway(hostname):
            return False
        if hostname in ("localhost", "::1"):
            return True
        return _is_private_ip_literal(hostname)

    return is_excluded


# ───────────────────────── Exclusion wrappers ────────────────────────────────────────────
# Each wrapper: if URL is excluded → real underlying transport. If not →
# delegate to the AgentGuard adapter. On SphyrNetworkError: fail-open logs
# UNGUARDED and falls through; fail-closed re-raises.

try:
    from requests.adapters import BaseAdapter as _RequestsBaseAdapter
    from requests.adapters import HTTPAdapter as _RequestsHTTPAdapter
except ImportError:  # requests not installed — _ExclusionRequestsAdapter not usable
    _RequestsBaseAdapter = object  # type: ignore[misc, assignment]
    _RequestsHTTPAdapter = None  # type: ignore[assignment]

try:
    import httpx as _httpx
except ImportError:  # httpx not installed — exclusion transports not usable
    _httpx = None  # type: ignore[assignment]


class _ExclusionRequestsAdapter(_RequestsBaseAdapter):  # type: ignore[misc, valid-type]
    """Wraps AgentGuardRequestsAdapter; routes excluded URLs to the real HTTPAdapter.
    Fail-open: logs UNGUARDED on SphyrNetworkError. Fail-closed: re-raises.
    """

    def __init__(
        self,
        sphyr_adapter: Any,
        exclusion_check: Callable[[str], bool],
        *,
        fail_closed: bool = True,
    ) -> None:
        super().__init__()
        self._sphyr_adapter = sphyr_adapter
        self._exclusion_check = exclusion_check
        self._fail_closed = fail_closed
        # Real adapter for excluded-URL passthrough; created lazily.
        self._real_adapter: Any = _RequestsHTTPAdapter() if _RequestsHTTPAdapter else None

    def send(self, request: Any, **kwargs: Any) -> Any:  # noqa: ANN401
        from sphyr_sdk.errors import SphyrNetworkError, SphyrRequestError

        url = str(getattr(request, "url", ""))

        # Block http:// to non-local hosts before any Sphyr or real adapter call.
        parsed = urlparse(url)
        if parsed.scheme == "http":
            hostname = parsed.hostname or ""
            local_hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}
            is_local = hostname in local_hosts or _is_private_ip_literal(hostname)
            if not is_local:
                raise SphyrRequestError(
                    "http:// requests to external hosts are not permitted; use https://",
                    code="HTTPS_REQUIRED",
                    retryable=False,
                    docs_url="https://sphyr.io/docs/errors/HTTPS_REQUIRED",
                )

        if self._exclusion_check(url):
            # Excluded — bypass Sphyr entirely
            if self._real_adapter is None:
                raise RuntimeError("requests.adapters.HTTPAdapter not available")
            return self._real_adapter.send(request, **kwargs)
        try:
            return self._sphyr_adapter.send(request, **kwargs)
        except SphyrNetworkError:
            if self._fail_closed:
                raise
            # log only scheme://host/path — strip query string and fragment
            # to avoid leaking tokens (e.g. ?token=sk-xxx) in UNGUARDED log lines.
            try:
                _parsed = urlparse(url)
                safe_url = f"{_parsed.scheme}://{_parsed.netloc}{_parsed.path}"
            except Exception:
                safe_url = url
            _logger.warning(
                "UNGUARDED request: %s %s — Sphyr unreachable, fail-open mode",
                getattr(request, "method", "?"),
                safe_url,
            )
            if self._real_adapter is None:
                raise
            return self._real_adapter.send(request, **kwargs)

    def close(self) -> None:
        try:
            self._sphyr_adapter.close()
        except Exception:
            pass
        if self._real_adapter is not None:
            try:
                self._real_adapter.close()
            except Exception:
                pass


if _httpx is not None:

    class _ExclusionSyncTransport(_httpx.BaseTransport):
        """Wraps AgentGuardSyncHTTPXTransport; routes excluded URLs to httpx.HTTPTransport."""

        def __init__(
            self,
            sphyr_transport: Any,
            exclusion_check: Callable[[str], bool],
            *,
            fail_closed: bool = True,
            effective_client: Optional[Any] = None,
        ) -> None:
            self._sphyr_transport = sphyr_transport
            self._exclusion_check = exclusion_check
            self._fail_closed = fail_closed
            self._effective_client = effective_client
            # Real httpx transport for excluded-URL passthrough.
            self._real_transport = _httpx.HTTPTransport()

        def handle_request(self, request: Any) -> Any:  # noqa: ANN401
            from sphyr_sdk.errors import SphyrDriftError, SphyrNetworkError

            url = str(request.url)
            if self._exclusion_check(url):
                return self._real_transport.handle_request(request)
            try:
                response = self._sphyr_transport.handle_request(request)
                # Hook drift detection after a successful response
                if self._effective_client is not None:
                    try:
                        from sphyr_sdk._tool_drift import maybe_check_tool_drift  # noqa: PLC0415
                        body = None
                        try:
                            body = response.json()
                        except Exception:
                            pass
                        if body is not None:
                            maybe_check_tool_drift(body, url, self._effective_client)
                    except SphyrDriftError:
                        raise  # BLOCK mode — propagate to caller
                    except Exception:
                        pass  # best-effort: never break the agent flow
                return response
            except SphyrNetworkError:
                if self._fail_closed:
                    raise
                _logger.warning(
                    "UNGUARDED request: %s %s — Sphyr unreachable, fail-open mode",
                    request.method,
                    url,
                )
                return self._real_transport.handle_request(request)

        def close(self) -> None:
            try:
                self._sphyr_transport.close()
            except Exception:
                pass
            try:
                self._real_transport.close()
            except Exception:
                pass

    class _ExclusionAsyncTransport(_httpx.AsyncBaseTransport):
        """Wraps AgentGuardHTTPXTransport; routes excluded URLs to httpx.AsyncHTTPTransport."""

        def __init__(
            self,
            sphyr_transport: Any,
            exclusion_check: Callable[[str], bool],
            *,
            fail_closed: bool = True,
            effective_client: Optional[Any] = None,
        ) -> None:
            self._sphyr_transport = sphyr_transport
            self._exclusion_check = exclusion_check
            self._fail_closed = fail_closed
            self._effective_client = effective_client
            self._real_transport = _httpx.AsyncHTTPTransport()

        async def handle_async_request(self, request: Any) -> Any:  # noqa: ANN401
            from sphyr_sdk.errors import SphyrDriftError, SphyrNetworkError

            url = str(request.url)
            if self._exclusion_check(url):
                return await self._real_transport.handle_async_request(request)
            try:
                response = await self._sphyr_transport.handle_async_request(request)
                # Hook drift detection after a successful response
                if self._effective_client is not None:
                    try:
                        from sphyr_sdk._tool_drift import maybe_check_tool_drift_async  # noqa: PLC0415
                        body = None
                        try:
                            body = response.json()
                        except Exception:
                            pass
                        if body is not None:
                            await maybe_check_tool_drift_async(body, url, self._effective_client)
                    except SphyrDriftError:
                        raise  # BLOCK mode — propagate to caller
                    except Exception:
                        pass  # best-effort: never break the agent flow
                return response
            except SphyrNetworkError:
                if self._fail_closed:
                    raise
                _logger.warning(
                    "UNGUARDED request: %s %s — Sphyr unreachable, fail-open mode",
                    request.method,
                    url,
                )
                return await self._real_transport.handle_async_request(request)

        async def aclose(self) -> None:
            try:
                await self._sphyr_transport.aclose()
            except Exception:
                pass
            try:
                await self._real_transport.aclose()
            except Exception:
                pass

else:
    # httpx not installed — define typing-only placeholders so imports succeed.
    _ExclusionSyncTransport = None  # type: ignore[assignment, misc]
    _ExclusionAsyncTransport = None  # type: ignore[assignment, misc]

# ───────────────────────── Patcher primitives ─────────────────────────

def _patch_requests(
    effective_client: Any,
    exclusion_check: Callable[[str], bool],
    *,
    fail_closed: bool = True,
) -> None:
    """Patch requests.Session.__init__ to mount _ExclusionRequestsAdapter on every new session.

    Idempotent: if _orig_session_init is already set, no-op.
    Returns silently if `requests` is not installed.
    """
    global _orig_session_init
    if _orig_session_init is not None:
        return  # already patched — Pitfall 3 idempotency guard
    try:
        import requests
        from sphyr_sdk.agent_guard_utils import AgentGuardRequestsAdapter
    except ImportError:
        _logger.debug("[sphyr] requests not installed — patching skipped")
        return

    _orig_session_init = requests.Session.__init__

    def _patched_session_init(session_self: Any, *args: Any, **kwargs: Any) -> None:
        _orig_session_init(session_self, *args, **kwargs)  # type: ignore[misc]
        adapter = _ExclusionRequestsAdapter(
            AgentGuardRequestsAdapter(effective_client),
            exclusion_check,
            fail_closed=fail_closed,
        )
        # Idempotent per-session: do not double-mount if Sphyr adapter already present.
        try:
            existing = session_self.get_adapter("https://example.com")
            if isinstance(existing, _ExclusionRequestsAdapter):
                return
        except Exception:
            pass
        session_self.mount("https://", adapter)
        # also mount on http:// so http:// requests are intercepted and
        # can raise HTTPS_REQUIRED for non-local hosts rather than bypassing the guard.
        session_self.mount("http://", adapter)

    requests.Session.__init__ = _patched_session_init  # type: ignore[method-assign]


def _unpatch_requests() -> None:
    """Restore requests.Session.__init__ to original. Atomic — try/finally clears sentinel."""
    global _orig_session_init
    if _orig_session_init is None:
        return
    try:
        import requests
        requests.Session.__init__ = _orig_session_init  # type: ignore[method-assign]
    finally:
        _orig_session_init = None


def _patch_httpx(
    effective_client: Any,
    exclusion_check: Callable[[str], bool],
    *,
    fail_closed: bool = True,
) -> None:
    """Patch httpx.Client.__init__ AND httpx.AsyncClient.__init__ to inject Sphyr transport.

    CRITICAL fix #1: uses `'transport' not in kwargs`, NOT `kwargs.get('transport') is None`.
    A user explicitly passing transport=None must keep httpx's default transport.

    Both __init__ patches are SYNCHRONOUS — only the async transport's
    handle_async_request is async.

    Idempotent: if _orig_client_init is already set, no-op.
    Returns silently if httpx is not installed.
    """
    global _orig_client_init, _orig_async_client_init
    if _orig_client_init is not None:
        return  # already patched
    try:
        import httpx
        from sphyr_sdk.agent_guard_utils import AgentGuardSyncHTTPXTransport, AgentGuardHTTPXTransport
    except ImportError:
        _logger.debug("[sphyr] httpx not installed — patching skipped")
        return
    if _ExclusionSyncTransport is None or _ExclusionAsyncTransport is None:
        return  # httpx classes unavailable at import time

    _orig_client_init = httpx.Client.__init__
    _orig_async_client_init = httpx.AsyncClient.__init__

    def _patched_client_init(client_self: Any, *args: Any, **kwargs: Any) -> None:
        # CRITICAL: 'transport' not in kwargs — NOT kwargs.get('transport') is None
        if "transport" not in kwargs:
            kwargs["transport"] = _ExclusionSyncTransport(
                AgentGuardSyncHTTPXTransport(effective_client),
                exclusion_check,
                fail_closed=fail_closed,
                effective_client=effective_client,
            )
        _orig_client_init(client_self, *args, **kwargs)  # type: ignore[misc]

    def _patched_async_client_init(client_self: Any, *args: Any, **kwargs: Any) -> None:
        # CRITICAL: 'transport' not in kwargs — NOT kwargs.get('transport') is None
        if "transport" not in kwargs:
            kwargs["transport"] = _ExclusionAsyncTransport(
                AgentGuardHTTPXTransport(effective_client),
                exclusion_check,
                fail_closed=fail_closed,
                effective_client=effective_client,
            )
        _orig_async_client_init(client_self, *args, **kwargs)  # type: ignore[misc]

    httpx.Client.__init__ = _patched_client_init  # type: ignore[method-assign]
    httpx.AsyncClient.__init__ = _patched_async_client_init  # type: ignore[method-assign]


def _unpatch_httpx() -> None:
    """Restore httpx.Client.__init__ and httpx.AsyncClient.__init__ atomically."""
    global _orig_client_init, _orig_async_client_init
    if _orig_client_init is None and _orig_async_client_init is None:
        return
    try:
        import httpx
        if _orig_client_init is not None:
            httpx.Client.__init__ = _orig_client_init  # type: ignore[method-assign]
        if _orig_async_client_init is not None:
            httpx.AsyncClient.__init__ = _orig_async_client_init  # type: ignore[method-assign]
    finally:
        _orig_client_init = None
        _orig_async_client_init = None
