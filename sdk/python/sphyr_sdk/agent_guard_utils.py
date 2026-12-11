# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
agent_guard_utils.py — Sphyr Agent Guard Client SDK (Python)

Identity Firewall for AI agents. Handles HMAC-SHA256 signing,
session token management with auto-refresh, and Degraded Mode fallback.

Sync client:  uses stdlib urllib only (zero external dependencies).
Async client: requires httpx  →  pip install httpx

Quick start (sync):
    from agent_guard_utils import AgentGuardClient

    sphyr = AgentGuardClient(
        api_key="ak_...",
        hmac_secret="your-hmac-secret",
        mcp_url="https://your-worker.workers.dev/mcp",
    )
    status = sphyr.agent_guard_up()
    result = sphyr.sphyr_net("https://api.example.com/data", method="GET")

Quick start (async):
    from agent_guard_utils import AsyncAgentGuardClient

    sphyr = AsyncAgentGuardClient(
        api_key="ak_...",
        hmac_secret="your-hmac-secret",
        mcp_url="https://your-worker.workers.dev/mcp",
    )
    status = await sphyr.agent_guard_up()
    result = await sphyr.sphyr_net("https://api.example.com/data")
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import logging
import threading
import time
import uuid
from typing import Any, Dict, Optional, Set
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

# ─── Constants ────────────────────────────────────────────────────────────────

#Domains the agent may reach directly when Sphyr is offline (DEGRADED MODE).
DEGRADED_WHITELIST: frozenset[str] = frozenset(["api.openai.com", "api.anthropic.com"])

SESSION_TTL_SEC       = 1800   # 30 minutes
SESSION_BUFFER_SEC    = 60     # refresh 60s before expiry
DEFAULT_TIMEOUT_SEC   = 30.0
_DEGRADED_BODY_LIMIT  = 65536  # 64 KB — matches server DEFAULT_BODY_LIMIT
# Single source of truth for the SDK egress User-Agent version. Keep in sync with
# pyproject.toml `version` (mirrors guard.ts `GUARD_VERSION`).
_SDK_VERSION          = "2.0.0-beta.3"
_logger = logging.getLogger(__name__)


# ─── Exceptions (re-imported from sphyr_sdk.errors — single canonical class hierarchy) ───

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

# Single canonical request-signing primitive — sync and async sign() delegate here
# so the HMAC payload encoding lives in exactly one place per language. Leaf module
# (stdlib-only); imported alongside sphyr_sdk.errors above, the same proven pattern.
from sphyr_sdk._signing import fresh_trace_id, sign_request


# ─── Credential parse helper ───────────────────────────────────────

def _parse_credential_legacy(credential: str) -> tuple[str, str]:
    """Parse a sphyr_v1_<keyId>.<signingSecret> credential into (key_id, signing_secret).

    Raises a descriptive SphyrConfigError on malformed input (CRED-08).
    """
    if not credential.startswith("sphyr_v1_"):
        raise SphyrConfigError(
            f"Malformed Sphyr credential: must start with 'sphyr_v1_'. Got: {credential[:20]}...",
            code="CONFIG_ERROR", retryable=False,
            docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
        )
    rest = credential[len("sphyr_v1_"):]
    dot_index = rest.find(".")
    if dot_index == -1:
        raise SphyrConfigError(
            "Malformed Sphyr credential: invalid format — expected sphyr_v1_<keyId>.<signingSecret> "
            "with a dot separator.",
            code="CONFIG_ERROR", retryable=False,
            docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
        )
    key_id = rest[:dot_index]
    signing_secret = rest[dot_index + 1:]
    if not key_id:
        raise SphyrConfigError(
            "Malformed Sphyr credential: empty key_id (the part before the dot).",
            code="CONFIG_ERROR", retryable=False,
            docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
        )
    if not signing_secret:
        raise SphyrConfigError(
            "Malformed Sphyr credential: empty signing_secret (the part after the dot).",
            code="CONFIG_ERROR", retryable=False,
            docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
        )
    return key_id, signing_secret


# ─── AgentGuardClient (synchronous) ──────────────────────────────────────────

class AgentGuardClient:
    """
    Synchronous Sphyr Agent Guard client.

    Uses Python's stdlib urllib for HTTP — zero external dependencies.
    All public methods are thread-safe.
    """

    def __init__(
        self,
        credential: Optional[str] = None,
        mcp_url: str = "",
        timeout: float = DEFAULT_TIMEOUT_SEC,
        degraded_whitelist: Optional[frozenset[str]] = None,
        allow_degraded_mode: bool = False,
        # Legacy positional/keyword compat: api_key + hmac_secret still accepted
        api_key: Optional[str] = None,
        hmac_secret: Optional[str] = None,
    ) -> None:
        # Support legacy api_key+hmac_secret for backward compat with SphyrClient transport
        if not credential and api_key and hmac_secret:
            self._key_id = api_key
            self._secret = hmac_secret
        else:
            if not credential:
                raise SphyrConfigError(
                    "credential is required",
                    code="CONFIG_ERROR", retryable=False,
                    docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
                )
            # Parse and validate the credential format
            key_id, signing_secret = _parse_credential_legacy(credential)
            self._key_id = key_id
            self._secret = signing_secret

        if not mcp_url:
            raise SphyrConfigError(
                "mcp_url is required",
                code="CONFIG_ERROR", retryable=False,
                docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
            )
        _parsed = urlparse(mcp_url)
        if _parsed.scheme != "https" and _parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise SphyrConfigError(
                "mcp_url must use https:// for non-local hosts",
                code="CONFIG_ERROR", retryable=False,
                docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
            )

        # Keep _api_key for backward compat with existing code that reads it
        self._api_key   = self._key_id
        self._mcp_url   = mcp_url
        self._timeout   = timeout
        self._whitelist = degraded_whitelist or DEGRADED_WHITELIST
        self._allow_degraded = allow_degraded_mode

        self._sess_token:  Optional[str] = None
        self._sess_expiry: float         = 0.0
        self._lock                       = threading.RLock()
        self._msg_id                     = 0
        # Per-instance tool drift mode cached from the audit_sess response.
        self._tool_drift_mode: str       = "LOG"
        # Full audit_sess response dict retained on every successful session refresh.
        # Read by the wrapper SphyrClient to populate session properties via AuditSessResponse.
        self._last_audit_sess_response: Optional[Dict[str, Any]] = None

        # Per-process agent_id — random UUIDv4, non-persistent. Each process gets a
        # fresh rate-limit ceiling. Two processes using the same agent_id would clobber
        # each other's key_sess:{key_id}:{agent_id} slot in the session store.
        # MUST be a per-process UUID, not a static string.
        self._agent_id: str = str(uuid.uuid4())

    # ── Signing ───────────────────────────────────────────────────────────────

    @staticmethod
    def verify_safety_sig(safety: Dict[str, Any], sig: str, nonce: str, salt: str) -> bool:
        """
        Verifies the safety_sig field returned by sphyr_net.

        The gateway signs the safety metadata with HMAC-SHA256 keyed on the
        session nonce. A per-response random salt is included in the canonical
        JSON to prevent forgery even if the nonce is known.

        Canonical form (must match gateway JSON.stringify order exactly):
          JSON.stringify({html_body, injection_patterns_found, possible_secret, _salt})
        Python equivalent uses explicit key order + compact separators.

        Args:
            safety: The `safety` dict from the sphyr_net response.
            sig:    The `safety_sig` hex string from the sphyr_net response.
            nonce:  The session nonce returned by audit_sess.
            salt:   The `safety_salt` string from the sphyr_net response.

        Returns:
            True if the signature is valid, False otherwise.
        """
        canonical = json.dumps(
            {
                "html_body": safety["html_body"],
                "injection_patterns_found": safety["injection_patterns_found"],
                "possible_secret": safety["possible_secret"],
                "_salt": salt,
            },
            separators=(",", ":"),
        )
        expected = _hmac.new(
            nonce.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return _hmac.compare_digest(expected, sig)

    def sign(self, url: str, method: str, body: Optional[str] = None,
             headers: Optional[Dict[str, str]] = None, nonce: str = "", ts: str = "",
             cat: str = "", trace_id: str = "") -> str:
        """
        Computes the HMAC-SHA256 signature required by sphyr_net.
        Payload (v2, length-prefixed — see sphyr_sdk._signing.sign_request):
          "sphyr-net-v2:" + LP(nonce) + LP(ts) + LP(url) + LP(METHOD)
                          + LP(sha256(body)) + LP(sha256(canonicalized_headers))
                          + LP(cat) + LP(trace_id),  LP(f) = byteLen_utf8(f) + ":" + f

        The body is SHA-256 hashed before inclusion so the signature commits
        to body *content*. An empty/absent body hashes to the well-known
        SHA-256 of b"": e3b0c44298fc1c149afb...

        cat and trace_id are committed to the signature to prevent relay
        tampering of telemetry fields. trace_id defaults to "" when absent.

        Headers are canonicalized: keys lowercased and sorted using deterministic
        lexicographic comparison (Python's sorted() is locale-independent),
        formatted as "{byteLen(key)}:{lower(key)}:{byteLen(value)}:{value}" per entry
        (no separator between entries), then SHA-256 hashed. Byte lengths use UTF-8 encoding.

        Delegates to sphyr_sdk._signing.sign_request — the single canonical
        request-signing primitive (payload encoding + header canonicalization).
        """
        return sign_request(
            self._secret,
            nonce=nonce,
            ts=ts,
            url=url,
            method=method,
            body=body,
            headers=headers,
            cat=cat,
            trace_id=trace_id,
        )

    # ── Session management ────────────────────────────────────────────────────

    def get_session(self) -> str:
        """Return a valid session token, refreshing if near-expiry (thread-safe)."""
        with self._lock:
            if self._needs_refresh():
                self._refresh_session()
            return self._sess_token  # type: ignore[return-value]

    def refresh_session(self) -> str:
        """Force an immediate session refresh."""
        with self._lock:
            self._sess_token  = None
            self._sess_expiry = 0.0
            self._refresh_session()
            return self._sess_token  # type: ignore[return-value]

    def _needs_refresh(self) -> bool:
        return (
            self._sess_token is None
            or time.time() >= self._sess_expiry - SESSION_BUFFER_SEC
        )

    def _refresh_session(self) -> None:
        """Caller must hold self._lock.

        AUTH-08 handshake: send key_id, agent_id, ts, client_nonce, sig to audit_sess.
        sig = HMAC-SHA256(key_id:agent_id:ts:client_nonce, signing_secret).hexdigest()
        """
        ts = str(int(time.time()))
        client_nonce = str(uuid.uuid4())
        payload = f"{self._key_id}:{self._agent_id}:{ts}:{client_nonce}"
        sig = _hmac.new(
            self._secret.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        data = self._parse_result(self._call_tool("audit_sess", {
            "key_id": self._key_id,
            "agent_id": self._agent_id,
            "ts": ts,
            "client_nonce": client_nonce,
            "sig": sig,
        }))
        if "error" in data:
            raise make_sphyr_error({
                "error": data["error"],
                "code": data.get("code", "AUTH_FAILED"),
                "retryable": bool(data.get("retryable", False)),
                "request_id": data.get("request_id", ""),
                "docs_url": data.get("docs_url", ""),
                "remediation": data.get("remediation"),
            })
        # Retain the full enriched audit_sess response for SESS-04 property surfacing.
        # The wrapper SphyrClient reads this via getattr to populate session properties.
        self._last_audit_sess_response = data
        self._sess_token  = data["sess_token"]
        self._sess_nonce  = data.get("nonce", "") # Capture session nonce
        self._sess_expiry = time.time() + data.get("expires_in_sec", SESSION_TTL_SEC)
        # Parse tool_drift_mode from the audit_sess response body.
        # Key is omitted when value is 'LOG' (collapse-default pattern from Plan 01).
        tool_drift_mode = data.get("tool_drift_mode")
        if tool_drift_mode in ("LOG", "BLOCK"):
            self._tool_drift_mode = tool_drift_mode
        elif tool_drift_mode is not None:
            _logger.warning(
                "audit_sess returned unknown tool_drift_mode: %r; defaulting to LOG",
                tool_drift_mode,
            )
        # If absent (default-LOG omission), leave self._tool_drift_mode at its current value.

    # ── MCP Tools ─────────────────────────────────────────────────────────────

    def agent_guard_up(self) -> Dict[str, Any]:
        """
        Check if the Agent Guard shield is active. Call at the start of every task.
        Returns: {"status": "ACTIVE"|"DEGRADED", "version": "...", "message": "..."}
        """
        sess = self.get_session()
        return self._parse_result(self._call_tool("sphyr_up", {"sess_token": sess}))

    def user_bal(self) -> Dict[str, Any]:
        """
        Check current credit balance.
        Returns: {"balance": float, "low_balance_warning": bool, ...}
        """
        sess = self.get_session()
        return self._parse_result(self._call_tool("user_bal", {"sess_token": sess}))

    def usage_summary(self) -> Dict[str, Any]:
        """
        Returns usage telemetry for the authenticated session (last 24 hours).

        Uses a dedicated HMAC formula — NOT the 8-part sphyr_net format:
          payload = "usage_summary:" + sess_token
          sig = HMAC-SHA256(HMAC_SECRET, payload)

        The literal "usage_summary:" prefix binds the signature to this specific tool,
        preventing cross-tool signature replay.

        Note: DRY_RUN_BLOCKED outcomes are absorbed into ALLOWED in this response.

        Returns: {
            "period": "last_24h",
            "total_requests": int,
            "success_count": int,
            "block_count": int,
            "outcomes": {"ALLOWED": int, "BLOCKED": int, ...},
            "credit_balance": float,
            "currency": "USD"
        }
        """
        sess = self.get_session()
        ts = int(time.time())
        sig = _hmac.new(
            self._secret.encode("utf-8"),
            f"usage_summary:{sess}:{ts}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return self._parse_result(self._call_tool("usage_summary", {"sess_token": sess, "sig": sig, "ts": ts}))

    def sphyr_net(
        self,
        url: str,
        method: str = "GET",
        category: str = "api-call",
        body: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        trace_id: Optional[str] = None,
        preflight: bool = False,
    ) -> Dict[str, Any]:
        """
        Route an external HTTPS request through the Iron-Clad rules engine.
        Use this for ALL external calls — never bypass the gateway.

        Falls back to DEGRADED MODE on network failure:
          - api.openai.com and api.anthropic.com → direct request (allowed).
          - Any other hostname → raises DegradedModeError.

        Returns: {"status": int, "ok": bool, "body": str, "credits_used": float, ...}
        """
        # Per-request entropy: default trace_id to a fresh UUID so byte-identical
        # same-second requests produce distinct sigs (the gateway replay cache keys
        # on the sig alone). trace_id is a signed AND transmitted payload field, so
        # a fresh UUID makes each sig unique. `or` (not a None-check) so an explicit
        # "" also regenerates — "" keeps the collision. Rebinding here means the retry
        # path (which recomputes with `trace_id or ""`) reuses this same UUID.
        trace_id = trace_id or fresh_trace_id()
        ts = int(time.time()) # Compute ts BEFORE signing
        sess = self.get_session() # Ensures self._sess_nonce is ready
        # cat and trace_id are committed to the HMAC — pass exact values to sign().
        sig = self.sign(url, method, body, headers,
                        nonce=getattr(self, '_sess_nonce', ''), ts=str(ts),
                        cat=category, trace_id=trace_id or "")

        args: Dict[str, Any] = {
            "url":        url,
            "mthd":       method.upper(),
            "cat":        category,
            "sig":        sig,
            "ts":         ts, # Include required timestamp
            "sess_token": sess,
        }
        if body is not None:     args["body"]     = body
        if headers:  args["headers"]  = headers
        if trace_id: args["trace_id"] = trace_id
        if preflight: args["preflight"] = True

        try:
            data = self._parse_result(self._call_tool("sphyr_net", args))

            # Auto-retry once on session expiry (SESS_INVALID) or session-IP rebind
            # (SESS_IP_MISMATCH — e.g. an egress IP that shifted under NAT/CGNAT).
            # refresh_session re-handshakes from the current IP; bounded to one retry.
            if isinstance(data, dict) and data.get("code") in ("SESS_INVALID", "SESS_IP_MISMATCH"):
                args["sess_token"] = self.refresh_session()
                ts_retry = int(time.time())
                args["ts"] = ts_retry
                args["sig"] = self.sign(
                    url, method, body, headers,
                    nonce=getattr(self, '_sess_nonce', ''),
                    ts=str(ts_retry),
                    cat=category, trace_id=trace_id or "",
                )
                data = self._parse_result(self._call_tool("sphyr_net", args))

            if isinstance(data, dict) and "upstream_response_body" in data:
                data["body"] = data["upstream_response_body"]

            if isinstance(data, dict) and "error" in data:
                raise make_sphyr_error({
                    "error": data["error"],
                    "code": data.get("code", "TOOL_ERROR"),
                    "retryable": bool(data.get("retryable", False)),
                    "request_id": data.get("request_id", ""),
                    "docs_url": data.get("docs_url", ""),
                    "remediation": data.get("remediation"),
                })

            return data  # type: ignore[return-value]

        except (URLError, ConnectionError, TimeoutError, OSError) as exc:
            _logger.debug("[sphyr] gateway unreachable: %s", exc)
            if not self._allow_degraded:
                raise SphyrNetworkError(
                    "Gateway unreachable and degraded mode is disabled",
                    code="GATEWAY_UNREACHABLE", retryable=False,
                    docs_url="https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE",
                ) from None  # H-06-R: suppress gateway hostname leak via __cause__
            return self._degraded_fallback(url, method, body, headers, "GATEWAY_UNREACHABLE")

    # ── Degraded Mode ─────────────────────────────────────────────────────────

    def _degraded_fallback(
        self,
        url: str,
        method: str,
        body: Optional[str],
        headers: Optional[Dict[str, str]],
        error_code: str,
    ) -> Dict[str, Any]:
        hostname = urlparse(url).hostname or ""
        if hostname not in self._whitelist:
            raise DegradedModeError(hostname, self._whitelist)

        import warnings
        warnings.warn(
            f"[sphyr] DEGRADED MODE — routing '{hostname}' directly ({error_code})",
            RuntimeWarning,
            stacklevel=3,
        )

        req = Request(url, method=method.upper())
        req.add_header("User-Agent", "Sphyr-Guard-Degraded/1.0")
        if headers:
            for k, v in headers.items():
                req.add_header(k, v)
        if body and method.upper() in ("POST", "PUT", "PATCH"):
            req.data = body.encode("utf-8")

        with urlopen(req, timeout=self._timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {
                "status":       resp.status,
                "ok":           resp.status < 400,
                "body":         raw[:_DEGRADED_BODY_LIMIT],
                "truncated":    len(raw) > _DEGRADED_BODY_LIMIT,
                "degraded_mode": True,
                "sphyr_error":  error_code,
            }

    # ── MCP transport ─────────────────────────────────────────────────────────

    def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._msg_id += 1
            msg_id = self._msg_id

        payload = json.dumps({
            "jsonrpc": "2.0",
            "method":  "tools/call",
            "params":  {"name": name, "arguments": arguments},
            "id":      str(msg_id),
        }).encode("utf-8")

        req = Request(
            self._mcp_url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept":       "application/json, text/event-stream",
                "User-Agent":   f"sphyr-sdk-python/{_SDK_VERSION}",
            },
        )

        with urlopen(req, timeout=self._timeout) as resp:
            envelope = json.loads(resp.read())

        if "error" in envelope:
            err = envelope["error"]
            raise SphyrError(
                err.get("message", "MCP error"),
                code=str(err.get("code", "MCP_ERROR")), retryable=False,
                docs_url="",
            )

        return envelope.get("result", {})

    @staticmethod
    def _parse_result(result: Dict[str, Any]) -> Any:
        text = (result.get("content") or [{}])[0].get("text")
        if not text:
            raise SphyrError(
                "Empty tool result",
                code="EMPTY_RESULT", retryable=False,
                docs_url="",
            )
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise SphyrError(
                f"Tool result is not valid JSON: {text[:200]!r}",
                code="MALFORMED_RESPONSE",
                retryable=False,
                docs_url="",
            ) from exc


# ─── AsyncAgentGuardClient ────────────────────────────────────────────────────

class AsyncAgentGuardClient:
    """
    Asynchronous Sphyr Agent Guard client.

    httpx (with the http2 extra) is a mandatory dependency of this package.

    All public methods are coroutines. For concurrent session refresh safety —
    and so the pinned HTTP/2 connection is reused — use a single instance per event
    loop (e.g. application-level singleton, not per-request).

    The client holds a persistent HTTP/2 connection. Call ``await aclose()`` (or use
    it as an ``async with`` context manager) to release its sockets when done; a
    module-level singleton reused across separate ``asyncio.run()`` calls is handled
    automatically — the connection is transparently recreated on each new event loop.
    """

    def __init__(
        self,
        credential: Optional[str] = None,
        mcp_url: str = "",
        timeout: float = DEFAULT_TIMEOUT_SEC,
        degraded_whitelist: Optional[frozenset[str]] = None,
        allow_degraded_mode: bool = False,
        pin_connection: bool = True,
        # Legacy positional/keyword compat: api_key + hmac_secret still accepted
        api_key: Optional[str] = None,
        hmac_secret: Optional[str] = None,
    ) -> None:
        try:
            import httpx as _httpx
            self._httpx = _httpx
        except ImportError as exc:
            raise ImportError(
                "httpx is required for AsyncAgentGuardClient: pip install httpx"
            ) from exc

        # HTTP/2 requires the `h2` package (shipped via the httpx[http2] mandatory dep).
        # Detect at runtime as a belt against vendored/zipapp installs that stripped it —
        # without h2 we must NOT pin, since a single HTTP/1.1 connection would serialize
        # the multi-second proxied upstream calls that ride inside each sphyr_net request.
        try:
            import h2 as _h2  # noqa: F401
            self._h2_available = True
        except ImportError:
            self._h2_available = False

        # Support legacy api_key+hmac_secret for backward compat with SphyrClient transport
        if not credential and api_key and hmac_secret:
            self._key_id = api_key
            self._secret = hmac_secret
        else:
            if not credential:
                raise SphyrConfigError(
                    "credential is required",
                    code="CONFIG_ERROR", retryable=False,
                    docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
                )
            key_id, signing_secret = _parse_credential_legacy(credential)
            self._key_id = key_id
            self._secret = signing_secret

        if not mcp_url:
            raise SphyrConfigError(
                "mcp_url is required",
                code="CONFIG_ERROR", retryable=False,
                docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
            )
        _parsed = urlparse(mcp_url)
        if _parsed.scheme != "https" and _parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise SphyrConfigError(
                "mcp_url must use https:// for non-local hosts",
                code="CONFIG_ERROR", retryable=False,
                docs_url="https://sphyr.io/docs/errors/CONFIG_ERROR",
            )

        self._api_key   = self._key_id
        self._mcp_url   = mcp_url
        self._timeout   = timeout
        self._whitelist = degraded_whitelist or DEGRADED_WHITELIST
        self._allow_degraded = allow_degraded_mode

        self._sess_token:  Optional[str] = None
        self._sess_expiry: float         = 0.0
        self._refresh_lock: Any          = None   # asyncio.Lock — created lazily
        self._msg_lock: Any              = None   # asyncio.Lock for msg_id only (separate to avoid re-entrant deadlock)
        self._msg_id                     = 0
        # Per-instance tool drift mode cached from the audit_sess response.
        self._tool_drift_mode: str       = "LOG"
        # Full audit_sess response dict retained on every successful session refresh.
        # Read by the wrapper AsyncSphyrClient to populate session properties via AuditSessResponse.
        self._last_audit_sess_response: Optional[Dict[str, Any]] = None

        # Per-process agent_id — same as sync client
        self._agent_id: str = str(uuid.uuid4())

        # Connection pinning: a persistent single-connection HTTP/2 client so concurrent
        # gateway fan-out presents one egress IP and cannot trip the server's session-IP
        # binding on NAT/CGNAT hosts. Eligible only over https (localhost has no NAT and
        # would negotiate HTTP/1.1, serializing calls) and only when h2 is importable.
        self._pin_connection = pin_connection
        self._is_https = _parsed.scheme == "https"
        # The persistent client is bound to the event loop it was created on; _get_client()
        # recreates it if the running loop differs (module-level singletons are reused across
        # asyncio.run() calls, each of which is a fresh loop). See _get_client for the rationale.
        self._client: Any = None
        self._client_loop: Any = None

    # ── Signing ───────────────────────────────────────────────────────────────

    @staticmethod
    def verify_safety_sig(safety: Dict[str, Any], sig: str, nonce: str, salt: str) -> bool:
        """See AgentGuardClient.verify_safety_sig for full docs."""
        return AgentGuardClient.verify_safety_sig(safety, sig, nonce, salt)

    def sign(self, url: str, method: str, body: Optional[str] = None,
             headers: Optional[Dict[str, str]] = None, nonce: str = "", ts: str = "",
             cat: str = "", trace_id: str = "") -> str:
        """Async-compatible sign — see SphyrClient.sign for full docs.

        Delegates to sphyr_sdk._signing.sign_request — the single canonical
        request-signing primitive, identical to the sync client.
        """
        return sign_request(
            self._secret,
            nonce=nonce,
            ts=ts,
            url=url,
            method=method,
            body=body,
            headers=headers,
            cat=cat,
            trace_id=trace_id,
        )

    # ── Session management ────────────────────────────────────────────────────

    async def get_session(self) -> str:
        if self._refresh_lock is None:
            import asyncio
            self._refresh_lock = asyncio.Lock()

        if self._needs_refresh():
            async with self._refresh_lock:
                if self._needs_refresh():  # double-checked inside lock
                    await self._refresh_session()

        return self._sess_token  # type: ignore[return-value]

    async def refresh_session(self) -> str:
        if self._refresh_lock is None:
            import asyncio
            self._refresh_lock = asyncio.Lock()

        async with self._refresh_lock:
            self._sess_token  = None
            self._sess_expiry = 0.0
            await self._refresh_session()
            return self._sess_token  # type: ignore[return-value]

    def _needs_refresh(self) -> bool:
        return (
            self._sess_token is None
            or time.time() >= self._sess_expiry - SESSION_BUFFER_SEC
        )

    async def _refresh_session(self) -> None:
        """AUTH-08 handshake: send key_id, agent_id, ts, client_nonce, sig."""
        ts = str(int(time.time()))
        client_nonce = str(uuid.uuid4())
        payload = f"{self._key_id}:{self._agent_id}:{ts}:{client_nonce}"
        sig = _hmac.new(
            self._secret.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        data = self._parse_result(await self._call_tool("audit_sess", {
            "key_id": self._key_id,
            "agent_id": self._agent_id,
            "ts": ts,
            "client_nonce": client_nonce,
            "sig": sig,
        }))
        if "error" in data:
            raise make_sphyr_error({
                "error": data["error"],
                "code": data.get("code", "AUTH_FAILED"),
                "retryable": bool(data.get("retryable", False)),
                "request_id": data.get("request_id", ""),
                "docs_url": data.get("docs_url", ""),
                "remediation": data.get("remediation"),
            })
        # Retain the full enriched audit_sess response for SESS-04 property surfacing.
        # The wrapper AsyncSphyrClient reads this via getattr to populate session properties.
        self._last_audit_sess_response = data
        self._sess_token  = data["sess_token"]
        self._sess_nonce  = data.get("nonce", "") # Capture session nonce
        self._sess_expiry = time.time() + data.get("expires_in_sec", SESSION_TTL_SEC)
        # Parse tool_drift_mode from the audit_sess response body.
        tool_drift_mode = data.get("tool_drift_mode")
        if tool_drift_mode in ("LOG", "BLOCK"):
            self._tool_drift_mode = tool_drift_mode
        elif tool_drift_mode is not None:
            _logger.warning(
                "audit_sess returned unknown tool_drift_mode: %r; defaulting to LOG",
                tool_drift_mode,
            )

    # ── MCP Tools ─────────────────────────────────────────────────────────────

    async def agent_guard_up(self) -> Dict[str, Any]:
        sess = await self.get_session()
        return self._parse_result(await self._call_tool("sphyr_up", {"sess_token": sess}))

    async def user_bal(self) -> Dict[str, Any]:
        sess = await self.get_session()
        return self._parse_result(await self._call_tool("user_bal", {"sess_token": sess}))

    async def usage_summary(self) -> Dict[str, Any]:
        """Async version of usage_summary — see SphyrClient.usage_summary for full docs."""
        sess = await self.get_session()
        ts = int(time.time())
        sig = _hmac.new(
            self._secret.encode("utf-8"),
            f"usage_summary:{sess}:{ts}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return self._parse_result(await self._call_tool("usage_summary", {"sess_token": sess, "sig": sig, "ts": ts}))

    async def sphyr_net(
        self,
        url: str,
        method: str = "GET",
        category: str = "api-call",
        body: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        trace_id: Optional[str] = None,
        preflight: bool = False,
    ) -> Dict[str, Any]:
        """Async version of sphyr_net — see SphyrClient.sphyr_net for full docs."""
        # Per-request entropy: default trace_id to a fresh UUID so byte-identical
        # same-second requests produce distinct sigs (the gateway replay cache keys
        # on the sig alone). trace_id is a signed AND transmitted payload field, so
        # a fresh UUID makes each sig unique. `or` (not a None-check) so an explicit
        # "" also regenerates — "" keeps the collision. Rebinding here means the retry
        # path (which recomputes with `trace_id or ""`) reuses this same UUID.
        trace_id = trace_id or fresh_trace_id()
        ts = int(time.time()) # Compute ts BEFORE signing
        sess = await self.get_session() # Ensures self._sess_nonce is ready
        sig = self.sign(url, method, body, headers,
                        nonce=getattr(self, '_sess_nonce', ''), ts=str(ts),
                        cat=category, trace_id=trace_id or "")

        args: Dict[str, Any] = {
            "url":        url,
            "mthd":       method.upper(),
            "cat":        category,
            "sig":        sig,
            "ts":         ts, # Include required timestamp
            "sess_token": sess,
        }
        if body is not None:     args["body"]     = body
        if headers:  args["headers"]  = headers
        if trace_id: args["trace_id"] = trace_id
        if preflight: args["preflight"] = True

        try:
            data = self._parse_result(await self._call_tool("sphyr_net", args))

            # Auto-retry once on session expiry (SESS_INVALID) or session-IP rebind
            # (SESS_IP_MISMATCH — e.g. an egress IP that shifted under NAT/CGNAT).
            # refresh_session re-handshakes from the current IP; bounded to one retry.
            if isinstance(data, dict) and data.get("code") in ("SESS_INVALID", "SESS_IP_MISMATCH"):
                args["sess_token"] = await self.refresh_session()
                ts_retry = int(time.time())
                args["ts"] = ts_retry
                args["sig"] = self.sign(
                    url, method, body, headers,
                    nonce=getattr(self, '_sess_nonce', ''),
                    ts=str(ts_retry),
                    cat=category, trace_id=trace_id or "",
                )
                data = self._parse_result(await self._call_tool("sphyr_net", args))

            if isinstance(data, dict) and "upstream_response_body" in data:
                data["body"] = data["upstream_response_body"]

            if isinstance(data, dict) and "error" in data:
                raise make_sphyr_error({
                    "error": data["error"],
                    "code": data.get("code", "TOOL_ERROR"),
                    "retryable": bool(data.get("retryable", False)),
                    "request_id": data.get("request_id", ""),
                    "docs_url": data.get("docs_url", ""),
                    "remediation": data.get("remediation"),
                })

            return data  # type: ignore[return-value]

        except (self._httpx.ConnectError, self._httpx.TimeoutException) as exc:
            _logger.debug("[sphyr] gateway unreachable: %s", exc)
            if not self._allow_degraded:
                raise SphyrNetworkError(
                    "Gateway unreachable and degraded mode is disabled",
                    code="GATEWAY_UNREACHABLE", retryable=False,
                    docs_url="https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE",
                ) from None  # H-06-R: suppress gateway hostname leak via __cause__
            return await self._degraded_fallback(url, method, body, headers, "GATEWAY_UNREACHABLE")

    # ── Degraded Mode ─────────────────────────────────────────────────────────

    async def _degraded_fallback(
        self,
        url: str,
        method: str,
        body: Optional[str],
        headers: Optional[Dict[str, str]],
        error_code: str,
    ) -> Dict[str, Any]:
        import warnings
        hostname = urlparse(url).hostname or ""
        if hostname not in self._whitelist:
            raise DegradedModeError(hostname, self._whitelist)

        warnings.warn(
            f"[sphyr] DEGRADED MODE — routing '{hostname}' directly ({error_code})",
            RuntimeWarning,
            stacklevel=3,
        )

        async with self._httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.request(
                method=method.upper(),
                url=url,
                headers={"User-Agent": "Sphyr-Guard-Degraded/1.0", **(headers or {})},
                content=body.encode("utf-8") if body else None,
            )
            raw = resp.text
            return {
                "status":        resp.status_code,
                "ok":            resp.status_code < 400,
                "body":          raw[:_DEGRADED_BODY_LIMIT],
                "truncated":     len(raw) > _DEGRADED_BODY_LIMIT,
                "degraded_mode": True,
                "sphyr_error":   error_code,
            }

    # ── MCP transport ─────────────────────────────────────────────────────────

    def _get_client(self) -> Any:
        """
        Return the persistent httpx.AsyncClient for gateway calls, creating it on first
        use and recreating it whenever the running event loop changes.

        Why per-loop recreation: an httpx.AsyncClient binds to the event loop it was
        created on. A module-level singleton reused across separate ``asyncio.run()``
        calls (the documented usage) would, on the second run, raise "Event loop is
        closed". The stale client's loop is already dead, so we drop the reference
        WITHOUT ``aclose()`` (which would itself touch the dead loop) and build fresh.

        Construction is synchronous with no ``await`` between the loop check and the
        assignment, so no lock is needed within a single loop. (The lazy asyncio.Lock
        fields at ``__init__`` share this cross-loop hazard, but that is out of scope.)

        Pinning (one connection, HTTP/2) applies only when enabled, over https, and with
        h2 available; otherwise a persistent client with default limits is used — see
        __init__ for why h2-absent must not pin.
        """
        import asyncio
        loop = asyncio.get_running_loop()
        if self._client is not None and self._client_loop is loop:
            return self._client
        # Abandon a client bound to a now-dead loop (do NOT aclose — its loop is gone).
        self._client = None
        if self._pin_connection and self._is_https and self._h2_available:
            self._client = self._httpx.AsyncClient(
                timeout=self._timeout,
                http2=True,
                limits=self._httpx.Limits(max_connections=1, max_keepalive_connections=1),
            )
        else:
            self._client = self._httpx.AsyncClient(timeout=self._timeout)
        self._client_loop = loop
        return self._client

    async def aclose(self) -> None:
        """Release the persistent connection's sockets. Idempotent; safe if never opened."""
        client = self._client
        self._client = None
        self._client_loop = None
        if client is not None:
            await client.aclose()

    async def __aenter__(self) -> "AsyncAgentGuardClient":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    async def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if self._msg_lock is None:
            import asyncio
            self._msg_lock = asyncio.Lock()
        async with self._msg_lock:
            self._msg_id += 1
            msg_id = self._msg_id

        payload = json.dumps({
            "jsonrpc": "2.0",
            "method":  "tools/call",
            "params":  {"name": name, "arguments": arguments},
            "id":      str(msg_id),
        })

        # Persistent, per-loop client (pinned single HTTP/2 connection when eligible).
        # NOT an `async with` — the connection is reused across calls, closed via aclose().
        client = self._get_client()
        resp = await client.post(
            self._mcp_url,
            content=payload.encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept":       "application/json, text/event-stream",
            },
        )

        if not resp.is_success:
            raise SphyrNetworkError(
                f"MCP HTTP {resp.status_code}",
                code="MCP_HTTP_ERROR", retryable=resp.status_code >= 500,
                docs_url="",
            )

        envelope = resp.json()
        if "error" in envelope:
            err = envelope["error"]
            raise SphyrError(
                err.get("message", "MCP error"),
                code=str(err.get("code", "MCP_ERROR")), retryable=False,
                docs_url="",
            )

        return envelope.get("result", {})

    @staticmethod
    def _parse_result(result: Dict[str, Any]) -> Any:
        text = (result.get("content") or [{}])[0].get("text")
        if not text:
            raise SphyrError(
                "Empty tool result",
                code="EMPTY_RESULT", retryable=False,
                docs_url="",
            )
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise SphyrError(
                f"Tool result is not valid JSON: {text[:200]!r}",
                code="MALFORMED_RESPONSE",
                retryable=False,
                docs_url="",
            ) from exc

# ─── Mock Clients (for testing) ───────────────────────────────────────────────

_MOCK_FIXTURES: Dict[str, Any] = {
    "audit_sess":    {"sess_token": "00000000-0000-0000-0000-000000000042", "nonce": "mock_nonce_aaaaaaaaaaaaaaaaaaa", "expires_in_sec": 1800, "expires_at": "2026-05-31T12:30:00.000Z", "key_id": "test-key", "issued_at": "2026-05-31T10:30:00.000Z", "balance": 10.0, "agent_id": "test-agent-01"},
    "sphyr_up":      {"status": "ok", "version": "mock", "message": "Mock shield active"},
    "user_bal":      {"balance": 10.0, "low_balance_warning": False, "currency": "USD"},
    "usage_summary": {"period": "24h", "total_requests": 42, "success_count": 40, "block_count": 2, "outcomes": {}, "credit_balance": 10.0, "currency": "USD"},
    "sphyr_net":     {"status": 200, "ok": True, "body": '{"mock":true}', "outcome": "ALLOWED", "credits_used": 0.0002},
}


class MockAgentGuardClient(AgentGuardClient):
    """
    Test double for AgentGuardClient. Overrides only _call_tool() so that the full
    signing, session-management, and sphyr_net() code paths are exercised in CI
    without making any real network calls.

    Example::

        sphyr = MockAgentGuardClient()
        sphyr.agent_guard_up()          # exercises sign() + get_session()
        sphyr.sphyr_net("https://api.example.com")
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            api_key="ak_mock",
            hmac_secret="mock-hmac-secret-32chars-aaaaaaa",
            mcp_url="http://localhost:0/mcp",
            credential=None,  # use legacy api_key+hmac_secret path
            **kwargs,
        )

    def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        data = _MOCK_FIXTURES.get(name)
        if data is None:
            raise SphyrError(
                f"MockAgentGuardClient: unknown tool '{name}'",
                code="UNKNOWN_TOOL", retryable=False,
                docs_url="",
            )
        return {"content": [{"type": "text", "text": json.dumps(data)}]}


class AsyncMockAgentGuardClient(AsyncAgentGuardClient):
    """Async test double. See MockAgentGuardClient for usage."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            api_key="ak_mock",
            hmac_secret="mock-hmac-secret-32chars-aaaaaaa",
            mcp_url="http://localhost:0/mcp",
            credential=None,  # use legacy api_key+hmac_secret path
            **kwargs,
        )

    async def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        data = _MOCK_FIXTURES.get(name)
        if data is None:
            raise SphyrError(
                f"AsyncMockAgentGuardClient: unknown tool '{name}'",
                code="UNKNOWN_TOOL", retryable=False,
                docs_url="",
            )
        return {"content": [{"type": "text", "text": json.dumps(data)}]}

# ─── Requests / HTTPX Adapters ────────────────────────────────────────────────

try:
    from requests.adapters import BaseAdapter
except ImportError:
    BaseAdapter = object

class AgentGuardRequestsAdapter(BaseAdapter):
    """
    A drop-in adapter for the `requests` library.
    To use, mount it on a requests session:
        session = requests.Session()
        session.mount('https://', AgentGuardRequestsAdapter(agent_guard_client))
    """
    def __init__(self, sphyr_client: AgentGuardClient, preflight: bool = False) -> None:
        super().__init__()
        self.sphyr = sphyr_client
        self.preflight = preflight

    def send(self, request: Any, **kwargs: Any) -> Any:
        import requests
        body = request.body
        if isinstance(body, bytes):
            body = body.decode('utf-8', errors='replace')
        
        headers = dict(request.headers)
        
        res = self.sphyr.sphyr_net(
            url=request.url,
            method=request.method or "GET",
            category="adapter-fetch",
            body=body,
            headers=headers,
            preflight=self.preflight,
        )

        response = requests.Response()
        response.request = request
        if self.preflight and res.get("status") == "PREFLIGHT_OK":
            response.status_code = 200
            response._content = json.dumps(res).encode('utf-8')
        else:
            response.status_code = res.get("status", 200)
            response._content = str(res.get("body", "")).encode('utf-8')
        response.encoding = 'utf-8'
        return response

    def close(self):
        pass

try:
    from httpx import BaseTransport as _HttpxBaseTransport
except ImportError:
    _HttpxBaseTransport = object

class AgentGuardSyncHTTPXTransport(_HttpxBaseTransport):
    """
    Drop-in transport for the synchronous ``httpx.Client``.
    To use::

        import httpx
        client = httpx.Client(transport=AgentGuardSyncHTTPXTransport(agent_guard_client))
    """

    def __init__(self, sphyr_client: AgentGuardClient, preflight: bool = False) -> None:
        super().__init__()
        self.sphyr = sphyr_client
        self.preflight = preflight

    def handle_request(self, request: Any) -> Any:
        import httpx
        body: Optional[str] = None
        raw = request.read()
        if raw:
            body = raw.decode("utf-8", errors="replace")

        res = self.sphyr.sphyr_net(
            url=str(request.url),
            method=request.method,
            category="adapter-fetch",
            body=body,
            headers=dict(request.headers),
            preflight=self.preflight,
        )

        if self.preflight and res.get("status") == "PREFLIGHT_OK":
            return httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                content=json.dumps(res).encode("utf-8"),
                request=request,
            )
        return httpx.Response(
            status_code=res.get("status", 200),
            headers={"Content-Type": "application/json"},
            content=str(res.get("body", "")).encode("utf-8"),
            request=request,
        )


try:
    from httpx import AsyncBaseTransport
except ImportError:
    AsyncBaseTransport = object

class AgentGuardHTTPXTransport(AsyncBaseTransport):
    """
    A drop-in transport adapter for the `httpx` asynchronous library.
    To use:
        client = httpx.AsyncClient(transport=AgentGuardHTTPXTransport(agent_guard_client))
    """
    def __init__(self, sphyr_client: AsyncAgentGuardClient, preflight: bool = False) -> None:
        super().__init__()
        self.sphyr = sphyr_client
        self.preflight = preflight

    async def handle_async_request(self, request: Any) -> Any:
        import httpx
        body = await request.aread()
        if isinstance(body, bytes):
            body = body.decode('utf-8', errors='replace')

        headers = dict(request.headers)

        res = await self.sphyr.sphyr_net(
            url=str(request.url),
            method=request.method,
            category="adapter-fetch",
            body=body,
            headers=headers,
            preflight=self.preflight,
        )

        if self.preflight and res.get("status") == "PREFLIGHT_OK":
            return httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                content=json.dumps(res).encode("utf-8"),
                request=request,
            )

        return httpx.Response(
            status_code=res.get("status", 200),
            headers={"Content-Type": "application/json"},
            content=str(res.get("body", "")).encode("utf-8"),
            request=request,
        )


# ─── Namespaced Exports ──────────────────────────────────────────────────────
# Prefer `sphyr.gateway.*` in new integrations. Flat imports remain as aliases.

class gateway:
    """Namespace for gateway product classes. Usage: ``from agent_guard_utils import gateway``."""
    Client = AgentGuardClient
    AsyncClient = AsyncAgentGuardClient
    MockClient = MockAgentGuardClient
    AsyncMockClient = AsyncMockAgentGuardClient
    RequestsAdapter = AgentGuardRequestsAdapter
    SyncHTTPXTransport = AgentGuardSyncHTTPXTransport
    HTTPXTransport = AgentGuardHTTPXTransport
