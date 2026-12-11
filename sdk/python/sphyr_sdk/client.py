from __future__ import annotations

import json
import os
from types import SimpleNamespace
from typing import Any, Awaitable, Callable, Dict, Optional, cast
from urllib.parse import urlparse

from sphyr_sdk.agent_guard_utils import AgentGuardClient, AsyncAgentGuardClient
from sphyr_sdk.generated_models import ContractRequest, ContractResponse
from sphyr_sdk.idempotency_fingerprint import resolve_idempotency_key
from sphyr_sdk.retry_policy import execute_with_retry, execute_with_retry_async

SyncTransport = Callable[[Dict[str, Any]], Dict[str, Any]]
AsyncTransport = Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]


def _safe_json_parse(raw: Optional[str]) -> Any:
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw


def _to_wire_request(input_data: Dict[str, Any]) -> Dict[str, Any]:
    wire = dict(input_data)
    if "dryRun" in wire:
        if "dry_run" not in wire:
            wire["dry_run"] = wire["dryRun"]
        wire.pop("dryRun", None)
    wire.pop("idempotencyKey", None)
    wire.pop("idempotency_key", None)
    return wire


def _extract_sphyr_host(mcp_url: Optional[str]) -> str:
    """Extract hostname from an mcp_url, falling back to 'api.sphyr.io'.

    Used by instrument() to build the host exclusion check.
    """
    if not mcp_url:
        return "api.sphyr.io"
    try:
        host = urlparse(mcp_url).hostname
        return host if host else "api.sphyr.io"
    except Exception:
        return "api.sphyr.io"


_DEFAULT_MCP_URL = "https://api.sphyr.io/mcp"


def _parse_credential(credential: str) -> tuple[str, str]:
    """Parse a sphyr_v1_<keyId>.<signingSecret> credential into (key_id, signing_secret).

    Raises a descriptive ValueError on malformed input:
    - missing sphyr_v1_ prefix
    - no dot separator
    - empty key_id or signing_secret halves
    """
    if not credential.startswith("sphyr_v1_"):
        raise ValueError(
            f"Malformed Sphyr credential: must start with 'sphyr_v1_'. Got: {credential[:20]}..."
        )
    rest = credential[len("sphyr_v1_"):]
    dot_index = rest.find(".")
    if dot_index == -1:
        raise ValueError(
            "Malformed Sphyr credential: invalid format — expected sphyr_v1_<keyId>.<signingSecret> "
            "with a dot separator."
        )
    key_id = rest[:dot_index]
    signing_secret = rest[dot_index + 1:]
    if not key_id:
        raise ValueError("Malformed Sphyr credential: empty key_id (the part before the dot).")
    if not signing_secret:
        raise ValueError("Malformed Sphyr credential: empty signing_secret (the part after the dot).")
    return key_id, signing_secret


def _load_sphyr_config_file() -> Dict[str, Optional[str]]:
    """Best-effort read of ~/.sphyr/config.json (written by `sphyr login`). Never raises.
    Reads the single `credential` field."""
    try:
        config_path = os.path.join(os.path.expanduser("~"), ".sphyr", "config.json")
        with open(config_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {
            "credential": data.get("credential") if isinstance(data.get("credential"), str) else None,
            "mcp_url": data.get("mcp_url") if isinstance(data.get("mcp_url"), str) else None,
        }
    except Exception:
        return {"credential": None, "mcp_url": None}


def _resolve_credentials(
    credential: Optional[str], mcp_url: Optional[str]
) -> tuple[Optional[str], str]:
    """Resolve credential with precedence: explicit arg > SPHYR_CREDENTIAL env >
    ~/.sphyr/config.json `credential` field. The config file is read only when
    something is still missing.
    Returns (credential, mcp_url) with mcp_url defaulted to the public endpoint."""
    credential = credential or os.environ.get("SPHYR_CREDENTIAL")
    mcp_url = mcp_url or os.environ.get("SPHYR_MCP_URL")
    if not credential or not mcp_url:
        file = _load_sphyr_config_file()
        credential = credential or file.get("credential")
        mcp_url = mcp_url or file.get("mcp_url")
    return credential, (mcp_url or _DEFAULT_MCP_URL)


class SphyrClient:
    def __init__(
        self,
        *,
        credential: Optional[str] = None,
        mcp_url: Optional[str] = None,
        timeout_ms: int = 10_000,
        transport: Optional[SyncTransport] = None,
        on_retry_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.timeout_ms = timeout_ms
        self.on_retry_event = on_retry_event
        self._mcp_url: Optional[str] = mcp_url       # Pitfall 4 fix — needed by instrument() exclusion check
        # Tool drift detection state (in-memory only, no KV writes)
        self._tool_baselines: dict[str, dict[str, Any]] = {}
        self._tool_drift_mode: str = "LOG"
        # Session properties — populated from AuditSessResponse after handshake.
        self._session_balance: Optional[float] = None
        self._agent_id: Optional[str] = None
        self._session_expires_at: Optional[str] = None
        # Reference to legacy client for tool_drift_mode sync after session handshake.
        self._legacy_client: Optional[Any] = None
        if transport is not None:
            # Custom transport contract: enforce timeout using `_timeout_ms` and
            # surface timeout failures as TimeoutError for retry classification.
            self._transport = transport
        else:
            # Resolve credential: explicit arg > SPHYR_CREDENTIAL env > ~/.sphyr/config.json
            # (from `sphyr login`). Throw a clear, actionable error if still missing.
            credential, mcp_url = _resolve_credentials(credential, mcp_url)
            if not credential:
                raise ValueError(
                    "Sphyr credentials missing. Pass credential, set SPHYR_CREDENTIAL, "
                    "or run `npx sphyr login` to create ~/.sphyr/config.json."
                )
            # Parse and validate the credential format before use.
            key_id, signing_secret = _parse_credential(credential)
            self._mcp_url = mcp_url
            legacy_client = AgentGuardClient(api_key=key_id, hmac_secret=signing_secret, mcp_url=mcp_url, timeout=timeout_ms / 1000)
            self._legacy_client = legacy_client
            self._transport = cast(
                SyncTransport,
                lambda request: cast(
                    Dict[str, Any],
                    legacy_client.sphyr_net(
                        url=request["url"],
                        method=request["mthd"],
                        category=request["cat"],
                        body=request.get("body"),
                        headers=request.get("headers"),
                        trace_id=request.get("trace_id"),
                        preflight=bool(request.get("dry_run")),
                    ),
                ),
            )
        self.agent_guard = SimpleNamespace(call=self.call)

    def call(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        wire_request = ContractRequest.model_validate(_to_wire_request(input_data)).model_dump(mode="json", exclude_none=True)
        key = resolve_idempotency_key(
            method=str(wire_request["mthd"]),
            path=str(wire_request["url"]),
            category=str(wire_request["cat"]),
            body=_safe_json_parse(wire_request.get("body")),
            custom_override=input_data.get("idempotency_key") or input_data.get("idempotencyKey"),
        )
        if key is not None:
            wire_request["headers"] = {**wire_request.get("headers", {}), "Idempotency-Key": key}

        result = execute_with_retry(
            operation=lambda *, attempt, timeout_ms: self._transport({**wire_request, "_attempt": attempt, "_timeout_ms": timeout_ms}),
            timeout_ms=self.timeout_ms,
            on_event=self.on_retry_event,
        )
        # Sync _tool_drift_mode from legacy_client after every call.
        # The first call triggers _refresh_session in the legacy client which parses
        # tool_drift_mode from the audit_sess response. Subsequent calls pick up any
        # operator-flipped mode on next session refresh. Defensive getattr chain is
        # robust if legacy_client is mocked or replaced.
        legacy = self._legacy_client
        if legacy is not None:
            legacy_mode = getattr(legacy, "_tool_drift_mode", None)
            if legacy_mode in ("LOG", "BLOCK"):
                self._tool_drift_mode = legacy_mode
            # Sync session properties from legacy audit_sess capture.
            audit_data = getattr(legacy, "_last_audit_sess_response", None)
            if audit_data is not None:
                from sphyr_sdk._session_models import AuditSessResponse  # noqa: PLC0415
                import sys  # noqa: PLC0415
                try:
                    parsed = AuditSessResponse.model_validate(audit_data)
                    self._session_balance = parsed.balance
                    self._agent_id = parsed.agent_id
                    self._session_expires_at = parsed.expires_at
                except Exception as e:
                    print(f"[sphyr-sdk] warn: could not parse audit_sess response: {e}", file=sys.stderr)
        return ContractResponse.model_validate(result).model_dump(mode="json", exclude_none=True)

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
        return self.call(
            {
                "url": url,
                "mthd": method.upper(),
                "cat": category,
                "body": body,
                "headers": headers,
                "trace_id": trace_id,
                "dry_run": preflight,
            }
        )

    @property
    def is_instrumented(self) -> bool:
        """True if any HTTP library is currently patched by Sphyr.

        Queries module-level sentinels in _instrument at call time — never a stale
        instance flag. Returns True if requests, sync httpx, OR async httpx is patched
        (all three sentinels are checked so async-only patch state reads True).
sentinel-query at getter time is the correct long-term approach.
        """
        from sphyr_sdk import _instrument  # noqa: PLC0415
        return (
            _instrument._orig_session_init is not None
            or _instrument._orig_client_init is not None
            or _instrument._orig_async_client_init is not None
        )

    @property
    def session_balance(self) -> Optional[float]:
        """Credit balance snapshot captured at session establishment.

        This is a SNAPSHOT value captured at the time the session was established —
        NOT a live balance query. Use user_bal() for a current balance check. Naming
        the property 'session_balance' (not 'balance') communicates this snapshot
        semantics and prevents accidental polling loops on a stale value.

        Returns None before the first successful session handshake.
        """
        return self._session_balance

    @property
    def agent_id(self) -> Optional[str]:
        """Agent ID from the most recent session handshake.

        Returns None before the first successful session handshake.
        """
        return self._agent_id

    @property
    def session_expires_at(self) -> Optional[str]:
        """ISO-8601 timestamp when the current session expires.

        Returns None before the first successful session handshake.
        """
        return self._session_expires_at

    def instrument(
        self,
        *,
        fail_closed: bool = True,
        client: Any = None,
    ) -> "SphyrClient":
        """Patch requests and httpx globally so all outbound HTTP routes through Sphyr.

        Args:
            fail_closed: If True (default), raise SphyrNetworkError when Sphyr is
                         unreachable so nothing leaves unscreened. Set False to log an
                         UNGUARDED warning and pass through (uptime over enforcement).
            client: Optional duck-typed mock client (must implement .call()) for tests
                    (mock injection for testing).

        Returns self so context-manager pattern works:
            with guard.instrument() as g:
                ...

        Idempotent — calling twice is safe (delegated to module-level sentinels in _instrument).

        Important: Only sessions and clients created *after* instrument() is called
        are intercepted. Pre-existing httpx.Client or requests.Session instances will
        NOT have the Sphyr transport injected. Always call instrument() before
        constructing any HTTP client you want monitored.
        """
        from sphyr_sdk._instrument import (
            _build_exclusion_check,
            _patch_httpx,
            _patch_requests,
        )

        effective_client = client if client is not None else self
        sphyr_host = _extract_sphyr_host(self._mcp_url)
        exclusion_check = _build_exclusion_check(sphyr_host)
        _patch_requests(effective_client, exclusion_check, fail_closed=fail_closed)
        _patch_httpx(effective_client, exclusion_check, fail_closed=fail_closed)
        return self

    def uninstrument(self) -> None:
        """Restore all patched HTTP libraries to their original state.

        Atomic — try/finally in plan 96-03 ensures sentinels clear even on error.
        """
        from sphyr_sdk._instrument import _unpatch_httpx, _unpatch_requests

        _unpatch_requests()
        _unpatch_httpx()

    def __enter__(self) -> "SphyrClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.uninstrument()


class AsyncSphyrClient:
    def __init__(
        self,
        *,
        credential: Optional[str] = None,
        mcp_url: Optional[str] = None,
        timeout_ms: int = 10_000,
        transport: Optional[AsyncTransport] = None,
        on_retry_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.timeout_ms = timeout_ms
        self.on_retry_event = on_retry_event
        self._mcp_url: Optional[str] = mcp_url       # Pitfall 4 fix — needed by instrument() exclusion check
        # Tool drift detection state (in-memory only, no KV writes)
        self._tool_baselines: dict[str, dict[str, Any]] = {}
        self._tool_drift_mode: str = "LOG"
        # Session properties — populated from AuditSessResponse after handshake.
        self._session_balance: Optional[float] = None
        self._agent_id: Optional[str] = None
        self._session_expires_at: Optional[str] = None
        # Reference to legacy client for tool_drift_mode sync after session handshake.
        self._legacy_client: Optional[Any] = None
        if transport is not None:
            # Custom transport contract: enforce timeout using `_timeout_ms` and
            # surface timeout failures as TimeoutError for retry classification.
            self._transport = transport
        else:
            # Resolve credential: explicit arg > SPHYR_CREDENTIAL env > ~/.sphyr/config.json
            # (from `sphyr login`). Throw a clear, actionable error if still missing.
            credential, mcp_url = _resolve_credentials(credential, mcp_url)
            if not credential:
                raise ValueError(
                    "Sphyr credentials missing. Pass credential, set SPHYR_CREDENTIAL, "
                    "or run `npx sphyr login` to create ~/.sphyr/config.json."
                )
            # Parse and validate the credential format before use.
            key_id, signing_secret = _parse_credential(credential)
            self._mcp_url = mcp_url
            legacy_client = AsyncAgentGuardClient(api_key=key_id, hmac_secret=signing_secret, mcp_url=mcp_url, timeout=timeout_ms / 1000)
            self._legacy_client = legacy_client

            async def _legacy_transport(request: Dict[str, Any]) -> Dict[str, Any]:
                return cast(
                    Dict[str, Any],
                    await legacy_client.sphyr_net(
                        url=request["url"],
                        method=request["mthd"],
                        category=request["cat"],
                        body=request.get("body"),
                        headers=request.get("headers"),
                        trace_id=request.get("trace_id"),
                        preflight=bool(request.get("dry_run")),
                    ),
                )

            self._transport = _legacy_transport
        self.agent_guard = SimpleNamespace(call=self.call)

    async def call(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        wire_request = ContractRequest.model_validate(_to_wire_request(input_data)).model_dump(mode="json", exclude_none=True)
        key = resolve_idempotency_key(
            method=str(wire_request["mthd"]),
            path=str(wire_request["url"]),
            category=str(wire_request["cat"]),
            body=_safe_json_parse(wire_request.get("body")),
            custom_override=input_data.get("idempotency_key") or input_data.get("idempotencyKey"),
        )
        if key is not None:
            wire_request["headers"] = {**wire_request.get("headers", {}), "Idempotency-Key": key}
        result = await execute_with_retry_async(
            operation=lambda *, attempt, timeout_ms: self._transport(
                {**wire_request, "_attempt": attempt, "_timeout_ms": timeout_ms}
            ),
            timeout_ms=self.timeout_ms,
            on_event=self.on_retry_event,
        )
        # Sync _tool_drift_mode from legacy_client after every call.
        legacy = self._legacy_client
        if legacy is not None:
            legacy_mode = getattr(legacy, "_tool_drift_mode", None)
            if legacy_mode in ("LOG", "BLOCK"):
                self._tool_drift_mode = legacy_mode
            # Sync session properties from legacy audit_sess capture.
            audit_data = getattr(legacy, "_last_audit_sess_response", None)
            if audit_data is not None:
                from sphyr_sdk._session_models import AuditSessResponse  # noqa: PLC0415
                import sys  # noqa: PLC0415
                try:
                    parsed = AuditSessResponse.model_validate(audit_data)
                    self._session_balance = parsed.balance
                    self._agent_id = parsed.agent_id
                    self._session_expires_at = parsed.expires_at
                except Exception as e:
                    print(f"[sphyr-sdk] warn: could not parse audit_sess response: {e}", file=sys.stderr)
        return ContractResponse.model_validate(result).model_dump(mode="json", exclude_none=True)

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
        return await self.call(
            {
                "url": url,
                "mthd": method.upper(),
                "cat": category,
                "body": body,
                "headers": headers,
                "trace_id": trace_id,
                "dry_run": preflight,
            }
        )

    @property
    def is_instrumented(self) -> bool:
        """True if any HTTP library is currently patched by Sphyr.

        Queries module-level sentinels in _instrument at call time — never a stale
        instance flag. Returns True if requests, sync httpx, OR async httpx is patched
        (all three sentinels are checked so async-only patch state reads True).
sentinel-query at getter time is the correct long-term approach.
        """
        from sphyr_sdk import _instrument  # noqa: PLC0415
        return (
            _instrument._orig_session_init is not None
            or _instrument._orig_client_init is not None
            or _instrument._orig_async_client_init is not None
        )

    @property
    def session_balance(self) -> Optional[float]:
        """Credit balance snapshot captured at session establishment.

        This is a SNAPSHOT value captured at the time the session was established —
        NOT a live balance query. Use user_bal() for a current balance check. Naming
        the property 'session_balance' (not 'balance') communicates this snapshot
        semantics and prevents accidental polling loops on a stale value.

        Returns None before the first successful session handshake.
        """
        return self._session_balance

    @property
    def agent_id(self) -> Optional[str]:
        """Agent ID from the most recent session handshake.

        Returns None before the first successful session handshake.
        """
        return self._agent_id

    @property
    def session_expires_at(self) -> Optional[str]:
        """ISO-8601 timestamp when the current session expires.

        Returns None before the first successful session handshake.
        """
        return self._session_expires_at

    def instrument(
        self,
        *,
        fail_closed: bool = True,
        client: Any = None,
    ) -> "AsyncSphyrClient":
        """Patch requests and httpx globally so all outbound HTTP routes through Sphyr.

        SYNCHRONOUS — only the async transport's handle_async_request is async;
        patching __init__ is always synchronous.

        Returns self for context-manager use. Idempotent via _instrument sentinels.
        """
        from sphyr_sdk._instrument import (
            _build_exclusion_check,
            _patch_httpx,
            _patch_requests,
        )

        effective_client = client if client is not None else self
        sphyr_host = _extract_sphyr_host(self._mcp_url)
        exclusion_check = _build_exclusion_check(sphyr_host)
        _patch_requests(effective_client, exclusion_check, fail_closed=fail_closed)
        _patch_httpx(effective_client, exclusion_check, fail_closed=fail_closed)
        return self

    def uninstrument(self) -> None:
        """Restore all patched HTTP libraries to their original state. SYNCHRONOUS."""
        from sphyr_sdk._instrument import _unpatch_httpx, _unpatch_requests

        _unpatch_requests()
        _unpatch_httpx()

    async def aclose(self) -> None:
        """
        Release the underlying pinned HTTP/2 connection's sockets. Idempotent, and a
        no-op under a custom transport (no legacy client). Call this (or use the client
        as an ``async with`` context manager) when done, so short-lived processes exit
        promptly instead of waiting on the connection's keep-alive timeout.
        """
        legacy = self._legacy_client
        if legacy is not None and hasattr(legacy, "aclose"):
            await legacy.aclose()

    async def __aenter__(self) -> "AsyncSphyrClient":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.uninstrument()
        await self.aclose()

    def __enter__(self) -> "AsyncSphyrClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.uninstrument()
