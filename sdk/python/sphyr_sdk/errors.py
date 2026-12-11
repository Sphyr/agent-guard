# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sphyr Agent Guard Contributors

"""
sdk/python/errors.py — Canonical Python SphyrError class hierarchy.

Single source of truth for all Sphyr SDK errors. Both `agent_guard_utils.py`
and `sdk/python/client.py` import from this module so `isinstance` checks
work correctly across the package boundary across the package boundary.

Mirrors the TypeScript hierarchy in sdk/ts/errors.ts; field naming is
snake_case.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

# ─── Action codes ─────────────────────────────────────────────────────

# Mirror of the TS ActionCode union — duplicated here so the SDK does not
# couple to the server source tree at runtime. Server is the source of truth.
ACTION_CODES = frozenset({
    "REAUTHENTICATE", "RESIGN", "CLEAN_BODY", "BACKOFF", "TOPUP",
    "RETRY_WITH_URL", "FIX_URL", "FIX_HEADERS", "ABORT", "ABORT_TASK",
})

# Default degraded-mode whitelist (matches sphyr_sdk/agent_guard_utils.py)
DEGRADED_WHITELIST: frozenset[str] = frozenset(["api.openai.com", "api.anthropic.com"])

# ─── DenialProof dataclasses ──────────────────────

@dataclass(frozen=True)
class DenialProofPayload:
    """Payload signed by the gateway when blocking a post-session request.

    Field order matches the canonical SORTED_KEYS used for Ed25519 signing
    (alphabetical: block_reason, kid, request_id, session_id, timestamp).

    ``session_id`` is a salted reference to the gateway session (64 hex chars),
    not the session token. Receipts issued before 2026-12-09 carry the raw token
    there; both verify with the same 5-key canonical form.
    """
    block_reason: str
    kid: str
    request_id: str
    session_id: str
    timestamp: int


@dataclass(frozen=True)
class DenialProof:
    """Ed25519-signed proof attached to post-session block responses.

    `sig` is base64url-encoded (86 chars). Verify with the public key from
    GET /.well-known/sphyr-signing-key.json or POST /v1/verify-denial.

    Phase 134: self-contained denial receipt. public_key and key_url are optional
    for backward compatibility older receipts that don't have them.
    """
    payload: DenialProofPayload
    sig: str
    public_key: Optional[str] = None
    key_url: Optional[str] = None


# ─── Base exception ───────────────────────────────────────────────────────

class SphyrError(Exception):
    """Base exception for Sphyr SDK errors.

    Fields mirror the TS hierarchy with snake_case naming.
    All callers MUST use keyword arguments — positional `code` is no longer
    supported (was the legacy 2-arg signature in agent_guard_utils.py).
    """

    def __init__(
        self,
        message: str,
        *,
        code: str,
        retryable: bool,
        request_id: str = "",
        docs_url: str = "",
        remediation_action: Optional[str] = None,
        remediation: Optional[Dict[str, Any]] = None,
        denial_proof: Optional[DenialProof] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.request_id = request_id
        self.docs_url = docs_url
        self.remediation_action = remediation_action
        self.remediation = remediation
        self.denial_proof = denial_proof

# ─── Subclasses ─────────────────────────────────────────────────

class SphyrAuthError(SphyrError):
    """SESS_INVALID, SESS_IP_MISMATCH, AUTH_FAILED, KEY_PAUSED, LINEAGE_CROSS_USER — reauthenticate."""
    pass

class SphyrRateLimitError(SphyrError):
    """RATE_LIMITED, HOURLY_BUDGET_EXCEEDED, GLOBAL_PAUSE — backoff and retry."""
    def __init__(
        self,
        message: str,
        *,
        code: str,
        retryable: bool,
        request_id: str = "",
        docs_url: str = "",
        remediation_action: Optional[str] = None,
        remediation: Optional[Dict[str, Any]] = None,
        denial_proof: Optional[DenialProof] = None,
        retry_after_ms: Optional[int] = None,
    ) -> None:
        super().__init__(
            message,
            code=code, retryable=retryable, request_id=request_id, docs_url=docs_url,
            remediation_action=remediation_action, remediation=remediation,
            denial_proof=denial_proof,
        )
        self.retry_after_ms = retry_after_ms

class SphyrSecurityError(SphyrError):
    """SSRF_BLOCKED, DOMAIN_BANNED, DESTINATION_NOT_ALLOWED, ENTROPY_BLOCKED, REGISTERED_SECRET_BLOCKED, TOOL_NOT_ALLOWED, HONEYTOKEN, INBOUND_SAFETY_BLOCKED, REDIRECT_BLOCKED — abort."""
    pass

class SphyrDriftError(SphyrSecurityError):
    """TOOL_SCHEMA_DRIFT — MCP server tool schema changed since session baseline.

    Raised in BLOCK mode only. In LOG mode, drift is non-blocking.
    retryable: False — schema drift requires operator investigation.
    """
    pass

class SphyrNetworkError(SphyrError):
    """FETCH_ERROR, DNS_FAILED, DB_OVERLOAD, SESSION_CREATE_FAILED, FAIL_SAFE_EXHAUSTED, GATEWAY_UNREACHABLE — retry/degrade."""
    pass

class SphyrBillingError(SphyrError):
    """INSUFFICIENT_CREDITS, KEY_BUDGET_EXCEEDED — top up credits."""
    pass

class SphyrConfigError(SphyrError):
    """SIG_INVALID, SIG_EXPIRED, SIG_PROCESSING_ERROR, CONFIG_MISSING, CONFIG_ERROR — fix configuration."""
    pass

class SphyrRequestError(SphyrError):
    """INVALID_URL, HTTPS_REQUIRED, PORT_NOT_ALLOWED, SKILL_ON_ROOT_KEY, HEADER_COLLISION, HEADER_INVALID, IDEMPOTENCY_CONFLICT — fix the request."""
    pass

# ─── DegradedModeError ────────────────────────────────────────────────

class DegradedModeError(SphyrNetworkError):
    """Raised when Sphyr is unreachable and the target hostname is not whitelisted.

    extends SphyrNetworkError so coarse callers use `except SphyrNetworkError`
    while specific handlers use `except DegradedModeError`.
    """
    def __init__(
        self,
        hostname: str,
        whitelist: frozenset[str] = DEGRADED_WHITELIST,
    ) -> None:
        permitted = ", ".join(sorted(whitelist))
        super().__init__(
            f"DEGRADED MODE: Sphyr unreachable and '{hostname}' is not whitelisted. "
            f"Permitted: {permitted}",
            code="GATEWAY_UNREACHABLE",
            retryable=False,
            request_id="",
            docs_url="https://sphyr.io/docs/errors/GATEWAY_UNREACHABLE",
        )
        self.hostname = hostname

# ─── Error code → subclass mapping ────────

CODE_TO_SUBCLASS: Dict[str, type] = {
    # SphyrAuthError
    "SESS_INVALID": SphyrAuthError,
    "SESS_IP_MISMATCH": SphyrAuthError,
    "AUTH_FAILED": SphyrAuthError,
    "KEY_PAUSED": SphyrAuthError,
    "LINEAGE_CROSS_USER": SphyrAuthError,
    # SphyrRateLimitError
    "RATE_LIMITED": SphyrRateLimitError,
    "HOURLY_BUDGET_EXCEEDED": SphyrRateLimitError,
    "GLOBAL_PAUSE": SphyrRateLimitError,
    # SphyrSecurityError
    "SSRF_BLOCKED": SphyrSecurityError,
    "DOMAIN_BANNED": SphyrSecurityError,
    "DESTINATION_NOT_ALLOWED": SphyrSecurityError,
    "ENTROPY_BLOCKED": SphyrSecurityError,
    "REGISTERED_SECRET_BLOCKED": SphyrSecurityError,
    "TOOL_NOT_ALLOWED": SphyrSecurityError,
    "HONEYTOKEN": SphyrSecurityError,
    "INBOUND_SAFETY_BLOCKED": SphyrSecurityError,
    "REDIRECT_BLOCKED": SphyrSecurityError,
    # SphyrDriftError
    "TOOL_SCHEMA_DRIFT": SphyrDriftError,
    # SphyrNetworkError
    "FETCH_ERROR": SphyrNetworkError,
    "DNS_FAILED": SphyrNetworkError,
    "DB_OVERLOAD": SphyrNetworkError,
    "SESSION_CREATE_FAILED": SphyrNetworkError,
    "FAIL_SAFE_EXHAUSTED": SphyrNetworkError,
    "GATEWAY_UNREACHABLE": SphyrNetworkError,
    "PROXY_NOT_READY": SphyrNetworkError,
    "MCP_HTTP_ERROR": SphyrNetworkError,
    # SphyrBillingError
    "INSUFFICIENT_CREDITS": SphyrBillingError,
    "KEY_BUDGET_EXCEEDED": SphyrBillingError,
    # SphyrConfigError
    "SIG_INVALID": SphyrConfigError,
    "SIG_EXPIRED": SphyrConfigError,
    "SIG_PROCESSING_ERROR": SphyrConfigError,
    "CONFIG_MISSING": SphyrConfigError,
    "CONFIG_ERROR": SphyrConfigError,
    # SphyrRequestError
    "INVALID_URL": SphyrRequestError,
    "HTTPS_REQUIRED": SphyrRequestError,
    "PORT_NOT_ALLOWED": SphyrRequestError,
    "SKILL_ON_ROOT_KEY": SphyrRequestError,
    "HEADER_COLLISION": SphyrRequestError,
    "HEADER_INVALID": SphyrRequestError,
    "IDEMPOTENCY_CONFLICT": SphyrRequestError,
}

# ─── make_sphyr_error() factory ──────────────────────────────────────────────

def make_sphyr_error(data: Dict[str, Any]) -> SphyrError:
    """Construct the correct typed SphyrError subclass from a server JSON envelope.

    Args:
        data: Dict with keys `error` (str), `code` (str), and optional
              `retryable`, `request_id`, `docs_url`, `remediation`.

    Returns:
        Instance of the most specific subclass matching `code`, falling back
        to base SphyrError for unknown codes.
    """
    code = data.get("code", "UNKNOWN")
    message = data.get("error", "")
    retryable = bool(data.get("retryable", False))
    request_id = str(data.get("request_id", ""))
    docs_url = str(data.get("docs_url") or f"https://sphyr.io/docs/errors/{code}")
    remediation = data.get("remediation") if isinstance(data.get("remediation"), dict) else None
    remediation_action = remediation.get("action") if remediation else None
    retry_after_ms = None
    if remediation and isinstance(remediation.get("parameters"), dict):
        candidate = remediation["parameters"].get("retry_after_ms")
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            retry_after_ms = candidate

    # Defensive denial_proof parsing.
    # Server contract guarantees shape; malformed inputs (e.g. proxy injection)
    # must not raise — treat as None.
    denial_proof: Optional[DenialProof] = None
    dp = data.get("denial_proof")
    if isinstance(dp, dict):
        payload_raw = dp.get("payload")
        sig_raw = dp.get("sig")
        if (
            isinstance(payload_raw, dict)
            and isinstance(sig_raw, str)
            and isinstance(payload_raw.get("block_reason"), str)
            and isinstance(payload_raw.get("kid"), str)
            and isinstance(payload_raw.get("request_id"), str)
            and isinstance(payload_raw.get("session_id"), str)
            and isinstance(payload_raw.get("timestamp"), int)
            and not isinstance(payload_raw.get("timestamp"), bool)
        ):
            denial_proof = DenialProof(
                payload=DenialProofPayload(
                    block_reason=payload_raw["block_reason"],
                    kid=payload_raw["kid"],
                    request_id=payload_raw["request_id"],
                    session_id=payload_raw["session_id"],
                    timestamp=payload_raw["timestamp"],
                ),
                sig=sig_raw,
                public_key=dp.get("public_key") if isinstance(dp.get("public_key"), str) else None,
                key_url=dp.get("key_url") if isinstance(dp.get("key_url"), str) else None,
            )

    cls = CODE_TO_SUBCLASS.get(code, SphyrError)

    # SphyrRateLimitError takes the extra retry_after_ms kwarg; others don't.
    if cls is SphyrRateLimitError:
        return SphyrRateLimitError(
            message,
            code=code, retryable=retryable, request_id=request_id, docs_url=docs_url,
            remediation_action=remediation_action, remediation=remediation,
            denial_proof=denial_proof,
            retry_after_ms=retry_after_ms,
        )
    return cls(
        message,
        code=code, retryable=retryable, request_id=request_id, docs_url=docs_url,
        remediation_action=remediation_action, remediation=remediation,
        denial_proof=denial_proof,
    )

# ─── __all__ public surface ──────────────────────────────────────────────────

__all__ = [
    "DenialProof",
    "DenialProofPayload",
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
    "ACTION_CODES",
    "DEGRADED_WHITELIST",
]
