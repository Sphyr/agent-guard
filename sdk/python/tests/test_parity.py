from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, TypedDict
import time

from sphyr_sdk.retry_policy import execute_with_retry, execute_with_retry_async
from sphyr_sdk.errors import SphyrError, SphyrRateLimitError


class RequestShape(TypedDict, total=False):
    mthd: str
    cat: str
    dry_run: bool


class ResponseShape(TypedDict, total=False):
    status: int
    ok: bool
    outcome: str
    remediation: Dict[str, Any]


class ExpectedShape(TypedDict):
    classification: str
    should_retry: bool
    retry_after_ms: int | None
    dry_run: bool
    write_path: bool


class FixtureCase(TypedDict):
    id: str
    request: RequestShape
    response: ResponseShape
    expected: ExpectedShape


def _load_cases() -> list[FixtureCase]:
    fixture_path = Path(__file__).resolve().parents[3] / "sdk" / "ts" / "tests" / "fixtures" / "sphyr_parity_fixtures.json"
    with fixture_path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    return payload["cases"]


def _classify_outcome(outcome: str) -> str:
    if outcome == "ALLOWED":
        return "allow"
    if outcome == "BLOCKED":
        return "block"
    if outcome in ("DRY_RUN_BLOCKED", "PREFLIGHT_OK"):
        return "dry_run"
    if outcome == "RATE_LIMITED":
        return "retryable_error"
    return "non_retryable_error"


def _should_retry(case_data: FixtureCase) -> bool:
    status = case_data["response"]["status"]
    outcome = case_data["response"]["outcome"]
    if status >= 500:
        return True
    if outcome == "RATE_LIMITED":
        return True
    return False


def _is_write_path(method: str, category: str) -> bool:
    if method not in {"POST", "DELETE", "PATCH", "PUT"}:
        return False
    return any(token in category for token in ("write path", "grant", "revoke", "create", "topup"))


def test_shared_fixture_validates_parity_behavior() -> None:
    for test_case in _load_cases():
        expected = test_case["expected"]
        remediation = test_case["response"].get("remediation", {})
        parameters = remediation.get("parameters", {})

        assert _classify_outcome(test_case["response"]["outcome"]) == expected["classification"]
        assert _should_retry(test_case) is expected["should_retry"]
        assert parameters.get("retry_after_ms") == expected["retry_after_ms"]
        assert bool(test_case["request"].get("dry_run", False)) is expected["dry_run"]
        assert _is_write_path(test_case["request"]["mthd"], test_case["request"]["cat"]) is expected["write_path"]


def test_sync_retry_relies_on_transport_timeout_classification() -> None:
    attempts = 0

    def operation(*, attempt: int, timeout_ms: int) -> Dict[str, Any]:
        nonlocal attempts
        attempts += 1
        timeout_error = TimeoutError(f"timed out after {timeout_ms}ms")
        raise timeout_error

    try:
        execute_with_retry(operation=operation, timeout_ms=5, max_attempts=2)
    except TimeoutError:
        pass
    else:
        raise AssertionError("Expected TimeoutError")

    assert attempts == 2


def test_sync_retry_does_not_force_cancel_non_cooperative_transport() -> None:
    def operation(*, attempt: int, timeout_ms: int) -> Dict[str, Any]:
        time.sleep(0.02)
        return {"ok": True}

    started = time.monotonic()
    result = execute_with_retry(
        operation=operation,
        timeout_ms=1,
        max_attempts=1,
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    assert result["ok"] is True
    assert elapsed_ms >= 20


def test_async_retry_enforces_sdk_guardrail_timeout() -> None:
    async def operation(*, attempt: int, timeout_ms: int) -> Dict[str, Any]:
        await asyncio.sleep(0.02)
        return {"ok": True}

    async def run_case() -> None:
        try:
            await execute_with_retry_async(
                operation=operation,
                timeout_ms=1,
                max_attempts=1,
            )
        except TimeoutError:
            return
        raise AssertionError("Expected TimeoutError")

    asyncio.run(run_case())


def test_retry_clamps_negative_retry_after_ms() -> None:
    sleeps: list[int] = []

    def operation(*, attempt: int, timeout_ms: int) -> Dict[str, Any]:
        if attempt == 1:
            raise SphyrRateLimitError(
                "rate limited",
                code="RATE_LIMITED",
                retryable=True,
                request_id="",
                docs_url="https://sphyr.io/docs/errors/RATE_LIMITED",
                retry_after_ms=-10,
                remediation={"action": "BACKOFF", "description": "wait", "parameters": {"retry_after_ms": -10}},
            )
        return {"ok": True}

    result = execute_with_retry(
        operation=operation,
        timeout_ms=10,
        max_attempts=2,
        sleep_fn=lambda ms: sleeps.append(ms),
    )
    assert result["ok"] is True
    assert sleeps == [0]


def test_classify_error_returns_none_for_non_retryable_sphyr_error() -> None:
    """Non-retryable SphyrError must NOT trigger retry."""
    sleeps: list[int] = []
    call_count = {"n": 0}

    def operation(*, attempt: int, timeout_ms: int) -> Dict[str, Any]:
        call_count["n"] += 1
        from sphyr_sdk.errors import SphyrAuthError
        raise SphyrAuthError(
            "invalid session",
            code="SESS_INVALID",
            retryable=False,
            request_id="",
            docs_url="",
        )

    try:
        execute_with_retry(
            operation=operation,
            timeout_ms=10,
            max_attempts=3,
            sleep_fn=lambda ms: sleeps.append(ms),
        )
        raise AssertionError("expected SphyrAuthError to propagate")
    except SphyrError as e:
        assert e.code == "SESS_INVALID"
        assert e.retryable is False

    assert call_count["n"] == 1
    assert sleeps == []


def test_sphyr_error_class_identity_across_modules() -> None:
    """SphyrError from sphyr_sdk.agent_guard_utils must be the same class object as
    sphyr_sdk.errors.SphyrError — the cross-module re-export must be identity,
    not a separate class definition.
    """
    from sphyr_sdk.agent_guard_utils import SphyrError as SphyrErrorFromUtils
    from sphyr_sdk.errors import SphyrError as SphyrErrorCanonical

    assert SphyrErrorFromUtils is SphyrErrorCanonical, (
        "SphyrError class identity drift — agent_guard_utils.py must import "
        "from sphyr_sdk.errors, not redefine the class"
    )

    err = SphyrErrorFromUtils("test", code="SESS_INVALID", retryable=False)
    assert isinstance(err, SphyrErrorCanonical)


def test_contract_request_cat_defaults_to_api_call() -> None:
    """DOCS-01: omitting cat must default to 'api-call', not raise ValidationError."""
    from sphyr_sdk.generated_models import ContractRequest
    req = ContractRequest(url="https://api.example.com", mthd="POST")
    assert req.cat == "api-call"


def test_contract_request_empty_cat_is_rejected() -> None:
    """DOCS-01: empty string cat must be rejected (min_length=1)."""
    import pytest
    from pydantic import ValidationError
    from sphyr_sdk.generated_models import ContractRequest
    with pytest.raises(ValidationError):
        ContractRequest(url="https://api.example.com", mthd="POST", cat="")


def test_resolve_delay_ms_bool_is_not_treated_as_int() -> None:
    """bool is a subclass of int in Python; True/False must NOT be treated as
    numeric retry_after_ms values — they should fall through to jitter delay."""
    from sphyr_sdk.retry_policy import _resolve_delay_ms

    # True would be 1 ms if the bool guard is absent — that is wrong.
    delay_true = _resolve_delay_ms(1, True)
    delay_false = _resolve_delay_ms(1, False)

    # With the guard, booleans fall through to _calculate_jitter_delay(attempt=1).
    # The jitter result is in range [100, 200] ms for attempt 1 (base 200 ms * [0.5, 1.0]).
    assert delay_true >= 100
    assert delay_false >= 100
