from __future__ import annotations

import asyncio
import random
import time
from typing import Any, Awaitable, Callable, Dict, Optional, TypedDict

from sphyr_sdk.errors import SphyrError, SphyrRateLimitError

MAX_RETRY_ATTEMPTS = 3
MAX_RETRY_ELAPSED_SECONDS = 30.0
DEFAULT_TIMEOUT_MS = 10_000
DEFAULT_BASE_DELAY_MS = 200
DEFAULT_MAX_DELAY_MS = 2_000

# @security: client-side cap on server-supplied retry_after_ms.
# A hostile gateway returning retry_after_ms > 60s would otherwise stall the
# client indefinitely, amplifying gateway DoS into agent-side hangs.
MAX_RETRY_AFTER_MS = 60_000  # 60 seconds


class RetryTelemetryEvent(TypedDict):
    attempt: int
    elapsed_ms: int
    reason: str
    timeout_ms: int


def _classify_error(error: Exception) -> Optional[Dict[str, Any]]:
    # 1. Network-level timeouts (pre-SphyrError, transport-emitted)
    if isinstance(error, TimeoutError):
        return {"reason": "timeout", "retry_after_ms": None}

    # 2. SphyrError — trust the retryable flag from the server JSON envelope
    if isinstance(error, SphyrError):
        if not error.retryable:
            return None
        reason = "rate_limit" if isinstance(error, SphyrRateLimitError) else "transient"
        retry_after_ms = (
            error.retry_after_ms
            if isinstance(error, SphyrRateLimitError)
            else None
        )
        return {"reason": reason, "retry_after_ms": retry_after_ms}

    # 3. Anything else — don't retry
    return None


def _calculate_jitter_delay(attempt: int) -> int:
    exponential_ms = min(DEFAULT_BASE_DELAY_MS * (2 ** (attempt - 1)), DEFAULT_MAX_DELAY_MS)
    jitter_multiplier = 0.5 + random.random() * 0.5
    return int(round(exponential_ms * jitter_multiplier))


def _resolve_delay_ms(attempt: int, retry_after_ms: Any) -> int:
    # @security: cap server-supplied retry_after_ms at MAX_RETRY_AFTER_MS.
    # bool guard prevents True/False being treated as 1/0.
    if isinstance(retry_after_ms, int) and not isinstance(retry_after_ms, bool):
        return max(0, min(retry_after_ms, MAX_RETRY_AFTER_MS))
    return _calculate_jitter_delay(attempt)


def execute_with_retry(
    *,
    operation: Callable[..., Any],
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    max_attempts: int = MAX_RETRY_ATTEMPTS,
    max_elapsed_seconds: float = MAX_RETRY_ELAPSED_SECONDS,
    sleep_fn: Optional[Callable[[int], None]] = None,
    on_event: Optional[Callable[[RetryTelemetryEvent], None]] = None,
) -> Any:
    """
    Execute sync retry policy.

    Transport implementations own hard timeout enforcement in sync mode. This
    function passes timeout_ms metadata through to operation() and classifies
    raised timeout errors for retry decisions.

    Contract: if the retry budget is exhausted on a retryable error, that error
    is re-raised unchanged — its retryable=True flag is NOT cleared. Callers
    MUST treat any exception raised by this function as terminal and MUST NOT
    re-retry based on the retryable flag without introducing their own backoff.
    """
    started_at = time.monotonic()
    last_error: Optional[Exception] = None
    sleep = sleep_fn or (lambda ms: time.sleep(ms / 1000))

    for attempt in range(1, max_attempts + 1):
        try:
            return operation(attempt=attempt, timeout_ms=timeout_ms)
        except Exception as error:
            last_error = error
            classified = _classify_error(error)
            if classified is None:
                raise

            retry_after_ms = classified.get("retry_after_ms")
            delay_ms = _resolve_delay_ms(attempt, retry_after_ms)
            elapsed_ms = int((time.monotonic() - started_at) * 1000)
            on_event and on_event(
                {
                    "attempt": attempt,
                    "elapsed_ms": elapsed_ms,
                    "reason": str(classified["reason"]),
                    "timeout_ms": timeout_ms,
                }
            )
            if attempt >= max_attempts or (elapsed_ms + delay_ms) > int(max_elapsed_seconds * 1000):
                raise
            sleep(delay_ms)
    raise last_error if last_error is not None else RuntimeError("retry_exhausted")


async def execute_with_retry_async(
    *,
    operation: Callable[..., Awaitable[Any]],
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    max_attempts: int = MAX_RETRY_ATTEMPTS,
    max_elapsed_seconds: float = MAX_RETRY_ELAPSED_SECONDS,
    sleep_fn: Optional[Callable[[int], Awaitable[None]]] = None,
    on_event: Optional[Callable[[RetryTelemetryEvent], None]] = None,
) -> Any:
    """
    Execute async retry policy.

    Async mode applies an SDK guardrail timeout via asyncio.wait_for while still
    passing timeout_ms metadata to transport operations.

    Contract: if the retry budget is exhausted on a retryable error, that error
    is re-raised unchanged — its retryable=True flag is NOT cleared. Callers
    MUST treat any exception raised by this function as terminal and MUST NOT
    re-retry based on the retryable flag without introducing their own backoff.
    """
    started_at = time.monotonic()
    last_error: Optional[Exception] = None

    async def _default_sleep(milliseconds: int) -> None:
        await asyncio.sleep(milliseconds / 1000)

    sleep = sleep_fn or _default_sleep

    for attempt in range(1, max_attempts + 1):
        try:
            try:
                return await asyncio.wait_for(
                    operation(attempt=attempt, timeout_ms=timeout_ms),
                    timeout=timeout_ms / 1000,
                )
            except asyncio.TimeoutError as timeout_error:
                raise TimeoutError(f"Retry attempt {attempt} timed out after {timeout_ms}ms") from timeout_error
        except Exception as error:
            last_error = error
            classified = _classify_error(error)
            if classified is None:
                raise

            retry_after_ms = classified.get("retry_after_ms")
            delay_ms = _resolve_delay_ms(attempt, retry_after_ms)
            elapsed_ms = int((time.monotonic() - started_at) * 1000)
            on_event and on_event(
                {
                    "attempt": attempt,
                    "elapsed_ms": elapsed_ms,
                    "reason": str(classified["reason"]),
                    "timeout_ms": timeout_ms,
                }
            )
            if attempt >= max_attempts or (elapsed_ms + delay_ms) > int(max_elapsed_seconds * 1000):
                raise
            await sleep(delay_ms)
    raise last_error if last_error is not None else RuntimeError("retry_exhausted")
