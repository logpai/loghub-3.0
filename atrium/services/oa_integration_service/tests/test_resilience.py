import asyncio

import httpx

from oa_integration_service.resilience import (
    CircuitBreaker,
    CircuitOpenError,
    resilient_call,
)


def test_retryable_status_is_retried_and_closes_the_circuit() -> None:
    responses = [httpx.Response(503), httpx.Response(200)]
    calls = 0

    async def operation() -> httpx.Response:
        nonlocal calls
        calls += 1
        return responses.pop(0)

    breaker = CircuitBreaker("test-retry", failure_threshold=5, recovery_seconds=30)
    result = asyncio.run(
        resilient_call(
            "test-retry",
            operation,
            breaker=breaker,
            attempts=3,
            retry_base_seconds=0,
        )
    )

    assert result.status_code == 200
    assert calls == 2
    assert breaker.failures == 0


def test_transport_failures_open_circuit_and_fail_fast() -> None:
    calls = 0

    async def operation() -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("unavailable")

    breaker = CircuitBreaker("test-circuit", failure_threshold=2, recovery_seconds=30)
    for _ in range(2):
        try:
            asyncio.run(
                resilient_call(
                    "test-circuit",
                    operation,
                    breaker=breaker,
                    attempts=1,
                    retry_base_seconds=0,
                )
            )
        except httpx.ConnectError:
            pass
        else:
            raise AssertionError("transport failure must be propagated")

    try:
        asyncio.run(
            resilient_call(
                "test-circuit",
                operation,
                breaker=breaker,
                attempts=1,
                retry_base_seconds=0,
            )
        )
    except CircuitOpenError:
        pass
    else:
        raise AssertionError("open circuit must fail fast")
    assert calls == 2
