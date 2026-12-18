from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import random
import time
from typing import TypeVar

import httpx
from prometheus_client import Counter, Gauge


T = TypeVar("T")
RETRYABLE_STATUSES = {429, 502, 503, 504}
DEPENDENCY_CALLS = Counter(
    "oa_dependency_calls_total", "Downstream dependency call outcomes", ["dependency", "result"]
)
CIRCUIT_OPEN = Gauge(
    "oa_dependency_circuit_open", "Whether a downstream circuit is open", ["dependency"]
)


class CircuitOpenError(RuntimeError):
    pass


class CircuitBreaker:
    def __init__(self, dependency: str, failure_threshold: int, recovery_seconds: float) -> None:
        self.dependency = dependency
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self.failures = 0
        self.open_until = 0.0
        CIRCUIT_OPEN.labels(dependency=dependency).set(0)

    def before_call(self) -> None:
        if self.open_until <= time.monotonic():
            if self.open_until:
                self.open_until = 0.0
                self.failures = 0
                CIRCUIT_OPEN.labels(dependency=self.dependency).set(0)
            return
        DEPENDENCY_CALLS.labels(dependency=self.dependency, result="circuit_open").inc()
        raise CircuitOpenError(f"{self.dependency} circuit is open")

    def success(self) -> None:
        self.failures = 0
        self.open_until = 0.0
        CIRCUIT_OPEN.labels(dependency=self.dependency).set(0)

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.open_until = time.monotonic() + self.recovery_seconds
            CIRCUIT_OPEN.labels(dependency=self.dependency).set(1)


async def resilient_call(
    dependency: str,
    operation: Callable[[], Awaitable[T]],
    *,
    breaker: CircuitBreaker,
    attempts: int,
    retry_base_seconds: float,
) -> T:
    breaker.before_call()
    last_transport_error: httpx.TransportError | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = await operation()
            retry_status = (
                result.status_code
                if isinstance(result, httpx.Response) and result.status_code in RETRYABLE_STATUSES
                else None
            )
            if retry_status is None:
                breaker.success()
                DEPENDENCY_CALLS.labels(dependency=dependency, result="success").inc()
                return result
            breaker.failure()
            DEPENDENCY_CALLS.labels(dependency=dependency, result=str(retry_status)).inc()
            if attempt == attempts:
                return result
        except httpx.TransportError as exc:
            last_transport_error = exc
            breaker.failure()
            DEPENDENCY_CALLS.labels(dependency=dependency, result="transport_error").inc()
            if attempt == attempts:
                raise
        delay = retry_base_seconds * (2 ** (attempt - 1))
        await asyncio.sleep(delay * random.uniform(0.5, 1.5))
    if last_transport_error is not None:
        raise last_transport_error
    raise RuntimeError("resilient call exhausted without a result")
