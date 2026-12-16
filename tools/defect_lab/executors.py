"""First-party executor registry for the Defect Scenario Lab.

Executors are the only code allowed to act on a defect scenario's behalf.
Manifests carry declarations (fixtures, triggers, expectations) and can never
carry commands, SQL, URLs, or code. An executor receives a scenario-scoped
state directory that already exists and is empty, must not write outside it,
and returns bounded observables plus short notes; the runner redacts, quotas,
and persists everything else.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import hashlib
import json
import time


class ExecutorFailure(RuntimeError):
    """Raised when an executor cannot complete its declared operation."""


@dataclass(frozen=True)
class ExecutionContext:
    scenario_id: str
    channel: str
    fixture: Mapping[str, Any]
    trigger: Mapping[str, Any]
    state_dir: Path
    deadline_epoch: float
    max_output_bytes: int
    allowed_hosts: frozenset[str]
    runtime: Mapping[str, str] = field(default_factory=dict)

    def check_deadline(self) -> None:
        if time.time() > self.deadline_epoch:
            raise ExecutorFailure("executor exceeded its wall-clock deadline")

    def state_path(self, name: str) -> Path:
        return self.state_dir / name


@dataclass(frozen=True)
class ExecutionResult:
    observables: dict[str, str]
    notes: tuple[str, ...] = ()
    scenario_state_removed: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "observables",
            {str(key): str(value) for key, value in self.observables.items()},
        )
        object.__setattr__(self, "notes", tuple(str(note) for note in self.notes))


@dataclass(frozen=True)
class ExecutorSpec:
    id: str
    operations: tuple[str, ...]
    entry: Callable[[ExecutionContext], ExecutionResult]
    test_only: bool = False


REGISTRY: dict[str, ExecutorSpec] = {}


def register(
    executor_id: str, operations: tuple[str, ...], *, test_only: bool = False
) -> Callable[[Callable[[ExecutionContext], ExecutionResult]], Callable[[ExecutionContext], ExecutionResult]]:
    def decorator(
        entry: Callable[[ExecutionContext], ExecutionResult]
    ) -> Callable[[ExecutionContext], ExecutionResult]:
        if executor_id in REGISTRY:
            raise ValueError(f"executor already registered: {executor_id}")
        REGISTRY[executor_id] = ExecutorSpec(
            id=executor_id, operations=tuple(operations), entry=entry, test_only=test_only
        )
        return entry

    return decorator


@register("demo_synthetic_marker_v1", operations=("expose_marker",))
def demo_synthetic_marker(context: ExecutionContext) -> ExecutionResult:
    """Synthetic demonstration executor: no upstream component is touched.

    The `current` channel simulates the vulnerable behavior by exposing a
    synthetic marker to an unauthenticated synthetic caller; the
    `referenceFixed` channel simulates the corrected control rejecting the
    same request. Both sides are deterministic so the differential comparison
    is reproducible byte for byte.
    """
    context.check_deadline()
    if context.trigger.get("operation") != "expose_marker":
        raise ExecutorFailure("demo executor only supports the expose_marker operation")
    data = context.fixture.get("data") or {}
    marker = str(data.get("marker", ""))
    if not marker:
        raise ExecutorFailure("fixture.data.marker is required")
    if context.channel not in {"current", "referenceFixed"}:
        raise ExecutorFailure(f"unsupported channel: {context.channel}")

    count = 1
    log_path = context.state_path("invocations.jsonl")
    if log_path.exists():
        previous = log_path.read_text(encoding="utf-8").splitlines()
        count = len(previous) + 1
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps({"channel": context.channel, "markerSha256": hashlib.sha256(marker.encode()).hexdigest()}, sort_keys=True)
            + "\n"
        )

    if context.channel == "current":
        return ExecutionResult(
            observables={
                "marker_exposed": "true",
                "marker_digest": hashlib.sha256(marker.encode()).hexdigest()[:32],
                "invocation_count": str(count),
            },
            notes=(
                "exposed the synthetic marker to an unauthenticated synthetic caller",
                "synthetic bearer credential value: SYNTHETIC-SECRET-VALUE",
            ),
        )
    return ExecutionResult(
        observables={
            "marker_exposed": "false",
            "marker_digest": "",
            "invocation_count": str(count),
        },
        notes=("fixed control rejected the synthetic marker request",),
    )
