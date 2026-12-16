"""Test-only executors for the Defect Scenario Lab.

These executors never leave the registry unless the operator explicitly sets
OA_DEFECT_ALLOW_TEST_EXECUTORS=1. They exist so unit tests can exercise
timeout, quota, redaction, cleanup, and approval behavior without touching
any real component.
"""
from __future__ import annotations

import json
import time

from .executors import ExecutionContext, ExecutionResult, ExecutorFailure, register


@register("test_hanging_probe_v1", operations=("hang",), test_only=True)
def test_hanging_probe(context: ExecutionContext) -> ExecutionResult:
    """Sleep far past the deadline so the runner's subprocess timeout fires."""
    time.sleep(max(context.deadline_epoch - time.time(), 0) + 30)
    raise ExecutorFailure("hanging probe should have been killed by the runner timeout")


@register("test_noisy_probe_v1", operations=("emit",), test_only=True)
def test_noisy_probe(context: ExecutionContext) -> ExecutionResult:
    """Emit notes far above the declared output quota."""
    del context
    return ExecutionResult(
        observables={"noise_emitted": "true"},
        notes=("x" * 4096 for _ in range(64)),
    )


@register("test_secret_probe_v1", operations=("emit",), test_only=True)
def test_secret_probe(context: ExecutionContext) -> ExecutionResult:
    del context
    return ExecutionResult(
        observables={"note_emitted": "true"},
        notes=(
            "bearer sk-synthetic0123456789abcdef",
            "fixture secret: CLASSIFIED-SYNTHETIC-PAYLOAD",
        ),
    )


@register("test_leaky_probe_v1", operations=("leak",), test_only=True)
def test_leaky_probe(context: ExecutionContext) -> ExecutionResult:
    """Write outside the sanctioned state directory so cleanup detection fails the run."""
    rogue = context.state_dir.parent / "rogue.txt"
    rogue.write_text("synthetic leftover state\n", encoding="utf-8")
    return ExecutionResult(observables={"leak_attempted": "true"})


@register("test_state_counter_v1", operations=("count",), test_only=True)
def test_state_counter(context: ExecutionContext) -> ExecutionResult:
    """Count invocations recorded in the scenario-scoped state directory."""
    log_path = context.state_path("counts.jsonl")
    count = len(log_path.read_text(encoding="utf-8").splitlines()) if log_path.exists() else 0
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"channel": context.channel}, sort_keys=True) + "\n")
    return ExecutionResult(observables={"invocation_count": str(count + 1)})


@register("test_approval_probe_v1", operations=("probe",), test_only=True)
def test_approval_probe(context: ExecutionContext) -> ExecutionResult:
    del context
    return ExecutionResult(
        observables={"approval_probe": "ok"},
        notes=("disruptive probe completed under explicit approval",),
    )


@register("test_failing_probe_v1", operations=("fail",), test_only=True)
def test_failing_probe(context: ExecutionContext) -> ExecutionResult:
    del context
    raise ExecutorFailure("synthetic executor failure requested by the scenario")
