"""Addendum B helpers: per-scenario sham subsampling and 0-FP pooled hits."""
from __future__ import annotations

import random

from benchmark.detection.chaos_equal_pool import _hits, subsample


def _row(iid: str, scen: str, channel: str, cond: int) -> dict[str, object]:
    return {"instanceId": iid, "scenarioId": scen, "channel": channel, "round": cond,
            "chaos": {"conditionIndex": cond}}


def test_subsample_keeps_all_faults_and_k_shams_per_scenario() -> None:
    rows = [_row(f"{s}-s{c}", s, "referenceFixed", c) for s in ("a", "b") for c in range(1, 10)]
    rows += [_row(f"{s}-f{c}", s, "current", c) for s in ("a", "b") for c in range(1, 10)]
    sub = subsample(rows, 3, random.Random(1))  # type: ignore[arg-type]
    shams = [r for r in sub if r["channel"] == "referenceFixed"]
    assert len(shams) == 6 and {r["scenarioId"] for r in shams} == {"a", "b"}
    assert sum(1 for r in shams if r["scenarioId"] == "a") == 3
    assert sum(1 for r in sub if r["channel"] == "current") == 18
    assert subsample(rows, 3, random.Random(1)) == sub  # type: ignore[arg-type]


def test_hits_use_max_negative_and_base_conditions_only() -> None:
    rows = [
        _row("n1", "a", "referenceFixed", 1), _row("n2", "b", "referenceFixed", 2),
        _row("p1", "a", "current", 1), _row("p2", "b", "current", 2),
        _row("p6", "a", "current", 6),  # not a base condition: ignored
    ]
    scores = {i: {"scores": {"m": v}} for i, v in
              {"n1": 1.0, "n2": 2.0, "p1": 3.0, "p2": 2.0, "p6": 9.0}.items()}
    res = _hits(rows, scores, "m")  # type: ignore[arg-type]
    assert res["hit0fp"] == 0.5 and res["perScenario"] == {"a": 1.0, "b": 0.0}
