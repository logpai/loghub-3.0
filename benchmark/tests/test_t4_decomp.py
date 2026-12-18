"""Unit tests for the A8 DecompRCA bridge (t4_decomp)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from benchmark.detection import t4_decomp
from benchmark.detection.experiment_io import ExperimentDir


class FakeNode:
    def __init__(self, entity: str, metric: str) -> None:
        self.entity = entity

    def __eq__(self, obj: object) -> bool:
        return isinstance(obj, FakeNode) and self.entity == obj.entity


class FakeEvaluator:
    """Their decomposition math on plain lists (single-answer cases)."""

    def __init__(self, max_k: int = 5) -> None:
        self.max_k = max_k
        self.cases: list[tuple[list[str], str, int | None]] = []
        self.num = 0

    def add_case(self, ranks: list[FakeNode], answer: FakeNode,
                 n_candidates: int | None = None,
                 answer_in_candidates: bool = True) -> None:
        self.cases.append(([n.entity for n in ranks], answer.entity, n_candidates))
        self.num = len(self.cases)

    def _in_top(self, entities: list[str], answer: str, k: int) -> bool:
        return answer in entities[:k]

    def accuracy(self, k: int) -> float | None:
        if not self.cases:
            return None
        return sum(self._in_top(e, a, k) for e, a, _ in self.cases) / self.num

    def retrieval(self, budget: int | None = None) -> float | None:
        if not self.cases:
            return None
        if budget is None:
            return sum(a in e for e, a, _ in self.cases) / self.num
        return self.accuracy(budget)

    def rerank(self, k: int, budget: int | None = None) -> float | None:
        retrieved = self.retrieval(budget)
        top = self.accuracy(k)
        if not retrieved or top is None:
            return None
        return top / retrieved


@pytest.fixture()
def theirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(t4_decomp, "_load_theirs", lambda: (FakeEvaluator, FakeNode))


def _make_source(tmp_path: Path, exp_id: str, rows: list[dict[str, Any]],
                 component: str) -> Path:
    exp = ExperimentDir(tmp_path, exp_id, {"family": "d4-rca", "methods": ["m"]},
                        {"runsRoot": "/tmp/runs"})
    exp.write_labels({"l": {}})
    for row in rows:
        exp.write_score_row(row)
    exp.close()
    del component
    return tmp_path / exp_id


def test_decomp_ranks_and_decompose(tmp_path: Path, theirs: None) -> None:
    _make_source(tmp_path, "src-rca", [
        {"instanceId": "w1", "scenarioId": "s", "round": 1, "channel": "vulnerable",
         "component": "redis", "scores": {"m": {"redis-service": 9.0, "apisix": 1.0,
                                                "integration": 0.5}}},
        # target second: retrieved@5 but not reranked to top-1
        {"instanceId": "w2", "scenarioId": "s2", "round": 1, "channel": "vulnerable",
         "component": "redis", "scores": {"m": {"apisix": 5.0, "redis-service": 2.0,
                                                "integration": 0.1}}},
    ], "redis")

    summary = t4_decomp.run(tmp_path, ["src-rca"], "out-decomp")

    assert summary["methods"] == ["m"] and summary["cases"] == 2
    out = tmp_path / "out-decomp"
    rows = [json_row for json_row in
            (out / "scores.jsonl").read_text().splitlines() if json_row]
    assert len(rows) == 2
    first = rows[0]
    assert '"m/targetRank": 1.0' in first and '"m/retrieved@5": 1.0' in first
    ev = FakeEvaluator()
    for row in rows:
        import json  # noqa: PLC0415 - test-local
        record = json.loads(row)
        ev.add_case([FakeNode(record["diagnostics"]["nCandidates"], "")],
                    FakeNode(record["diagnostics"]["targetService"], ""))
    metrics = (out / "metrics" / "full.json").read_text()
    assert '"rerank1at5"' in metrics and '"retrieval15"' in metrics
    headline = (out / "metrics" / "headline.md").read_text()
    assert "Rerank@1@5" in headline


def test_decomp_skips_unresolved_targets(tmp_path: Path, theirs: None) -> None:
    _make_source(tmp_path, "src-rca", [
        # component matches no service token -> target unresolved, skipped
        {"instanceId": "w1", "scenarioId": "s", "round": 1, "channel": "vulnerable",
         "component": "nonexistent-thing",
         "scores": {"m": {"apisix": 1.0, "integration": 0.5}}},
        # one-element vectors (agent-style single suspect) are skipped as sparse
        {"instanceId": "w2", "scenarioId": "s", "round": 1, "channel": "fixed",
         "component": "redis", "scores": {"m": {"apisix": 1.0}}},
    ], "redis")

    summary = t4_decomp.run(tmp_path, ["src-rca"], "out-decomp")

    assert summary["cases"] == 0
    assert summary["skippedUnresolvedComponent"] == 1
    # the empty agent-style vector is skipped as sparse, not as unresolved
    assert summary["skippedSparseVectors"] == 1
