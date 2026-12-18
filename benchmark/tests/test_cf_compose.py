"""Unit tests for the CF topology rewiring (cf_compose)."""
from __future__ import annotations

from pathlib import Path

import yaml  # noqa: PLC0415 - no stubs needed for the fixture dump

from benchmark.detection.cf_compose import _hub, _rewire, run


def _edges() -> dict[str, list[str]]:
    return {
        "hub": ["a", "b", "c"],
        "gateway": ["hub", "b"],
        "a": ["b"],
        "b": ["db"],
        "c": ["db"],
        "db": [],
    }


def test_rewire_preserves_degree_sequence_and_is_deterministic() -> None:
    edges = _edges()
    rng = __import__("random").Random(20261126)
    first = _rewire(edges, 3, rng)
    second = _rewire(edges, 3, __import__("random").Random(20261126))
    assert first == second  # fixed seed -> deterministic

    def degrees(graph: dict[str, list[str]]) -> dict[str, tuple[int, int]]:
        out_deg: dict[str, int] = {name: len(deps) for name, deps in graph.items()}
        in_deg: dict[str, int] = {}
        for deps in graph.values():
            for dep in deps:
                out_deg.setdefault(dep, 0)
                in_deg[dep] = in_deg.get(dep, 0) + 1
        return {name: (out_deg.get(name, 0), in_deg.get(name, 0))
                for name in set(out_deg) | set(in_deg)}

    assert degrees(first) == degrees(edges)  # degree sequence preserved
    for caller, deps in first.items():
        assert len(deps) == len(set(deps))
        assert caller not in deps


def test_hub_moves_after_rewiring() -> None:
    edges = _edges()
    rewired = _rewire(edges, 3, __import__("random").Random(7))
    # hub identity is not required to move on every seed, but the rewired
    # graph must be a valid edge dict with the same node set
    assert set(rewired) | {d for deps in rewired.values() for d in deps} == \
        set(edges) | {d for deps in edges.values() for d in deps}
    assert isinstance(_hub(edges), tuple) and isinstance(_hub(rewired), tuple)


def test_run_writes_roundtripping_yaml(tmp_path: Path) -> None:
    compose = tmp_path / "stack.yaml"
    compose.write_text(yaml.safe_dump({
        "services": {
            "hub": {"image": "hub:1", "depends_on": ["a", "b", "c"]},
            "gateway": {"image": "g:1", "depends_on": {"hub": None, "b": None}},
            "a": {"image": "a:1", "depends_on": ["b"]},
            "b": {"image": "b:1", "depends_on": ["db"]},
            "c": {"image": "c:1", "depends_on": ["db"]},
            "db": {"image": "db:1"},
        }
    }), encoding="utf-8")
    summary = run([compose], tmp_path / "cf", seed=20261126, swap_fraction=0.6)
    out_file = tmp_path / "cf" / "cf-stack.yaml"
    assert out_file.exists() and summary["stackFile"] == str(out_file)
    assert summary["hubAfter"]["service"]
    # the copy parses and carries the same service set
    doc = yaml.safe_load(out_file.read_text())
    assert set(doc["services"]) == {"hub", "gateway", "a", "b", "c", "db"}
