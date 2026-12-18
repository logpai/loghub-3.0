"""Unit tests for the D4 RCA harness (benchmark specification) and its derived metrics.

Builds a synthetic two-channel corpus with docker-timestamped logs, a compose
topology, and an benchmark specification experiment directory; under test are the per-service
window stats, the ground-truth target resolution (containment + aliases), the
MicroRCA personalized-PageRank baseline reacting to log anomalies, the RCAEval
AC@k math, and the scores-only offline recompute invariant.
"""
from __future__ import annotations

from pathlib import Path
import json

import pytest
import yaml

from benchmark.detection.d4_rca import (
    blind_transform,
    compose_edges,
    d4_graph_scores,
    graph_anomaly_weights,
    main,
    resolve_target,
    volume_z,
    window_services,
)
from benchmark.detection.derive_metrics import derive, d4_window_ac

RUN_START = "2026-11-19T00:00:00Z"
TRIGGER_START = "2026-11-19T00:01:00Z"
TRIGGER_END = "2026-11-19T00:01:04Z"
VULN_RUN = "aaaaaaaa-0000-0000-0000-000000000001"
FIXED_RUN = "aaaaaaaa-0000-0000-0000-000000000002"

COMPOSE = {
    "services": {
        "api": {
            "image": "demo/api",
            "depends_on": {"cache": {"condition": "service_healthy"}, "bus": {"condition": "service_started"}},
        },
        "worker": {"image": "demo/worker", "depends_on": ["cache"]},
        "cache": {"image": "demo/cache"},
        "bus": {"image": "demo/bus"},
    }
}


def _markers() -> str:
    return "\n".join(
        json.dumps({"marker": m, "timestamp": ts})
        for m, ts in (
            ("RUN_START", RUN_START),
            ("TRIGGER_START", TRIGGER_START),
            ("TRIGGER_END", TRIGGER_END),
            ("RUN_END", "2026-11-19T00:02:00Z"),
        )
    ) + "\n"


def _write_run(runs_root: Path, run_id: str, *, faulty: bool) -> None:
    """cache is the faulty service: error keywords, novel templates, and a
    volume spike inside the trigger window; the fixed channel's window stays
    quiet for cache (no trigger-window lines at all)."""
    logs = runs_root / run_id / "evidence" / "logs"
    logs.mkdir(parents=True)
    (runs_root / run_id / "markers.jsonl").write_text(_markers(), encoding="utf-8")
    api_baseline = [f"2026-11-19T00:00:{s:02d}Z serving request id=7" for s in range(10, 50, 2)]
    (logs / "api.log").write_text(
        "\n".join(api_baseline + [f"{TRIGGER_START} serving request id=7"]) + "\n", encoding="utf-8"
    )
    (logs / "worker.log").write_text("\n".join(api_baseline[:10]) + "\n", encoding="utf-8")
    (logs / "bus.log").write_text("", encoding="utf-8")
    cache_baseline = [f"2026-11-19T00:00:{s:02d}Z cache checkpoint complete id=3" for s in range(10, 30, 2)]
    if faulty:
        cache_trigger = [f"2026-11-19T00:01:0{s}Z cache ERROR connection reset peer=1" for s in (1, 2, 3)]
        cache_trigger.append("2026-11-19T00:01:03Z cache PANIC heap corruption abc123def")
    else:
        cache_trigger = []
    (logs / "cache.log").write_text("\n".join(cache_baseline + cache_trigger) + "\n", encoding="utf-8")


def _write_metadata(tmp_path: Path, *, channels: tuple[str, ...] = ("current", "referenceFixed")) -> Path:
    runs_root = tmp_path / "runs"
    run_ids = {"current": VULN_RUN, "referenceFixed": FIXED_RUN}
    rows = []
    for channel in channels:
        run_id = run_ids[channel]
        _write_run(runs_root, run_id, faulty=channel == "current")
        rows.append(
            {
                "instanceId": run_id,
                "scenarioId": "demo-x",
                "round": 1,
                "channel": channel,
                "component": "cache",
                "category": "demo",
                "cwe": ["CWE-400"],
                "vulnerableVersion": "1.0",
                "fixedVersion": "1.1",
                "markers": {
                    "RUN_START": RUN_START,
                    "TRIGGER_START": TRIGGER_START,
                    "TRIGGER_END": TRIGGER_END,
                },
            }
        )
    path = tmp_path / "metadata.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _stats(runs_root: Path, run_id: str):
    return window_services(runs_root / run_id, RUN_START, TRIGGER_START, TRIGGER_END)


def _compose_path(tmp_path: Path) -> Path:
    path = tmp_path / "compose.yaml"
    path.write_text(yaml.safe_dump(COMPOSE), encoding="utf-8")
    return path


def test_window_services_stats(tmp_path: Path) -> None:
    stats = _stats(tmp_path / "runs" if (tmp_path / "runs" / VULN_RUN).exists() else _mk_runs(tmp_path), VULN_RUN)
    cache = stats["cache"]
    assert cache["trigLines"] == 4
    assert cache["errkey"] == 4  # ERROR x3 + PANIC
    assert cache["poolLines"] == 10
    # both trigger templates (ERROR + PANIC) are absent from the pre-trigger pool
    assert cache["novelFraction"] == pytest.approx(1.0)
    empty = stats["bus"]
    assert empty["trigLines"] == 0 and empty["novelFraction"] == 0.0


def _mk_runs(tmp_path: Path) -> Path:
    _write_metadata(tmp_path)
    return tmp_path / "runs"


def test_volume_z_reacts_to_upward_shift(tmp_path: Path) -> None:
    runs_root = _mk_runs(tmp_path)
    stats = _stats(runs_root, VULN_RUN)
    # cache: 10 lines over 60s pool (~0.167/s) then 4 lines in 4s — clear upward shift
    assert volume_z(stats["cache"]) > 2.0
    # api: steady rate, no shift
    assert abs(volume_z(stats["api"])) < 1.0


def test_resolve_target_containment_and_alias() -> None:
    services = {"api", "cache", "otel-collector", "apisix", "frappe"}
    assert resolve_target(services, "cache") == {"cache"}
    assert resolve_target(services, "apache-apisix") == {"apisix"}
    # token-subset matching: the generic short name "api" is NOT absorbed by
    # the long component id "apache-apisix" (substring containment would)
    assert resolve_target(services, "opentelemetry-collector-contrib") == {"otel-collector"}
    assert resolve_target(services, "erpnext") == {"frappe"}
    assert resolve_target(services, "missing-component") == set()


def test_compose_edges_list_and_mapping_forms(tmp_path: Path) -> None:
    edges = compose_edges([_compose_path(tmp_path)])
    # yaml.safe_dump sorts mapping keys; edge ORDER carries no semantics
    assert edges["api"] == ["bus", "cache"]
    assert edges["worker"] == ["cache"]
    assert edges["cache"] == []


def test_compose_edges_tolerate_compose_tags(tmp_path: Path) -> None:
    """The experiment override uses compose custom tags (!reset, !override);
    topology parsing must pass them through instead of crashing."""
    override = tmp_path / "override.yaml"
    override.write_text("services:\n  apisix:\n    ports: !reset []\n  api:\n    depends_on: !override [cache]\n", encoding="utf-8")
    edges = compose_edges([override])
    assert edges["apisix"] == []
    assert edges["api"] == ["cache"]


def test_graph_baseline_ranks_faulty_top(tmp_path: Path) -> None:
    runs_root = _mk_runs(tmp_path)
    stats = _stats(runs_root, VULN_RUN)
    edges = compose_edges([_compose_path(tmp_path)])
    scores, fallback = d4_graph_scores(stats, edges)
    assert fallback is False
    assert max(scores, key=lambda s: scores[s]) == "cache"
    weights = graph_anomaly_weights(stats)
    assert weights["cache"] == pytest.approx(1.0)
    assert weights["api"] == 0.0  # benign: no errkey, no upward shift, no novelty


def test_graph_baseline_uniform_fallback_when_no_signal() -> None:
    """An all-quiet window (no errors, no shift, no novelty anywhere) cannot
    seed the walk: the fallback fires and ranking is structure-only."""
    quiet = {
        "poolLines": 10,
        "poolTemplates": set(),
        "trigLines": 2,
        "errkey": 0,
        "trigTemplates": set(),
        "expectedTrig": 2.0,
        "novelFraction": 0.0,
        "sampleLines": [],
    }
    stats = {"api": dict(quiet), "cache": dict(quiet)}
    edges = {"api": ["cache"]}
    scores, fallback = d4_graph_scores(stats, edges)
    assert fallback is True
    assert set(scores) == set(stats)


def test_blind_transform_renames_all_candidates() -> None:
    block = "api: 1 lines, 0 error-keyword lines\ncache: 4 lines, 4 error-keyword lines\ncache: ERROR connection reset"
    transformed, mapping = blind_transform(block, ["cache", "api"])
    assert mapping["api"] == "svc_01" and mapping["cache"] == "svc_02"
    assert "cache" not in transformed
    assert "svc_02: ERROR connection reset" in transformed


def test_rcaeval_window_math() -> None:
    row = {
        "scores": {"m": {"a": 5.0, "b": 4.0, "c": 1.0, "d": 0.0}},
        "diagnostics": {"target": ["b"]},
    }
    assert d4_window_ac(row, "m", 1, False) == 0.0  # top-1 is a, not b
    assert d4_window_ac(row, "m", 2, False) == 1.0  # b within top-2
    multi = {
        "scores": {"m": {"a": 5.0, "b": 4.0, "t2": 3.0, "c": 1.0}},
        "diagnostics": {"target": ["t2", "b"]},
    }
    # |top-3 ∩ target| / min(3, |target|) = 2 / 2 = 1.0
    assert d4_window_ac(multi, "m", 3, False) == 1.0
    # |top-1 ∩ target| / min(1, 2) = 0/1 = 0.0
    assert d4_window_ac(multi, "m", 1, False) == 0.0
    pick = {
        "scores": {"p": {"a": 0.0, "b": 1.0}},
        "diagnostics": {"target": ["b"]},
    }
    assert d4_window_ac(pick, "p", 1, True) == 1.0
    assert d4_window_ac(pick, "p", 3, True) is None  # pick-only: AC@k>1 undefined
    unresolved = {"scores": {"m": {"a": 1.0}}, "diagnostics": {"target": []}}
    assert d4_window_ac(unresolved, "m", 1, False) == 0.0


def test_main_end_to_end_and_offline_recompute(tmp_path: Path) -> None:
    metadata = _write_metadata(tmp_path)
    exp = tmp_path / "experiments" / "d4-rca"
    rc = main(
        [
            "--metadata", str(metadata),
            "--runs-root", str(tmp_path / "runs"),
            "--compose", str(_compose_path(tmp_path)),
            "--exp", str(exp),
            "--no-llm",
        ]
    )
    assert rc == 0
    rows = [
        json.loads(line)
        for line in (exp / "scores.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 2
    for row in rows:
        for method in ("d4_errkey", "d4_vol", "d4_novel", "d4_graph"):
            assert set(row["scores"][method]) == {"api", "worker", "cache", "bus"}
        assert row["diagnostics"]["target"] == ["cache"]
    topology = json.loads((exp / "features" / "topology.json").read_text(encoding="utf-8"))
    assert topology["demo-x"]["edges"] == [["api", "bus"], ["api", "cache"], ["worker", "cache"]]
    # benchmark specification invariant: derived metrics recomputable from the experiment directory alone
    full = derive(exp)
    methods = full["methods"]
    assert methods["d4_errkey"]["ac@1"] == pytest.approx(1.0)  # faulty channel: cache top-1
    assert methods["d4_vol"]["ac@1"] == pytest.approx(1.0)
    assert methods["d4_novel"]["ac@1"] == pytest.approx(1.0)
    assert methods["d4_graph"]["ac@1"] == pytest.approx(1.0)
    assert methods["d4_graph"]["avg@5"] == pytest.approx(1.0)
    # healthy window: no error keywords anywhere → the errkey ranking cannot
    # point at the target (all-zero tie broken alphabetically to api)
    assert methods["d4_errkey"]["fixedAc1Diagnostic"] == pytest.approx(0.0)
    assert full["aggregations"]["cwe"]["d4_errkey"]["CWE-400"]["located"] == 1
    assert full["pairwise"]  # pairwise McNemar computed across methods


def test_derive_d4_on_vulnerable_only_corpus(tmp_path: Path) -> None:
    """A corpus with only vulnerable windows still derives (the fixed-window
    diagnostic is simply absent) — guards the denominators."""
    metadata = _write_metadata(tmp_path, channels=("current",))
    exp = tmp_path / "experiments" / "d4-vuln-only"
    assert main(
        [
            "--metadata", str(metadata),
            "--runs-root", str(tmp_path / "runs"),
            "--compose", str(_compose_path(tmp_path)),
            "--exp", str(exp),
            "--no-llm",
        ]
    ) == 0
    full = derive(exp)
    assert full["methods"]["d4_errkey"]["ac@1"] == pytest.approx(1.0)
    assert "fixedAc1Diagnostic" not in full["methods"]["d4_errkey"]
