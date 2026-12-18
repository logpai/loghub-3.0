"""D5 modality ablation, part 3: RCA ranking under modality subsets.

The canonical D4 lineup (benchmark specification) is log-based by construction, so its
modality ablation needs a pre-registered metrics instantiation: d4_mem,
the per-service intra-window memory delta from the run's collected
docker-stats stream (MiB growth inside [TRIGGER_START, TRIGGER_END+15s],
the same grace convention as D2's intra-window metrics scores; containers
map to services by the stats stream's short name, the same convention the
per-run collector writes). Services absent from the metrics stream score 0.

Fusion (same pre-registered rule as the detection side, per window):
each component ranking baseline is max-normalized across the window's
candidate services, and a subset's fused score is the per-service max of
its components' normalized values. Ranking = descending fused score with
the alphabetical tie-break the RCAEval AC@k recompute already uses.

    d4_logs_fused = max-norm{d4_errkey, d4_vol, d4_novel}          {logs}
    d4_fused      = max-norm{d4_errkey, d4_vol, d4_novel, d4_mem}  {logs, metrics}

The topology baseline (d4_graph) is frozen at its canonical log-only form
(documented benchmark specification lineage); the LLM pick columns carry over unchanged
(they see logs only). Everything is evaluated by the same derive_metrics
d4-rca family (RCAEval AC@k), so the ablation columns land in one table.

Runs on the lab host (canonical D4 scores + corpus local):

    python3 benchmark/detection/d5_rca_ablation.py \
        --d4-scores .runtime/experiments/d4-rca/scores.jsonl \
        --runs-root .runtime/defect-runs \
        --exp .runtime/experiments/d5-rca-ablation
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    _parse_mib,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

CANONICAL_METHODS = ("d4_errkey", "d4_vol", "d4_novel", "d4_graph", "d4_llm", "d4_llm_blind")
NEW_METHODS = ("d4_mem", "d4_logs_fused", "d4_fused")
METHODS = CANONICAL_METHODS + NEW_METHODS
LOG_FUSED_COMPONENTS = ("d4_errkey", "d4_vol", "d4_novel")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def memory_deltas(run_dir: Path, trigger_start: str, trigger_end: str) -> dict[str, float]:
    """Per-service (per-container-name) MiB growth inside the trigger window
    plus the 15s end grace; empty when the run has no metrics stream."""
    path = run_dir / "evidence" / "metrics.jsonl"
    if not path.exists():
        return {}
    trig_at = _iso(trigger_start)
    end_grace = _iso(trigger_end) + timedelta(seconds=15)
    series: dict[str, list[float]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            collected_at = _iso(str(payload.get("collectedAt") or ""))
        except ValueError:
            continue
        if not (trig_at <= collected_at <= end_grace):
            continue
        for container in payload.get("containers", []):
            name = str(container.get("Name") or "")
            used = _parse_mib(str(container.get("MemUsage", "").split("/")[0].strip()))
            if name and used is not None:
                series.setdefault(name, []).append(used)
    return {name: max(points) - min(points) for name, points in series.items() if len(points) >= 2}


def max_normalize(scores: dict[str, float]) -> dict[str, float]:
    peak = max(scores.values()) if scores else 0.0
    if peak <= 0:
        return {service: 0.0 for service in scores}
    return {service: float(value) / peak for service, value in scores.items()}


def fuse_services(component_vectors: list[dict[str, float]], services: list[str]) -> dict[str, float]:
    """Rank fusion = SUM of per-component max-normalized scores. Sum (not
    max): a service that is anomalous in several baselines must outrank a
    service that tops only one — max would flatten multi-baseline evidence
    and every component's winner into the same 1.0. Detection-side fusion
    stays max (window firing is binary any-modality); ranking-side fusion
    is sum. Both rules were fixed together before any D5 result was seen."""
    fused = {service: 0.0 for service in services}
    for component in component_vectors:
        for service, value in max_normalize(component).items():
            fused[service] += value
    return fused


def run(d4_scores_path: Path, runs_root: Path, exp: ExperimentDir, metadata_labels: Path) -> dict[str, Any]:
    exp.write_labels(build_labels(load_instances(metadata_labels)))
    rows = [json.loads(line) for line in d4_scores_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    windows_with_metrics = 0
    for row in rows:
        markers = row.get("markers") or {}
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        deltas = (
            memory_deltas(Path(runs_root) / str(row["instanceId"]), trigger_start, trigger_end)
            if trigger_start and trigger_end
            else {}
        )
        if deltas:
            windows_with_metrics += 1
        canonical_scores = row.get("scores") or {}
        services = sorted(set(canonical_scores.get("d4_errkey") or {}) | set(deltas))

        def component_vector(method: str) -> dict[str, float]:
            vector = canonical_scores.get(method) or {}
            return {service: float(vector.get(service, 0.0)) for service in services}

        scores: dict[str, dict[str, float]] = {
            method: component_vector(method) for method in CANONICAL_METHODS
        }
        scores["d4_mem"] = {service: float(deltas.get(service) or 0.0) for service in services}
        log_vectors = [component_vector(method) for method in LOG_FUSED_COMPONENTS]
        scores["d4_logs_fused"] = fuse_services(log_vectors, services)
        scores["d4_fused"] = fuse_services(log_vectors + [scores["d4_mem"]], services)
        exp.write_score_row(
            {
                "instanceId": row["instanceId"],
                "scenarioId": row["scenarioId"],
                "round": row["round"],
                "channel": row["channel"],
                "component": row.get("component") or "",
                "markers": markers,
                "scores": scores,
                "diagnostics": dict(row.get("diagnostics") or {}),
            }
        )
    return {
        "generatedAt": _now(),
        "windows": len(rows),
        "windowsWithMetrics": windows_with_metrics,
        "note": "headline numbers come from derive_metrics (d4-rca family) on this experiment directory",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d5_rca_ablation")
    parser.add_argument("--d4-scores", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    d4_scores_path = Path(args.d4_scores)
    config = {
        "family": "d4-rca",
        "methods": list(METHODS),
        "pickOnlyMethods": ["d4_llm", "d4_llm_blind"],
        "newMethods": {
            "d4_mem": "per-service intra-window memory delta (MiB) from the run's docker-stats stream, +15s grace",
            "d4_logs_fused": "per-service max-normalized max over the log ranking baselines ({logs} column)",
            "d4_fused": "per-service max-normalized max including d4_mem ({logs, metrics} column)",
        },
        "fusion": "per-window max normalization across candidate services, then per-service sum (rank fusion preserves multi-baseline agreement; detection-side fusion stays max/any-fire)",
        "graphNote": "d4_graph stays at its canonical log-only form",
        "bootstrapSeed": BOOTSTRAP_SEED,
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {
            "d4ScoresPath": str(d4_scores_path),
            "d4ScoresSha256": file_sha256(d4_scores_path),
            "runsRoot": str(Path(args.runs_root)),
        },
    )
    summary = run(d4_scores_path, Path(args.runs_root), exp, metadata_labels=Path(args.metadata))
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
