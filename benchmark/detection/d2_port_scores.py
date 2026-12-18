"""Merge the GPU neural-port per-session scores into the benchmark specification atom.

The port scoring shim on GPU dumps, per model, a JSON list of
per-session records (instanceId/scenarioId/round/score/...) for
test_normal (fixed channel = clean controls) and test_abnormal
(vulnerable trigger windows). This script joins them with the corpus
markers, builds the frozen scores.jsonl row schema (one row per window,
scores {d2i, d2j}), and writes a complete benchmark specification experiment directory;
derive_metrics.py then produces every metric offline.

Runs on the lab host:

    python3 benchmark/detection/d2_port_scores.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --scores d2i=.../result/deeplog/port_scores.json \
        --scores d2j=.../result/loganomaly/port_scores.json \
        --exp .runtime/experiments/d2-neural-port
"""
from __future__ import annotations

from datetime import datetime, timezone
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
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_scores(path: Path) -> dict[str, dict[str, Any]]:
    records = json.loads(path.read_text(encoding="utf-8"))
    by_instance: dict[str, dict[str, Any]] = {}
    for record in records:
        instance_id = str(record["instanceId"])
        assert instance_id not in by_instance, f"duplicate score for {instance_id}"
        by_instance[instance_id] = record
    return by_instance


def run(
    metadata_path: Path,
    runs_root: Path,
    scores_paths: dict[str, Path],
    out_dir: Path,
    experiment: ExperimentDir | None = None,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    by_instance_meta = {str(i["instanceId"]): i for i in instances}
    if experiment is not None:
        experiment.write_labels(build_labels(instances))

    per_model = {method: load_scores(path) for method, path in scores_paths.items()}
    instance_ids = sorted({iid for scores in per_model.values() for iid in scores})
    missing = [iid for iid in instance_ids if any(iid not in scores for scores in per_model.values())]
    if missing:
        raise SystemExit(f"windows missing from some models: {missing[:5]}")

    results: list[dict[str, Any]] = []
    for instance_id in instance_ids:
        instance = by_instance_meta.get(instance_id)
        if instance is None:
            raise SystemExit(f"instanceId {instance_id} not in corpus metadata")
        markers = instance.get("markers") or {}
        results.append(
            {
                "instanceId": instance_id,
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": markers,
                "scores": {method: float(scores[instance_id]["score"]) for method, scores in per_model.items()},
                "diagnostics": {
                    method: {
                        "anomalousPositions": scores[instance_id].get("anomalousPositions"),
                        "evaluatedPositions": scores[instance_id].get("evaluatedPositions"),
                    }
                    for method, scores in per_model.items()
                },
            }
        )

    if experiment is not None:
        for row in results:
            experiment.write_score_row(row)
    summary = {"generatedAt": _now(), "windows": len(results), "methods": sorted(per_model)}
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_port_scores")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--scores", action="append", required=True,
                       help="method=path, repeatable (e.g. d2i=deeplog-combined.json)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--exp", default=None)
    args = parser.parse_args(argv)
    experiment = None
    if args.exp:
        exp_path = Path(args.exp)
        metadata_path = Path(args.metadata)
        config = {
            "family": "d2-neural-port",
            "methods": ["d2i", "d2j"],
            "bootstrapRounds": 2000,
            "bootstrapSeed": BOOTSTRAP_SEED,
            "fprGrid": [0.0, 0.01, 0.05],
            "args": {k: str(v) for k, v in vars(args).items()},
        }
        experiment = ExperimentDir(
            exp_path.parent,
            exp_path.name,
            config,
            {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path), "runsRoot": str(Path(args.runs_root))},
        )
    summary = run(
        Path(args.metadata),
        Path(args.runs_root),
        {method: Path(spec) for method, spec in (s.split("=", 1) for s in args.scores)},
        Path(args.out),
        experiment=experiment,
    )
    if experiment is not None:
        experiment.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
