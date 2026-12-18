"""Merge the 40 LOSO fold scores into window-level D2m rows (benchmark specification).

Each fold's test_meta.json maps test chunks (RobustLog sessions, the
50-event chunks of a window's sequence) to instanceIds; test_scores.json
holds the per-chunk continuous scores in the same order. A window's score
is the mean over its chunks (windows whose chunks all failed to score are
excluded and reported). If a window appears in multiple chunks across
folds — impossible by construction (each fold holds out one scenario,
windows belong to exactly one) — the merge asserts.

Runs on the lab host:

    python3 benchmark/detection/d2m_loso_merge.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --folds-root .runtime/eval/d2-logdeep/loso_folds \
        --folds 40 \
        --exp .runtime/experiments/d2m-loso
"""
from __future__ import annotations

from collections import defaultdict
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


def collect_fold_scores(folds_root: Path, folds: int) -> dict[str, dict[str, Any]]:
    by_window: dict[str, dict[str, Any]] = {}
    fold_of_window: dict[str, int] = {}
    collisions: list[str] = []
    for k in range(folds):
        fold_dir = folds_root / f"fold{k}"
        meta = json.loads((fold_dir / "test_meta.json").read_text(encoding="utf-8"))
        scores = json.loads((fold_dir / "test_scores.json").read_text(encoding="utf-8"))
        assert len(meta) == len(scores), f"fold{k}: meta {len(meta)} vs scores {len(scores)}"
        chunks_by_window: dict[str, list[float]] = defaultdict(list)
        for entry, score_record in zip(meta, scores):
            iid = str(entry["instanceId"])
            raw = score_record["score"] if isinstance(score_record, dict) else score_record
            if iid in fold_of_window and fold_of_window[iid] != k:
                collisions.append(iid)
                continue
            fold_of_window[iid] = k
            chunks_by_window[iid].append(float(raw))
        for iid, chunk_scores in chunks_by_window.items():
            entry = next(e for e in meta if e["instanceId"] == iid)
            if iid in by_window:
                collisions.append(iid)
                continue
            by_window[iid] = {
                "score": sum(chunk_scores) / len(chunk_scores),
                "chunks": len(chunk_scores),
                "scenarioId": entry["scenarioId"],
                "round": entry["round"],
            }
    if collisions:
        raise SystemExit(f"windows appearing in multiple folds: {collisions[:5]}")
    return by_window


def run(metadata_path: Path, runs_root: Path, folds_root: Path, folds: int, experiment: ExperimentDir) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    experiment.write_labels(build_labels(instances))
    by_window = collect_fold_scores(folds_root, folds)

    rows: list[dict[str, Any]] = []
    excluded: list[str] = []
    for instance in instances:
        instance_id = str(instance["instanceId"])
        entry = by_window.get(instance_id)
        if entry is None:
            excluded.append(instance_id)
            continue
        markers = instance.get("markers") or {}
        rows.append(
            {
                "instanceId": instance_id,
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": markers,
                "scores": {"d2m": float(entry["score"])},
                "diagnostics": {"chunks": 1},
            }
        )
    for row in rows:
        experiment.write_score_row(row)
    return {
        "generatedAt": _now(),
        "windows": len(rows),
        "excluded": excluded,
        "folds": folds,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2m_loso_merge")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--folds-root", required=True)
    parser.add_argument("--folds", type=int, default=40)
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    config = {
        "family": "d2m-loso",
        "methods": ["d2m"],
        "bootstrapRounds": 2000,
        "bootstrapSeed": BOOTSTRAP_SEED,
        "fprGrid": [0.0, 0.01, 0.05],
        "folds": args.folds,
        "aggregation": "window score = mean of its 50-event chunk scores",
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path), "runsRoot": str(Path(args.runs_root))},
    )
    summary = run(metadata_path, Path(args.runs_root), Path(args.folds_root), args.folds, exp)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
