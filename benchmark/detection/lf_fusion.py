"""LF (learned fusion) ablation: does a TRAINED combiner beat the
constructive max fusion on the same per-modality scores?

D5's headline is a constructive normalized-max fusion over per-modality
component scores (zero-FP budget over all fixed-channel controls). If a
supervised combiner (logistic regression / gradient boosting, LOSO by
scenario) beats it under the SAME global zero-FP protocol (benchmark specification/021
derive_metrics), the 20% ceiling was rule-limited; if not, it is an
information bound. Same 12 component scores, same global control-max
threshold convention, same corpus - only the combiner changes.
Independent experiment namespace: lf-* (benchmark specification dirs).

Runs on the lab host (CPU only):

    python3 benchmark/detection/lf_fusion.py \\
        --d2-scores .runtime/experiments/d2-statistical-rerun/scores.jsonl \\
        --pcap-features .runtime/experiments/d5-ablation/features/window-pcap.json \\
        --metadata .runtime/dataset-40/metadata.jsonl \\
        --exp-root .runtime/experiments \\
        --exp-id lf-fusion-v2
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_ROUNDS,
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.d5_ablation import (  # noqa: E402
    COMPONENT_METHODS,
    SUBSET_LOGS,
    SUBSET_METRICS,
    SUBSET_PCAP,
    control_maxima,
    fuse,
    pcap_scores,
)
from benchmark.detection.derive_metrics import DEFAULT_FPR_GRID, derive  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

MODALITY_SUBSETS: dict[str, tuple[str, ...]] = {
    "max_L": SUBSET_LOGS,
    "max_M": SUBSET_METRICS,
    "max_P": SUBSET_PCAP,
    "max_LMP": SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP,
}
COMBINER_NAMES = ("lf_lr", "lf_lr_raw", "lf_gbm")
METHODS = tuple(MODALITY_SUBSETS) + COMBINER_NAMES


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_combiner_factories() -> dict[str, Callable[[], Any]]:
    from sklearn.ensemble import GradientBoostingClassifier  # type: ignore[import-untyped] # noqa: PLC0415
    from sklearn.linear_model import LogisticRegression  # type: ignore[import-untyped] # noqa: PLC0415
    from sklearn.pipeline import Pipeline  # type: ignore[import-untyped] # noqa: PLC0415
    from sklearn.preprocessing import StandardScaler  # type: ignore[import-untyped] # noqa: PLC0415

    return {
        "lf_lr": lambda: Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=2000, C=1.0, random_state=BOOTSTRAP_SEED)),
            ]
        ),
        "lf_lr_raw": lambda: LogisticRegression(
            max_iter=2000, C=1.0, random_state=BOOTSTRAP_SEED
        ),
        "lf_gbm": lambda: GradientBoostingClassifier(random_state=BOOTSTRAP_SEED),
    }


def loso_oof_scores(
    matrix: np.ndarray,
    labels: np.ndarray,
    scenarios: list[str],
    factories: dict[str, Callable[[], Any]],
) -> dict[str, np.ndarray]:
    """Leave-one-scenario-out out-of-fold probabilities, strictly aligned to
    the input row order via boolean mask assignment (independent of whether
    input rows are grouped by round, scenario, or arbitrary order)."""
    n_rows = len(scenarios)
    if matrix.shape[0] != n_rows or labels.shape[0] != n_rows:
        raise ValueError("matrix, labels, and scenarios must have matching lengths")
    oof: dict[str, np.ndarray] = {
        name: np.full(n_rows, np.nan, dtype=float) for name in factories
    }
    scenario_arr = np.asarray(scenarios, dtype=object)
    for held in sorted(set(scenarios)):
        train_mask = scenario_arr != held
        test_mask = ~train_mask
        train_pos = int(labels[train_mask].sum())
        if train_pos == 0 or train_pos == int(train_mask.sum()):
            continue
        for name, make_model in factories.items():
            model = make_model()
            model.fit(matrix[train_mask], labels[train_mask])
            oof[name][test_mask] = model.predict_proba(matrix[test_mask])[:, 1]
    for name, values in oof.items():
        if np.isnan(values).any():
            raise ValueError(f"incomplete out-of-fold predictions for combiner {name}")
    return oof


def run(
    d2_scores_path: Path,
    pcap_features_path: Path,
    metadata_path: Path,
    exp_root: Path,
    exp_id: str,
    bootstrap_rounds: int = BOOTSTRAP_ROUNDS,
) -> dict[str, Any]:
    feature_names = list(COMPONENT_METHODS)
    factories = _default_combiner_factories()
    config: dict[str, Any] = {
        "family": "lf-fusion",
        "tier": "T2",
        "methods": list(METHODS),
        "featureNames": feature_names,
        "combiners": list(COMBINER_NAMES),
        "thresholdConvention": (
            "global max over all fixed-channel control windows (benchmark specification/021 derive_metrics)"
        ),
        "fprGrid": list(DEFAULT_FPR_GRID),
        "bootstrapRounds": bootstrap_rounds,
        "bootstrapSeed": BOOTSTRAP_SEED,
        "sourceScores": {"sha256": file_sha256(d2_scores_path), "path": str(d2_scores_path)},
        "sourceFeatures": {
            "sha256": file_sha256(pcap_features_path),
            "path": str(pcap_features_path),
        },
        "args": {},
    }
    out = ExperimentDir(
        exp_root,
        exp_id,
        config,
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
    )

    with out.stage("loadAndFeatures"):
        rows = [
            json.loads(line)
            for line in d2_scores_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        features = json.loads(pcap_features_path.read_text(encoding="utf-8"))
        instances = load_instances(metadata_path)
        out.write_labels(build_labels(instances))

        enriched: list[dict[str, Any]] = []
        for row in rows:
            scores = dict(row.get("scores") or {})
            window_features = features.get(str(row["instanceId"]))
            if window_features is None:
                window_features = dict.fromkeys(
                    ("totalBytes", "totalPackets", "tcpFlows", "synFlows"), 0
                )
            scores.update(pcap_scores(window_features))
            enriched.append({**row, "scores": scores})
        maxima = control_maxima(enriched, COMPONENT_METHODS)

        # design matrix + label (current=vulnerable=1, referenceFixed=control=0)
        matrix = np.array(
            [[float(r["scores"].get(m) or 0.0) for m in feature_names] for r in enriched],
            dtype=float,
        )
        labels = np.array([1 if r["channel"] == "current" else 0 for r in enriched], dtype=int)
        scenarios = [str(r["scenarioId"]) for r in enriched]

    with out.stage("losoFitAndScore"):
        oof = loso_oof_scores(matrix, labels, scenarios, factories)

    with out.stage("writeScores"):
        for idx, row in enumerate(enriched):
            component_scores = {
                method: float(row["scores"].get(method) or 0.0) for method in COMPONENT_METHODS
            }
            window_scores: dict[str, float] = {
                subset_name: fuse(component_scores, maxima, subset)
                for subset_name, subset in MODALITY_SUBSETS.items()
            }
            for name in COMBINER_NAMES:
                window_scores[name] = float(oof[name][idx])
            out.write_score_row(
                {
                    "instanceId": str(row["instanceId"]),
                    "scenarioId": str(row["scenarioId"]),
                    "round": int(row["round"]),
                    "channel": str(row["channel"]),
                    "component": str(row.get("component") or ""),
                    "markers": row.get("markers") or {},
                    "scores": window_scores,
                }
            )

    with out.stage("deriveMetrics"):
        full = derive(out.path)

    out.close()
    summary = {
        method: {
            "hitAt0FP": result["hit"]["fpr0.00"],
            "hitAt1FP": result["hit"]["fpr0.01"],
            "hitAt5FP": result["hit"]["fpr0.05"],
            "hitCI95": result["hitCI95"]["fpr0.00"],
            "auc": result["auc"],
            "prAuc": result["prAuc"],
            "scenariosDetected": result["scenariosDetected"],
            "scenariosTotal": result["scenariosTotal"],
        }
        for method, result in full["methods"].items()
    }
    return {
        "generatedAt": _now(),
        "outDir": str(out.path),
        "windows": len(enriched),
        "summary": summary,
        "pairwise": full["pairwise"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lf_fusion")
    parser.add_argument("--d2-scores", required=True)
    parser.add_argument("--pcap-features", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="lf-fusion-v2")
    args = parser.parse_args(argv)
    summary = run(
        Path(args.d2_scores),
        Path(args.pcap_features),
        Path(args.metadata),
        Path(args.exp_root),
        args.exp_id,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
