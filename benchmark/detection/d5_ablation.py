"""D5 modality ablation, part 2: detection fusion under modality subsets.

Question (the paper's core evidence table): does any single modality
suffice for single-channel detection on this corpus, and what does each
added modality buy at the same false-positive budget?

Modality subsets over the available modalities (logs / metrics / pcap —
agent traces have no corpus data until collection v2, and container events
were demoted to auxiliary signals by benchmark specification):

    L = {d2a, d2b, d2c, floor}          per-run + host-journald log methods
    M = {d2d, d2d_intra_mem, d2d_intra_cpu, d2d_host}   metrics methods
    P = {d5_pcap_bytes, d5_pcap_pkts, d5_pcap_flows, d5_pcap_syns}  pcap features

Fusion rule (pre-registered once, no tuning): each component method's raw
score is divided by its maximum over the FIXED-channel control windows,
and a subset's fused score is the max of its components' ratios. A ratio
exceeds 1 iff that modality fires above every control window it ever
produced, so every fused subset is zero-false-positive on the controls BY
CONSTRUCTION and the headline stays "hit-rate @ zero FP" in the same
derive_metrics machinery as D2 (the fused score is just another numeric
method column). The all-modality subset's component maxima are computed
over the same fixed windows — no per-subset recalibration.

T1 attribution diagnostics (per scenario, never a headline score): a
scenario is discriminable in a modality when >= 2/3 of its rounds show
vuln > fixed on that modality's measure — logs via the D1 dual-channel
template diff (discriminating templates > 0), metrics via d2d_intra_mem,
pcap via totalBytes. This decomposes the known single-modality blind spot
(7 network + 5 agent-trace scenarios at the 40-scenario attribution table)
into what pcap recovers today and what must wait for collection v2
(etcd's loopback traffic and librechat-oidc's out-of-window evidence).

Runs on the lab host (canonical D2 scores + pcap features local):

    python3 benchmark/detection/d5_ablation.py \
        --d2-scores .runtime/experiments/d2-statistical-rerun/scores.jsonl \
        --pcap-features .runtime/experiments/d5-ablation/features/window-pcap.json \
        --runs-root .runtime/defect-runs \
        --exp .runtime/experiments/d5-ablation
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

from benchmark.detection.d1_template_diff import diff_round  # noqa: E402
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

SUBSET_LOGS = ("d2a", "d2b", "d2c", "floor")
SUBSET_METRICS = ("d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host")
SUBSET_PCAP = ("d5_pcap_bytes", "d5_pcap_pkts", "d5_pcap_flows", "d5_pcap_syns")
SUBSETS: dict[str, tuple[str, ...]] = {
    "d5_L": SUBSET_LOGS,
    "d5_M": SUBSET_METRICS,
    "d5_P": SUBSET_PCAP,
    "d5_LM": SUBSET_LOGS + SUBSET_METRICS,
    "d5_LP": SUBSET_LOGS + SUBSET_PCAP,
    "d5_MP": SUBSET_METRICS + SUBSET_PCAP,
    "d5_LMP": SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP,
}
COMPONENT_METHODS = SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP
FUSED_METHODS = tuple(SUBSETS)
METHODS = COMPONENT_METHODS + FUSED_METHODS
PCAP_FEATURE_KEYS = ("totalBytes", "totalPackets", "tcpFlows", "synFlows")
PCAP_METHOD_BY_KEY = dict(zip(PCAP_FEATURE_KEYS, SUBSET_PCAP))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def pcap_scores(features: dict[str, Any]) -> dict[str, float]:
    """Map the per-window capture features onto the four pcap method scores."""
    return {
        PCAP_METHOD_BY_KEY[key]: float(features.get(key) or 0) for key in PCAP_FEATURE_KEYS
    }


def control_maxima(
    rows: list[dict[str, Any]], component_methods: tuple[str, ...]
) -> dict[str, float]:
    """Per-component maximum over the fixed-channel control windows."""
    maxima: dict[str, float] = {}
    for method in component_methods:
        values = [
            float(row["scores"][method])
            for row in rows
            if row.get("channel") == "referenceFixed"
            and method in (row.get("scores") or {})
            and isinstance((row.get("scores") or {}).get(method), (int, float))
        ]
        maxima[method] = max(values) if values else 0.0
    return maxima


def fuse(
    scores: dict[str, float], maxima: dict[str, float], subset: tuple[str, ...]
) -> float:
    """Control-normalized max: max over the subset's components of
    score / control-max; controls can never exceed 1.0 by construction.
    A component whose control maximum is zero has never fired on any
    control window, so any positive score fires above all of them
    (represented as 2.0 + score: above threshold, ordering preserved)."""
    fused = 0.0
    for method in subset:
        if method not in scores:
            continue
        raw = float(scores[method])
        if raw <= 0:
            continue
        control_max = maxima.get(method) or 0.0
        ratio = raw / control_max if control_max > 0 else 2.0 + raw
        fused = max(fused, ratio)
    return fused


def t1_logs_diff(
    rows: list[dict[str, Any]], runs_root: Path
) -> dict[str, int]:
    """Per-scenario count of rounds with discriminating log templates
    (vuln vs fixed), reusing the D1 diff on the trigger windows."""
    pairs: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    for row in rows:
        pairs.setdefault((str(row["scenarioId"]), int(row["round"])), {})[
            str(row["channel"])
        ] = row
    hits: dict[str, int] = {}
    rounds: dict[str, int] = {}
    for (scenario_id, _round), pair in sorted(pairs.items()):
        vuln, fixed = pair.get("current"), pair.get("referenceFixed")
        if vuln is None or fixed is None:
            continue
        markers = (vuln["markers"], fixed["markers"])
        if not all("TRIGGER_START" in m and "TRIGGER_END" in m for m in markers):
            continue
        diff = diff_round(
            runs_root / str(vuln["instanceId"]),
            str(markers[0]["TRIGGER_START"]),
            str(markers[0]["TRIGGER_END"]),
            runs_root / str(fixed["instanceId"]),
            str(markers[1]["TRIGGER_START"]),
            str(markers[1]["TRIGGER_END"]),
        )
        rounds[scenario_id] = rounds.get(scenario_id, 0) + 1
        if int(diff["discriminatingTemplates"]) > 0:
            hits[scenario_id] = hits.get(scenario_id, 0) + 1
    return {s: hits.get(s, 0) for s in rounds}


def run(
    d2_scores_path: Path,
    pcap_features_path: Path,
    runs_root: Path,
    metadata_path: Path,
    exp: ExperimentDir,
) -> dict[str, Any]:
    rows = [json.loads(line) for line in d2_scores_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    features = json.loads(pcap_features_path.read_text(encoding="utf-8"))
    exp.write_labels(build_labels(load_instances(metadata_path)))

    # merge pcap features into per-window component scores
    enriched: list[dict[str, Any]] = []
    missing_pcap = 0
    for row in rows:
        scores = dict(row.get("scores") or {})
        window_features = features.get(str(row["instanceId"]))
        if window_features is None:
            missing_pcap += 1
            window_features = dict.fromkeys(PCAP_FEATURE_KEYS, 0)
        scores.update(pcap_scores(window_features))
        enriched.append({**row, "scores": scores})
    maxima = control_maxima(enriched, COMPONENT_METHODS)

    for row in enriched:
        component_scores = {
            method: float(row["scores"].get(method) or 0.0) for method in COMPONENT_METHODS
        }
        fused_scores = {
            subset_name: fuse(component_scores, maxima, subset)
            for subset_name, subset in SUBSETS.items()
        }
        exp.write_score_row(
            {
                "instanceId": row["instanceId"],
                "scenarioId": row["scenarioId"],
                "round": row["round"],
                "channel": row["channel"],
                "component": row.get("component") or "",
                "markers": row.get("markers") or {},
                "scores": {**component_scores, **fused_scores},
                "diagnostics": {
                    "pcapCaptures": (features.get(str(row["instanceId"])) or {}).get("captures", 0),
                    "pcapParseErrors": (features.get(str(row["instanceId"])) or {}).get("parseErrors", 0),
                },
            }
        )

    # T1 attribution diagnostics (per scenario; never a headline score)
    logs_hits = t1_logs_diff(enriched, runs_root)
    attribution: dict[str, Any] = {}
    by_scenario: dict[str, list[dict[str, Any]]] = {}
    for row in enriched:
        by_scenario.setdefault(str(row["scenarioId"]), []).append(row)
    for scenario_id, scenario_rows in sorted(by_scenario.items()):
        rounds = {int(r["round"]) for r in scenario_rows}
        metrics_hits = 0
        pcap_hits = 0
        for round_no in sorted(rounds):
            vuln = next(
                (r for r in scenario_rows if r["channel"] == "current" and int(r["round"]) == round_no),
                None,
            )
            fixed = next(
                (r for r in scenario_rows if r["channel"] == "referenceFixed" and int(r["round"]) == round_no),
                None,
            )
            if vuln is None or fixed is None:
                continue
            if float(vuln["scores"].get("d2d_intra_mem") or 0) > float(fixed["scores"].get("d2d_intra_mem") or 0):
                metrics_hits += 1
            if float(vuln["scores"].get("d5_pcap_bytes") or 0) > float(fixed["scores"].get("d5_pcap_bytes") or 0):
                pcap_hits += 1
        total_rounds = max(1, len(rounds))
        attribution[scenario_id] = {
            "logs": logs_hits.get(scenario_id, 0) * 2 >= total_rounds,
            "metrics": metrics_hits * 2 >= total_rounds,
            "pcap": pcap_hits * 2 >= total_rounds,
            "rounds": total_rounds,
            "logsHitRounds": logs_hits.get(scenario_id, 0),
            "metricsHitRounds": metrics_hits,
            "pcapHitRounds": pcap_hits,
        }
    (exp.path / "features").mkdir(exist_ok=True)
    (exp.path / "features" / "t1-attribution.json").write_text(
        json.dumps(attribution, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    summary = {
        "generatedAt": _now(),
        "windows": len(enriched),
        "missingPcapWindows": missing_pcap,
        "componentControlMaxima": maxima,
        "scenarios": len(by_scenario),
        "t1Discriminable": {
            "logs": sum(1 for a in attribution.values() if a["logs"]),
            "metrics": sum(1 for a in attribution.values() if a["metrics"]),
            "pcap": sum(1 for a in attribution.values() if a["pcap"]),
            "any": sum(1 for a in attribution.values() if a["logs"] or a["metrics"] or a["pcap"]),
        },
        "note": "headline numbers come from derive_metrics on this experiment directory",
    }
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d5_ablation")
    parser.add_argument("--d2-scores", required=True)
    parser.add_argument("--pcap-features", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    d2_scores_path = Path(args.d2_scores)
    pcap_features_path = Path(args.pcap_features)
    config = {
        "family": "d5-ablation",
        "methods": list(METHODS),
        "subsets": {name: list(members) for name, members in SUBSETS.items()},
        "fusion": "max over components of score / fixed-channel-control-max; zero FP on controls by construction",
        "bootstrapSeed": BOOTSTRAP_SEED,
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {
            "d2ScoresPath": str(d2_scores_path),
            "d2ScoresSha256": file_sha256(d2_scores_path),
            "pcapFeaturesPath": str(pcap_features_path),
            "pcapFeaturesSha256": file_sha256(pcap_features_path),
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(Path(args.runs_root)),
        },
    )
    summary = run(d2_scores_path, pcap_features_path, Path(args.runs_root), metadata_path, exp)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
