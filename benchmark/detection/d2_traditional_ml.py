"""D2e-h: traditional-ML window detection over template-count vectors (benchmark specification).

Same corpus, windows and frozen evaluation as ``d2_single_channel.py`` — this
script only swaps the feature consumer: the train-on-normal family (D2e PCA,
D2f Invariant Mining, D2g LogClustering via the vendored loglizer ports in
``benchmark/detection/loglizer_port/``, D2h Isolation Forest via sklearn).

Feature construction (the adaptation layer benchmark specification requires documenting):

- unit = one vector per run; the scored vector counts template occurrences in
  [TRIGGER_START, TRIGGER_END], the training vector counts occurrences in
  [RUN_START, TRIGGER_START) of the same run (post-provision markers only,
  benchmark specification anti-leakage rule);
- training pool = the pre-trigger segments of ALL runs, both channels (benchmark specification
  documented confound: version identity must not be learnable as an anomaly
  signal); trigger windows never enter training;
- vocabulary = templates observed in the pooled training segments. Trigger
  templates outside the vocabulary are dropped, not counted: novelty is
  deliberately out of scope for this family (D2a measures it directly);
- per-method native inputs (each documented in its port module):
  * d2e PCA / d2h IF: duration-normalized rate vectors (counts / seconds —
    trigger windows are seconds-long while pre-trigger segments are minutes
    long; raw counts would shift mechanically with window length);
  * d2f IM: raw count vectors (its exact-relation invariance assumption needs
    integral counts) over a support-restricted vocabulary — see IM_VOCAB_*;
  * d2g LogClustering: raw count vectors (its cosine distance is invariant to
    the per-window scale, so no normalization is needed);
- d2f feasibility restriction: the corpus template vocabulary is orders of
  magnitude larger than the ~30 HDFS event types loglizer's IM assumes, and
  the candidate join is combinatorial in the vocabulary. A deterministic
  support ladder (SUPPORT_LADDER) picks the most permissive template-support
  threshold keeping the vocabulary within IM_VOCAB_CAP — a tractability
  bound, not a tuning knob (it is never chosen to improve any score); the
  selected tier and sizes are recorded in the summary. Search depth is
  capped at IM_LONGEST_INVARIANT for the same reason.
- hyperparameters everywhere are upstream defaults, untuned (project
  directive: honest reproduction, no optimization; the benchmark specification uniform tuning
  budget is deliberately left unused).

Evaluation is the frozen benchmark specification/020 protocol, reused verbatim from
``d2_single_channel.py`` (evaluate / t1_oracle): headline hit-rate @ zero FP
over fixed controls, AUC, hit@FPR=5%, >=2/3 rounds per scenario, seeded
bootstrap CI.

Runs on the lab host where the corpus lives:

    python3 benchmark/detection/d2_traditional_ml.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --out .runtime/dataset-40/d2-traditional
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any
import argparse
import json
import pickle
import sys
import time

import numpy as np
from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]  # no py.typed

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _now,
    _iso,
    build_labels,
    evaluate,
    load_instances,
    t1_oracle,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.loglizer_port.invariants_miner import InvariantsMiner  # noqa: E402
from benchmark.detection.loglizer_port.log_clustering import LogClustering  # noqa: E402
from benchmark.detection.loglizer_port.pca import PCA  # noqa: E402

IM_VOCAB_CAP = 1000
IM_LONGEST_INVARIANT = 2
SUPPORT_LADDER = (1, 2, 4, 8, 16, 32, 64, 128, 256)


# ----------------------------------------------------------------- features


def read_instance_vectors(run_dir: Path, run_start: str, trigger_start: str, trigger_end: str) -> dict[str, Any] | None:
    """Single pass over the run's logs, bucketed by post-provision markers.

    Returns pool/trigger template counters plus the window durations in
    seconds, or None when the markers are unusable.
    """
    start_at, trig_at, end_at = _iso(run_start), _iso(trigger_start), _iso(trigger_end)
    pool: Counter[str] = Counter()
    trigger: Counter[str] = Counter()
    logs_dir = run_dir / "evidence" / "logs"
    if not logs_dir.is_dir():
        return None
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        if service in DEFAULT_EXCLUDED_SERVICES:
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None:
                continue
            if start_at <= stamp < trig_at:
                pool[extract_template(raw)] += 1
            elif trig_at <= stamp <= end_at:
                trigger[extract_template(raw)] += 1
    pool_seconds = max((trig_at - start_at).total_seconds(), 1.0)
    trigger_seconds = max((end_at - trig_at).total_seconds(), 1.0)
    return {
        "pool": pool,
        "poolSeconds": pool_seconds,
        "trigger": trigger,
        "triggerSeconds": trigger_seconds,
    }


def build_rows(instances: list[dict[str, Any]], runs_root: Path, experiment: ExperimentDir | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for instance in instances:
        markers = instance.get("markers") or {}
        run_start = str(markers.get("RUN_START") or "")
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        if not (run_start and trigger_start and trigger_end):
            continue
        t0 = time.perf_counter()
        vectors = read_instance_vectors(runs_root / str(instance["instanceId"]), run_start, trigger_start, trigger_end)
        if experiment is not None:
            experiment.note_instance_seconds(str(instance["instanceId"]), time.perf_counter() - t0)
        if vectors is None:
            continue
        rows.append(
            {
                "instanceId": str(instance["instanceId"]),
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": markers,
                **vectors,
            }
        )
    return rows


def _csr_rows(matrix: np.ndarray) -> dict[str, list[Any]]:
    """Row-major CSR arrays of a dense matrix (features tier, benchmark specification)."""
    indptr: list[int] = [0]
    indices: list[int] = []
    data: list[float] = []
    for row in matrix:
        nonzero = np.nonzero(row)[0]
        indices.extend(int(i) for i in nonzero)
        data.extend(float(row[i]) for i in nonzero)
        indptr.append(len(indices))
    return {"indptr": indptr, "indices": indices, "data": data}


def _vector(counter: Counter[str], vocab: list[str], seconds: float | None) -> np.ndarray:
    """Count vector over ``vocab``; divide by seconds when rate-normalizing."""
    vec = np.zeros(len(vocab))
    index = {template: i for i, template in enumerate(vocab)}
    for template, count in counter.items():
        position = index.get(template)
        if position is not None:
            vec[position] = count
    if seconds is not None:
        vec /= seconds
    return vec


def _matrices(rows: list[dict[str, Any]], vocab: list[str], rate: bool) -> tuple[np.ndarray, np.ndarray]:
    """Count (rate=False) or duration-normalized rate (rate=True) matrices."""
    train = np.stack([_vector(row["pool"], vocab, row["poolSeconds"] if rate else None) for row in rows])
    test = np.stack([_vector(row["trigger"], vocab, row["triggerSeconds"] if rate else None) for row in rows])
    return train, test


def _im_vocabulary(pool_counters: list[Counter[str]]) -> tuple[list[str], int, int]:
    """Most permissive support tier keeping the IM vocabulary tractable."""
    support: Counter[str] = Counter()
    for counter in pool_counters:
        support.update(counter.keys())
    full_size = len(support)
    for tier in SUPPORT_LADDER:
        vocab = sorted(t for t, n in support.items() if n >= tier)
        if len(vocab) <= IM_VOCAB_CAP:
            return vocab, tier, full_size
    return sorted(t for t, n in support.items() if n >= SUPPORT_LADDER[-1]), SUPPORT_LADDER[-1], full_size


# ------------------------------------------------------------------- driver


def run(metadata_path: Path, runs_root: Path, out_dir: Path, experiment: ExperimentDir | None = None) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    if experiment is not None:
        experiment.write_labels(build_labels(instances))
    corpus_start = time.perf_counter()
    rows = build_rows(instances, runs_root, experiment)
    if not rows:
        raise SystemExit("no usable instances (missing markers or logs)")
    corpus_seconds = time.perf_counter() - corpus_start

    vocab_start = time.perf_counter()
    full_vocab = sorted({tpl for row in rows for tpl in row["pool"]})
    im_vocab, im_tier, full_size = _im_vocabulary([row["pool"] for row in rows])
    vocab_seconds = time.perf_counter() - vocab_start

    matrix_start = time.perf_counter()
    train_rate, test_rate = _matrices(rows, full_vocab, rate=True)
    train_count, test_count = _matrices(rows, full_vocab, rate=False)
    im_train = np.stack([_vector(row["pool"], im_vocab, None) for row in rows])
    im_test = np.stack([_vector(row["trigger"], im_vocab, None) for row in rows])
    matrix_seconds = time.perf_counter() - matrix_start

    fit_start = time.perf_counter()
    pca_model = PCA()
    pca_summary = pca_model.fit(train_rate)
    pca_fit_seconds = time.perf_counter() - fit_start

    fit_start = time.perf_counter()
    im_model = InvariantsMiner(longest_invarant=IM_LONGEST_INVARIANT)
    im_summary = im_model.fit(im_train)
    im_fit_seconds = time.perf_counter() - fit_start

    fit_start = time.perf_counter()
    lc_model = LogClustering()
    lc_summary = lc_model.fit(train_count)
    lc_fit_seconds = time.perf_counter() - fit_start

    fit_start = time.perf_counter()
    iforest = IsolationForest(
        n_estimators=100,
        max_samples="auto",
        contamination=0.03,
        random_state=BOOTSTRAP_SEED,
    )
    iforest.fit(train_rate)
    if_fit_seconds = time.perf_counter() - fit_start

    score_start = time.perf_counter()
    pca_scores = pca_model.score(test_rate)
    pca_score_seconds = time.perf_counter() - score_start
    score_start = time.perf_counter()
    im_scores = im_model.score(im_test)
    im_score_seconds = time.perf_counter() - score_start
    score_start = time.perf_counter()
    lc_scores = lc_model.score(test_count)
    lc_score_seconds = time.perf_counter() - score_start
    score_start = time.perf_counter()
    if_scores = -iforest.decision_function(test_rate)
    if_score_seconds = time.perf_counter() - score_start

    if experiment is not None:
        experiment.note_stage_seconds("corpusScan", corpus_seconds)
        experiment.note_stage_seconds("vocabulary", vocab_seconds)
        experiment.note_stage_seconds("matrices", matrix_seconds)
        experiment.note_method_timing("d2e", "fit", pca_fit_seconds, experiment.save_model("d2e", pickle.dumps(pca_model)))
        experiment.note_method_timing("d2f", "fit", im_fit_seconds, experiment.save_model("d2f", pickle.dumps(im_model)))
        experiment.note_method_timing("d2g", "fit", lc_fit_seconds, experiment.save_model("d2g", pickle.dumps(lc_model)))
        experiment.note_method_timing("d2h", "fit", if_fit_seconds, experiment.save_model("d2h", pickle.dumps(iforest)))
        experiment.note_method_timing("d2e", "score", pca_score_seconds)
        experiment.note_method_timing("d2f", "score", im_score_seconds)
        experiment.note_method_timing("d2g", "score", lc_score_seconds)
        experiment.note_method_timing("d2h", "score", if_score_seconds)
        experiment.write_features(
            full_vocab,
            {
                "trainCount": _csr_rows(train_count),
                "testCount": _csr_rows(test_count),
            },
            {
                "rowOrder": [row["instanceId"] for row in rows],
                "channels": [row["channel"] for row in rows],
                "poolSeconds": [row["poolSeconds"] for row in rows],
                "triggerSeconds": [row["triggerSeconds"] for row in rows],
                "imVocabularyTier": im_tier,
                "imVocabulary": im_vocab,
                "note": "rate matrices are counts / window seconds; IM matrices are counts over imVocabulary",
            },
        )

    results: list[dict[str, Any]] = []
    for i, row in enumerate(rows):
        results.append(
            {
                "instanceId": row["instanceId"],
                "scenarioId": row["scenarioId"],
                "round": row["round"],
                "channel": row["channel"],
                "component": row["component"],
                "markers": row.get("markers") or {},
                "scores": {
                    "d2e": float(pca_scores[i]),
                    "d2f": float(im_scores[i]),
                    "d2g": float(lc_scores[i]),
                    "d2h": float(if_scores[i]),
                    "floor": float(sum(row["trigger"].values())),
                },
            }
        )

    methods = ("d2e", "d2f", "d2g", "d2h", "floor")
    eval_start = time.perf_counter()
    evaluations = [evaluate(results, m) for m in methods]
    eval_seconds = time.perf_counter() - eval_start

    # persisted before the oracle pass so a late failure cannot lose the
    # expensive feature-extraction + fit work
    out_dir.mkdir(parents=True, exist_ok=True)
    write_start = time.perf_counter()
    with (out_dir / "d2-traditional-results.jsonl").open("w", encoding="utf-8") as handle:
        for res in results:
            handle.write(json.dumps(res, sort_keys=True) + "\n")
    if experiment is not None:
        for res in results:
            experiment.write_score_row(res)

    oracle_start = time.perf_counter()
    oracle = t1_oracle(results, runs_root)
    oracle_seconds = time.perf_counter() - oracle_start
    if experiment is not None:
        experiment.note_stage_seconds("evaluations", eval_seconds)
        experiment.note_stage_seconds("t1Oracle", oracle_seconds)
        experiment.note_stage_seconds("artifactWrite", time.perf_counter() - write_start)

    summary = {
        "generatedAt": _now(),
        "instances": len(results),
        "featureSpace": {
            "fullVocabTemplates": full_size,
            "fullVocabUsed": len(full_vocab),
            "imVocabTier": im_tier,
            "imVocabTemplates": len(im_vocab),
            "trainingRows": len(rows),
            "poolSource": "pre-trigger segments of all runs, both channels",
        },
        "pca": pca_summary,
        "im": im_summary,
        "logClustering": lc_summary,
        "evaluations": [{k: v for k, v in ev.items() if k != "perScenarioRounds"} for ev in evaluations],
        "oracle": {k: v for k, v in oracle.items() if k != "perScenarioRounds"},
    }
    (out_dir / "d2-traditional-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# D2 traditional-ML window detection (T2 headline, train-on-normal)",
        "",
        f"Generated {_now()} over {len(results)} instances; training pool = pre-trigger "
        "segments of all runs (both channels); trigger windows excluded from training. "
        "Hyperparameters are upstream defaults, untuned. Vocabulary: full = "
        f"{len(full_vocab)}/{full_size} templates; IM = {len(im_vocab)} templates "
        f"(support >= {im_tier}, tractability cap {IM_VOCAB_CAP}, search depth "
        f"{IM_LONGEST_INVARIANT}). Adaptation notes: benchmark/detection/loglizer_port/.",
        "",
        "| method | hit@0FP | 95% CI | hit@5%FP | AUC | scenarios detected |",
        "|---|---|---|---|---|---|",
    ]
    for ev in evaluations:
        hit = ev.get("hitZeroFP")
        hit_text = "n/a" if hit is None else f"{hit:.1%}"
        ci = ev.get("hitCI95") or [0, 0]
        fpr5 = ev.get("hitFPR5")
        auc = ev.get("auc")
        lines.append(
            f"| {ev['method']} | {hit_text} | {ci[0]:.1%}–{ci[1]:.1%} "
            f"| {'n/a' if fpr5 is None else f'{fpr5:.1%}'} | {'n/a' if auc is None else f'{auc:.3f}'} "
            f"| {ev.get('scenariosDetected', 0)}/{ev.get('scenariosTotal', 0)} |"
        )
    lines.append(
        f"| t1_oracle (dual-channel, reference) | — | — | — | — "
        f"| {oracle['scenariosDetected']}/{oracle['scenariosTotal']} |"
    )
    lines.append("")
    lines.append(f"PCA: {json.dumps(pca_summary, sort_keys=True)}")
    lines.append(f"IM: {json.dumps(im_summary, sort_keys=True)}")
    lines.append(f"LogClustering: {json.dumps(lc_summary, sort_keys=True)}")
    (out_dir / "d2-traditional-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_traditional_ml")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--exp", default=None, help="benchmark specification experiment directory (parent/exp-id); enables the full artifact tier")
    args = parser.parse_args(argv)
    experiment = None
    if args.exp:
        exp_path = Path(args.exp)
        metadata_path = Path(args.metadata)
        config = {
            "family": "d2-traditional",
            "methods": ["d2e", "d2f", "d2g", "d2h", "floor"],
            "bootstrapRounds": 2000,
            "bootstrapSeed": BOOTSTRAP_SEED,
            "fprGrid": [0.0, 0.01, 0.05],
            "imVocabCap": IM_VOCAB_CAP,
            "imLongestInvariant": IM_LONGEST_INVARIANT,
            "imSupportLadder": list(SUPPORT_LADDER),
            "iforestParams": {"n_estimators": 100, "max_samples": "auto", "contamination": 0.03},
            "excludedServices": sorted(DEFAULT_EXCLUDED_SERVICES),
            "args": {k: str(v) for k, v in vars(args).items()},
        }
        corpus_pointer = {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(Path(args.runs_root)),
        }
        experiment = ExperimentDir(exp_path.parent, exp_path.name, config, corpus_pointer)
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.out), experiment=experiment)
    if experiment is not None:
        experiment.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
