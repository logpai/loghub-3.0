"""A8 DecompRCA bridge (benchmark specification): the retrieval-reranking decomposition
of "Where Root Cause Analysis Fails" (NeurIPS 2026) over every completed
d4-rca-family experiment directory.

DecompRCA is NOT a localization method to run — RCAEval (2026-09)
integrated the paper as an EVALUATOR decomposition: per case, is the
ground-truth service retrieved into the candidate set at all
(``retrieval(budget)``) and, among retrieved cases, does the method
rank it top-1 (``rerank(1, budget)``)?  The identity
``accuracy(k) = retrieval(budget) * rerank(k, budget)`` quantifies
WHERE each localization pipeline fails: below-candidate retrieval =
the evidence never pointed at the culprit; low rerank = the culprit
was in the candidate set but structural/other priors outranked it.
That split is the quantitative form of our D4 structural-prior story.

This bridge reads completed benchmark specification d4-rca dirs (scores.jsonl rows
carrying per-service score vectors), resolves each window's ground
truth with d4_rca's own ``resolve_target`` (alias table included), and
feeds the official ``Evaluator`` (RCAEval.benchmark.evaluation)
verbatim. One output dir (family "d4-rca-decomp") whose scores.jsonl
atoms are per (window, method) target-rank records; metrics are
recomputed offline from those.

Pure offline scoring over existing vectors — 240 rows x ~40 services,
single process, no parallelism applies.

Runs on the lab host (RCAEval tree at OA_T4_RCAEVAL_ROOT):

    python3 benchmark/detection/t4_decomp.py \
        --exp-root .runtime/experiments \
        --exp-ids d4-rca,d4-rca-multi,t4-baro,t4-rcaval,t4-chronos-rca, \
t4-torai,t4-mabc-rca,t4-openrca-rca,t4-gos-rca \
        --out t4-decomp
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d4_rca import resolve_target  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

RCAEVAL_ROOT = str(Path(os.environ.get("OA_T4_RCAEVAL_ROOT", ".runtime/third_party_baselines/RCAEval")))
if RCAEVAL_ROOT not in sys.path:
    sys.path.insert(0, RCAEVAL_ROOT)

BUDGETS = (5, 10, 15)


def _load_theirs() -> tuple[type, type]:
    """Import the official Evaluator and Node from the RCAEval tree."""
    try:
        from RCAEval.benchmark.evaluation import Evaluator  # type: ignore[import-not-found] # noqa: PLC0415
        from RCAEval.classes.graph import Node  # type: ignore[import-not-found] # noqa: PLC0415
    except ModuleNotFoundError as exc:
        raise SystemExit(
            f"RCAEval tree not importable ({exc}); set OA_T4_RCAEVAL_ROOT to the "
            "RCAEval checkout") from exc
    return Evaluator, Node


def _read_scores(exp_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in (exp_dir / "scores.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _target_rank(vector: dict[str, float], targets: set[str]) -> int | None:
    """1-based rank of the (single) target in the score-sorted service list."""
    if len(targets) != 1:
        return None
    target = next(iter(targets))
    ranked = sorted(vector.items(), key=lambda kv: (-kv[1], kv[0]))
    for position, (service, _score) in enumerate(ranked, start=1):
        if service == target:
            return position
    return None


def run(exp_root: Path, source_ids: list[str], out_id: str) -> dict[str, Any]:
    Evaluator, Node = _load_theirs()
    source_dirs = [Path(exp_root) / exp_id for exp_id in source_ids]
    for source in source_dirs:
        if not (source / "scores.jsonl").exists():
            raise SystemExit(f"missing scores.jsonl in {source}")
    pointers = {source.name: {"sha256": file_sha256(source / "scores.jsonl")}
                for source in source_dirs}

    evaluators: dict[str, Any] = {}
    rows_out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    skipped_multi_target = 0
    skipped_unresolved_component = 0
    skipped_empty_vector = 0
    for source in source_dirs:
        for row in _read_scores(source):
            component = str(row.get("component") or "")
            for method, vector in (row.get("scores") or {}).items():
                # the same (window, method) can appear in several dirs (baro
                # in t4-baro and t4-rcaval); first source in CLI order wins
                if (str(row["instanceId"]), method) in seen:
                    continue
                if not isinstance(vector, dict) or len(vector) < 2:
                    # one-element vectors (agents reporting a single suspect)
                    # cannot express retrieval — excluded by construction
                    skipped_empty_vector += 1
                    continue
                seen.add((str(row["instanceId"]), method))
                targets = resolve_target(set(vector), component)
                rank = _target_rank(vector, targets)
                if rank is None:
                    if targets:
                        skipped_multi_target += 1
                    else:
                        skipped_unresolved_component += 1
                    continue
                target = next(iter(targets))
                ranked = sorted(vector.items(), key=lambda kv: (-kv[1], kv[0]))
                evaluator = evaluators.setdefault(method, Evaluator(max_k=max(BUDGETS)))
                evaluator.add_case(
                    [Node(service, "unknown") for service, _ in ranked],
                    Node(target, "unknown"),
                    n_candidates=len(vector))
                rows_out.append({
                    "instanceId": str(row["instanceId"]),
                    "scenarioId": str(row.get("scenarioId") or ""),
                    "round": int(row.get("round") or 0),
                    "channel": str(row.get("channel") or ""),
                    "component": component,
                    "scores": {
                        f"{method}/targetRank": float(rank),
                        **{f"{method}/retrieved@{b}": float(rank <= b) for b in BUDGETS},
                    },
                    "diagnostics": {"targetService": target,
                                    "nCandidates": len(vector),
                                    "sourceDir": source.name},
                })

    config = {"family": "d4-rca-decomp", "tier": "T4-non-LLM",
              "methods": sorted(evaluators), "budgets": list(BUDGETS),
              "definition": "accuracy(k) = retrieval(budget) * rerank(k, budget); "
                            "Retrieval@K = truth inside the first K ranked candidates; "
                            "Rerank@1 = among retrieved, truth ranked top-1",
              "scopeNote": "full-universe ranking methods only; agent dirs whose "
                           "vectors carry a single reported suspect are excluded "
                           "(retrieval is undefined over a one-element candidate "
                           "set), and multi-target windows (a component matching "
                           "several compose services, e.g. redis) are skipped",
              "sources": pointers,
              "skippedMultiTarget": skipped_multi_target,
              "skippedUnresolvedComponent": skipped_unresolved_component,
              "skippedSparseVectors": skipped_empty_vector,
              "args": {}}
    out = ExperimentDir(exp_root, out_id, config,
                        {"sources": {k: v["sha256"] for k, v in pointers.items()}},
                        allow_reopen=False)
    labels = json.loads((source_dirs[0] / "labels.json").read_text(encoding="utf-8"))
    out.write_labels(labels)
    for row in rows_out:
        out.write_score_row(row)

    table = ["| method | cases | AC@1 | Retrieval@5 | Retrieval@15 | "
             "Rerank@1@5 | Rerank@1@15 |",
             "|---|---|---|---|---|---|---|"]
    for method in sorted(evaluators):
        ev = evaluators[method]
        table.append(
            f"| {method} | {ev.num} | {_pct(ev.accuracy(1))} "
            f"| {_pct(ev.retrieval(5))} | {_pct(ev.retrieval(15))} "
            f"| {_pct(ev.rerank(1, 5))} | {_pct(ev.rerank(1, 15))} |")
    headline = ("# DecompRCA retrieval-rerank decomposition (benchmark specification scores-only)\n\n"
                "Generated " + _now() + f" from {len(source_ids)} source dirs; "
                "higher Rerank@1 with high Retrieval means the culprit is in "
                "the candidate set but outranked (structural-prior signature).\n\n"
                + "\n".join(table) + "\n")
    out.write_metrics({"perMethod": {
        method: {"cases": ev.num,
                 "accuracy1": ev.accuracy(1),
                 "retrieval5": ev.retrieval(5),
                 "retrieval10": ev.retrieval(10),
                 "retrieval15": ev.retrieval(15),
                 "rerank1at5": ev.rerank(1, 5),
                 "rerank1at10": ev.rerank(1, 10),
                 "rerank1at15": ev.rerank(1, 15)}
        for method, ev in sorted(evaluators.items())}}, headline)
    out.close()
    return {"generatedAt": _now(), "outDir": str(out.path),
            "methods": sorted(evaluators), "cases": len(rows_out),
            "skippedMultiTarget": skipped_multi_target,
            "skippedUnresolvedComponent": skipped_unresolved_component,
            "skippedSparseVectors": skipped_empty_vector}


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _now() -> str:
    from datetime import datetime, timezone  # noqa: PLC0415 - formatting only

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_decomp")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-ids", required=True,
                        help="comma-separated completed d4-rca-family dirs")
    parser.add_argument("--out", default="t4-decomp")
    args = parser.parse_args(argv)
    source_ids = [s.strip() for s in args.exp_ids.split(",") if s.strip()]
    print(json.dumps(run(Path(args.exp_root), source_ids, args.out), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
