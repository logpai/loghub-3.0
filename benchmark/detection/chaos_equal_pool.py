"""equal negative-pool sensitivity check for the chaos positive control.

The matched-collection reference has 3 fixed windows per scenario (36 negatives) while the
chaos corpus has 9 shams per scenario (108). Fewer negatives give lower 0-FP thresholds, which
inflates the reference hit rate. This script subsamples the chaos shams to 3 per scenario,
recomputes every threshold (all fused members, per-service m_percal thresholds) from that pool,
and compares pooled base-5 Hit@0-FP with the unchanged reference results (scenario-level
sign-flip test). Descriptive only (pre-registration Addendum B).

    python3 benchmark/detection/chaos_equal_pool.py \
        --chaos-metadata .runtime/dataset-chaos/metadata.jsonl \
        --chaos-exp-root .runtime/experiments/chaos-control \
        --ref-metadata .runtime/dataset-chaos-ref/metadata.jsonl \
        --ref-exp-root .runtime/experiments/chaos-control/ref \
        --out /tmp/chaos-control/snapshots/equal-pool.json --draws 200
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
import argparse
import json
import random
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.chaos_eval import (  # noqa: E402
    BASE_CONDITIONS,
    DETECT_SPECS,
    FUSED,
    FUSED_V3,
    PERCAL,
    RCA_SPECS,
    _cond_index,
    _member_scores,
    _numeric_score,
    evaluate_reference_detection,
    fuse_scores,
    load_chaos_corpus,
    load_reference_corpus,
    paired_sign_flip,
    ref_exp_id,
    with_addendum_a,
)

METHODS = (FUSED_V3, FUSED, PERCAL)


def _hits(rows: list[dict[str, Any]], scores: dict[str, dict[str, Any]], method: str) -> dict[str, Any]:
    """Pooled base-5 hit rate at the 0-FP threshold of the given rows' negatives."""
    negs: list[float] = []
    pos_by_scen: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        srow = scores.get(str(row.get("instanceId")))
        value = None if srow is None else _numeric_score(srow, method)
        if value is None:
            continue
        if row.get("channel") == "referenceFixed":
            negs.append(value)
        elif row.get("channel") == "current" and _cond_index(row) in BASE_CONDITIONS:
            pos_by_scen[str(row.get("scenarioId"))].append(value)
    t0 = max(negs)
    flat = [v for vals in pos_by_scen.values() for v in vals]
    per_scen = {s: sum(1 for v in vals if v > t0) / len(vals) for s, vals in pos_by_scen.items()}
    return {"hit0fp": sum(1 for v in flat if v > t0) / len(flat), "perScenario": per_scen}


def draw_scores(
    rows: list[dict[str, Any]], members: dict[str, dict[str, dict[str, Any]]]
) -> dict[str, dict[str, dict[str, Any]]]:
    """fused_v2, fused_v3 and m_percal score rows computed on the given rows' negatives only."""
    fused2, _ = fuse_scores(rows, members)
    extended, fused3, _ = with_addendum_a(rows, members)
    return {FUSED: fused2, FUSED_V3: fused3, PERCAL: extended.get(PERCAL, {})}


def subsample(rows: list[dict[str, Any]], per_scenario: int, rng: random.Random) -> list[dict[str, Any]]:
    shams: dict[str, list[dict[str, Any]]] = defaultdict(list)
    keep: list[dict[str, Any]] = []
    for row in rows:
        if row.get("channel") == "referenceFixed":
            shams[str(row.get("scenarioId"))].append(row)
        else:
            keep.append(row)
    for scen in sorted(shams):
        pool = sorted(shams[scen], key=lambda r: str(r.get("instanceId")))
        keep.extend(rng.sample(pool, min(per_scenario, len(pool))))
    return keep


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[int(round(q * (len(ordered) - 1)))]


def run(
    chaos_meta: Path, chaos_exp_root: Path, ref_meta: Path, ref_exp_root: Path,
    draws: int, per_scenario: int, seed: int,
) -> dict[str, Any]:
    rows, _ = load_chaos_corpus(chaos_meta)
    scen_set = {str(r.get("scenarioId")) for r in rows}
    ref_rows, _ = load_reference_corpus(ref_meta, scen_set)
    skipped: list[str] = []
    members = _member_scores(chaos_exp_root, "std", {}, skipped)
    ref_map = {e: ref_exp_id(e) for e, _m in (*DETECT_SPECS, *RCA_SPECS)}
    ref_members = _member_scores(ref_exp_root, None, ref_map, skipped)
    ref_scores = draw_scores(ref_rows, ref_members)
    ref_res = {m: evaluate_reference_detection(ref_rows, ref_scores[m], m, seed) for m in METHODS}

    full = draw_scores(rows, members)
    full_hits = {m: _hits(rows, full[m], m)["hit0fp"] for m in METHODS}

    rng = random.Random(seed)
    per_method: dict[str, dict[str, list[float]]] = {
        m: {"hit": [], "gap": [], "p": []} for m in METHODS
    }
    for _ in range(draws):
        sub = subsample(rows, per_scenario, rng)
        scores = draw_scores(sub, members)
        for m in METHODS:
            ref = ref_res[m]
            if ref is None:
                continue
            res = _hits(sub, scores[m], m)
            test = paired_sign_flip(res["perScenario"], ref["perScenarioHit0fp"])
            per_method[m]["hit"].append(res["hit0fp"])
            per_method[m]["gap"].append(res["hit0fp"] - float(ref["hit0fp"]))
            per_method[m]["p"].append(float(test["p"]))
    summary: dict[str, Any] = {
        "draws": draws, "perScenario": per_scenario, "seed": seed,
        "negativesPerDraw": per_scenario * len(scen_set), "skippedExperiments": sorted(set(skipped)),
        "methods": {},
    }
    for m in METHODS:
        vals = per_method[m]
        ref_m = ref_res[m]
        if not vals["hit"] or ref_m is None:
            summary["methods"][m] = None
            continue
        summary["methods"][m] = {
            "chaosHitFullPool": full_hits[m],
            "refHit": float(ref_m["hit0fp"]),
            "chaosHit": {"median": statistics.median(vals["hit"]),
                         "p2.5": _pct(vals["hit"], 0.025), "p97.5": _pct(vals["hit"], 0.975)},
            "gap": {"median": statistics.median(vals["gap"]),
                    "p2.5": _pct(vals["gap"], 0.025), "p97.5": _pct(vals["gap"], 0.975)},
            "signFlipP": {"median": statistics.median(vals["p"]),
                          "p2.5": _pct(vals["p"], 0.025), "p97.5": _pct(vals["p"], 0.975)},
            "fractionP<0.05": sum(1 for p in vals["p"] if p < 0.05) / len(vals["p"]),
        }
    return summary


def render(summary: dict[str, Any]) -> str:
    lines = [
        "# equal negative-pool sensitivity check",
        "",
        f"{summary['draws']} draws, {summary['perScenario']} shams per scenario "
        f"({summary['negativesPerDraw']} negatives, = reference pool), seed {summary['seed']}.",
        "",
        "| method | chaos hit (full 108-sham pool) | chaos hit, equal pool: median [2.5, 97.5] | "
        "reference hit | gap: median [2.5, 97.5] | sign-flip p: median [2.5, 97.5] | draws p<0.05 |",
        "|---|---|---|---|---|---|---|",
    ]
    for m, r in summary["methods"].items():
        if r is None:
            lines.append(f"| {m} | n/a | n/a | n/a | n/a | n/a | n/a |")
            continue
        h, g, p = r["chaosHit"], r["gap"], r["signFlipP"]
        lines.append(
            f"| {m} | {r['chaosHitFullPool'] * 100:.1f}% | {h['median'] * 100:.1f}% "
            f"[{h['p2.5'] * 100:.1f}, {h['p97.5'] * 100:.1f}] | {r['refHit'] * 100:.1f}% | "
            f"{g['median'] * 100:+.1f}pp [{g['p2.5'] * 100:+.1f}, {g['p97.5'] * 100:+.1f}] | "
            f"{p['median']:.4f} [{p['p2.5']:.4f}, {p['p97.5']:.4f}] | {r['fractionP<0.05'] * 100:.0f}% |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--chaos-metadata", required=True)
    ap.add_argument("--chaos-exp-root", required=True)
    ap.add_argument("--ref-metadata", required=True)
    ap.add_argument("--ref-exp-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--draws", type=int, default=200)
    ap.add_argument("--per-scenario", type=int, default=3)
    ap.add_argument("--seed", type=int, default=20261201)
    args = ap.parse_args(argv)
    summary = run(Path(args.chaos_metadata), Path(args.chaos_exp_root), Path(args.ref_metadata),
                  Path(args.ref_exp_root), args.draws, args.per_scenario, args.seed)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(render(summary), encoding="utf-8")
    print(render(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
