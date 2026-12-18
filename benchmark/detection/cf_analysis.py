"""CF analysis: original-vs-rewired localization comparison.

Reads four benchmark specification experiment dirs and reports, per method and condition:
AC@1 / AC@3 / Avg@5 / fixed-window AC@1 (bias), plus where the topology
hub moved (cf-compose-summary.json) and whether the healthy-window
bias FOLLOWED the hub (the causal signature of prior-following).

    python3 benchmark/detection/cf_analysis.py \
        --orig-d4 .runtime/experiments/d4-rca \
        --cf-d4 .runtime/experiments/cf-d4 \
        --orig-mabc .runtime/experiments/t4-mabc-rca \
        --cf-mabc .runtime/experiments/cf-mabc-rca \
        --compose-summary /root/cf-compose/cf-compose-summary.json \
        --out .runtime/experiments/cf-analysis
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

from benchmark.detection.d4_rca import resolve_target  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402


def _read_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    bad = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            # rare shared-dir append interleaving (32 shards, ~10 min windows):
            # a merged/partial line is skipped and disclosed, not fatal
            bad += 1
    if bad:
        print(f"note: skipped {bad} unparseable score lines in {path}", flush=True)
    return rows


def _condition_metrics(rows: list[dict[str, Any]]) -> dict[str, dict[str, float | None]]:
    """Per method: AC@1/AC@3/Avg@5 over vulnerable windows + fixed AC@1 bias."""
    per_method: dict[str, dict[str, list[tuple[int, int]]]] = {}
    for row in rows:
        component = str(row.get("component") or "")
        is_vuln = row.get("channel") == "current"
        for method, vector in (row.get("scores") or {}).items():
            if not isinstance(vector, dict) or not vector:
                continue
            targets = resolve_target(set(vector), component)
            if len(targets) != 1:
                continue
            target = next(iter(targets))
            ranked = sorted(vector.items(), key=lambda kv: (-kv[1], kv[0]))
            order = [name for name, _ in ranked]
            rank = order.index(target) + 1 if target in order else None
            bucket = per_method.setdefault(method, {"v": [], "f": []})
            bucket["v" if is_vuln else "f"].append((rank or 10**6, 10**6))
    metrics: dict[str, dict[str, float | None]] = {}
    for method, buckets in per_method.items():
        def ac(k: int, rows_: list[tuple[int, int]]) -> float | None:
            if not rows_:
                return None
            return sum(1 for rank, _cap in rows_ if rank <= k) / len(rows_)
        metrics[method] = {
            "vulnAC1": ac(1, buckets["v"]), "vulnAC3": ac(3, buckets["v"]),
            "vulnAvg5": sum(filter(None, (ac(k, buckets["v"]) for k in (1, 2, 3, 4, 5)))) / 5,
            "vulnCases": len(buckets["v"]),
            "fixedAC1": ac(1, buckets["f"]), "fixedCases": len(buckets["f"]),
        }
    return metrics


def _mcnemar(orig_rows: list[dict[str, Any]], cf_rows: list[dict[str, Any]],
             method: str, runs_root: Path | None = None) -> dict[str, Any] | None:
    """Paired McNemar (exact binomial) on vulnerable-window hits, original
    vs rewired, over the shared instanceIds. Full-universe vectors score by
    rank<=1; sparse single-suspect vectors (agents) score by set membership
    against the log-stem universe."""
    from math import comb

    def hits(rows: list[dict[str, Any]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for row in rows:
            if row.get("channel") != "current":
                continue
            component = str(row.get("component") or "")
            vector = (row.get("scores") or {}).get(method)
            if not isinstance(vector, dict) or not vector:
                continue
            instance_id = str(row["instanceId"])
            if len(vector) <= 1 and runs_root is not None:
                universe = {p.stem for p in
                            (runs_root / instance_id / "evidence" / "logs").glob("*.log")}
                targets = resolve_target(universe, component)
                named = set(vector)
                out[instance_id] = int(bool(targets & named))
                continue
            targets = resolve_target(set(vector), component)
            if len(targets) != 1:
                continue
            target = next(iter(targets))
            ranked = sorted(vector.items(), key=lambda kv: (-kv[1], kv[0]))
            out[instance_id] = int(target in [n for n, _ in ranked[:1]])
        return out

    a, bmap = hits(orig_rows), hits(cf_rows)
    shared = set(a) & set(bmap)
    both = sum(1 for iid in shared if a[iid] and bmap[iid])
    only_orig = sum(1 for iid in shared if a[iid] and not bmap[iid])
    only_cf = sum(1 for iid in shared if bmap[iid] and not a[iid])
    n = only_orig + only_cf
    if n == 0:
        return None
    p = sum(comb(n, k) for k in range(0, min(only_orig, only_cf) + 1)) / 2 ** n * 2
    return {"sharedWindows": len(shared), "bothHit": both,
            "onlyOrig": only_orig, "onlyCf": only_cf,
            "pTwoSided": min(1.0, p)}


def _agent_metrics(rows: list[dict[str, Any]], runs_root: Path) -> dict[str, dict[str, float | None]]:
    """Sparse-vector (single-suspect) agent rows: hit under SET semantics
    against the full log-stem universe (the same universe the bridge used),
    plus the fixed-window suspect distribution for the hub-following check."""
    per_method: dict[str, dict[str, Any]] = {}
    for row in rows:
        instance_id = str(row["instanceId"])
        universe = {p.stem for p in
                    (runs_root / instance_id / "evidence" / "logs").glob("*.log")}
        if not universe:
            continue
        targets = resolve_target(universe, str(row.get("component") or ""))
        if not targets:
            continue
        for method, vector in (row.get("scores") or {}).items():
            suspects = {name for name, value in (vector or {}).items() if value}
            hit_v = int(bool(targets & suspects)) if row.get("channel") == "current" else None
            hit_f = int(bool(targets & suspects)) if row.get("channel") == "referenceFixed" else None
            bucket = per_method.setdefault(method, {"v": [], "f": [], "suspects": []})
            if hit_v is not None:
                bucket["v"].append((hit_v, 0))
            if hit_f is not None:
                bucket["f"].append((hit_f, 0))
            if row.get("channel") == "referenceFixed":
                bucket["suspects"].extend(suspects)
    metrics: dict[str, dict[str, float | None]] = {}
    for method, buckets in per_method.items():
        def hit_rate(rows_: list[tuple[int, int]]) -> float | None:
            if not rows_:
                return None
            return sum(rank for rank, _ in rows_) / len(rows_)
        suspect_dist = _top_distribution(buckets.get("suspects", []))
        entry: dict[str, Any] = {
            "vulnAC1": hit_rate(buckets["v"]), "vulnCases": len(buckets["v"]),
            "fixedAC1": hit_rate(buckets["f"]), "fixedCases": len(buckets["f"]),
        }
        if suspect_dist:
            entry["fixedSuspects"] = suspect_dist
        metrics[method] = entry
    return metrics


def _top_distribution(values: list[str], keep: int = 3) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1])[:keep])


def run(orig_d4: Path, cf_d4: Path, orig_mabc: Path, cf_mabc: Path,
        compose_summary: Path | None, out: Path, runs_root: Path) -> dict[str, Any]:
    orig_d4_rows = _read_rows(orig_d4 / "scores.jsonl")
    cf_d4_rows = _read_rows(cf_d4 / "scores.jsonl")
    orig_mabc_rows = _read_rows(orig_mabc / "scores.jsonl")
    cf_mabc_rows = _read_rows(cf_mabc / "scores.jsonl")
    conditions: dict[str, dict[str, Any]] = {
        "d4-orig": _condition_metrics(orig_d4_rows),
        "d4-rewired": _condition_metrics(cf_d4_rows),
        "mabc-orig": _agent_metrics(orig_mabc_rows, runs_root),
        "mabc-rewired": _agent_metrics(cf_mabc_rows, runs_root),
    }
    mcnemar = {
        "d4_graph": _mcnemar(orig_d4_rows, cf_d4_rows, "d4_graph"),
        "d4_errkey_control": _mcnemar(orig_d4_rows, cf_d4_rows, "d4_errkey"),
        "t4_mabc": _mcnemar(orig_mabc_rows, cf_mabc_rows, "t4_mabc", runs_root),
    }
    hub_info: dict[str, Any] = {}
    if compose_summary and Path(compose_summary).exists():
        hub_info = json.loads(Path(compose_summary).read_text(encoding="utf-8"))

    methods = sorted({m for cond in conditions.values() for m in cond})
    table = ["| method | condition | cases | AC@1 | AC@3 | Avg@5 | fixed AC@1 (bias) |",
             "|---|---|---|---|---|---|---|"]
    for method in methods:
        for cond_name in ("d4-orig", "d4-rewired", "mabc-orig", "mabc-rewired"):
            m = conditions[cond_name].get(method)
            if m is None:
                continue
            suspects = m.get("fixedSuspects")
            suffix = (" | suspects: " + ", ".join(f"{k}:{v}" for k, v in suspects.items())) if suspects else ""
            table.append(
                f"| {method} | {cond_name} | {m['vulnCases']} | {_pct(m['vulnAC1'])} "
                f"| {_pct(m.get('vulnAC3'))} | {_pct(m.get('vulnAvg5'))} | {_pct(m['fixedAC1'])} |"
                + suffix)

    headline = (
        "# CF topology-rewiring counterfactual\n\n"
        "Generated " + _now() + ". Structure moved (labels intact); the topology-based "
        "localizer should collapse and the healthy-window bias should follow the NEW hub. "
        "Content-based methods are the unchanged controls.\n\n"
        + (f"hub: {hub_info.get('hubBefore')} -> {hub_info.get('hubAfter')}\n\n" if hub_info else "")
        + "\n".join(table)
        + "\n\nPaired McNemar (exact, two-sided, vulnerable windows):\n\n"
        + json.dumps(mcnemar, indent=2, sort_keys=True) + "\n")
    out.mkdir(parents=True, exist_ok=True)
    config = {"family": "cf-analysis", "tier": "analysis",
              "conditions": list(conditions), "hub": hub_info, "args": {}}
    exp = ExperimentDir(out, "cf-analysis", config,
                        {"sources": {p.name: {"path": str(p)} for p in
                                     (orig_d4, cf_d4, orig_mabc, cf_mabc)}})
    metrics = {"perCondition": conditions, "mcnemar": mcnemar}
    exp.write_metrics(metrics, headline)
    exp.close()
    return {"generatedAt": _now(), "outDir": str(exp.path),
            "table": table, "hub": hub_info}


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cf_analysis")
    parser.add_argument("--orig-d4", required=True)
    parser.add_argument("--cf-d4", required=True)
    parser.add_argument("--orig-mabc", required=True)
    parser.add_argument("--cf-mabc", required=True)
    parser.add_argument("--compose-summary", default="/root/cf-compose/cf-compose-summary.json")
    parser.add_argument("--out", default=str(ROOT / ".runtime" / "experiments" / "cf-analysis"))
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    args = parser.parse_args(argv)
    summary = run(Path(args.orig_d4), Path(args.cf_d4), Path(args.orig_mabc),
                  Path(args.cf_mabc), Path(args.compose_summary), Path(args.out),
                  Path(args.runs_root))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
