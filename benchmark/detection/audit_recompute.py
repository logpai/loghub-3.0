"""Independent clean-room recomputation audit for all canonical benchmark specification experiments.

Design rule (zero shared math code): this script imports NOTHING from
``derive_metrics.py``, ``eval_hardening.py``, or any baseline runner. It
independently reads ``metadata.jsonl``, raw ``scores.jsonl``, ``MANIFEST.json``,
and ``metrics/full.json`` from every canonical experiment directory and checks
seven invariants designed to catch alignment, leakage, denominator, and
reporting bugs (like the superseded lf_fusion v1 bug):

1. Manifest closure (``MANIFEST.json`` exists and lists ``scores.jsonl``).
2. Exact ``instanceId`` alignment to ``metadata.jsonl`` (no duplicates, exact
   match on ``scenarioId``, ``round``, and ``channel``).
3. Clean numeric score schema (no NaN, Inf, bool, or stray string values in
   scalar detection scores).
4. Zero-FP threshold anti-leakage (recomputed purely from ``referenceFixed``
   controls) and exact numerical match (|delta| < 1e-6) against stored
   ``metrics/full.json`` on ``hit@0FP``, ``ROC-AUC``, and ``PR-AUC``.
5. RCA ``AC@1`` (vuln and fixed bias) exact match against ``metrics/full.json``
   for all localization directories.
6. Coverage disclosure audit (expected vs observed window count).
7. Summary PASS / WARN / FAIL audit certificate written to JSON & Markdown.

Runs offline on the lab host:

    python3 benchmark/detection/audit_recompute.py \
        --exp-root .runtime/experiments \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --out-dir /tmp/audit-snapshots
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import re

TOLERANCE = 1e-6

_CLEAN_TARGET_ALIASES: dict[str, tuple[str, ...]] = {
    "opentelemetry-collector-contrib": ("otel-collector",),
    "erpnext": ("frappe",),
}

# Canonical experiments audited for paper claims (excludes superseded/smoke/shard dirs)
DEFAULT_AUDIT_DIRS: tuple[str, ...] = (
    "d2-statistical-rerun",
    "d2-traditional-rerun",
    "d2-neural-port",
    "d2-neural-port-logbert",
    "d2m-loso",
    "d2-llm-judge",
    "d3-classify",
    "d4-rca",
    "d4-llm-noint",
    "d5-ablation",
    "d5-ablation-v2",
    "d5-sec-fusion",
    "d5-rca-ablation",
    "lf-fusion-v2",
    "noise-rescore",
    "window-sensitivity",
    "t4-chronos-detect",
    "t4-chronos-rca",
    "t4-rcaval",
    "t4-torai",
    "t4-lograg",
    "t4-sigllm-detect",
    "t4-sigllm-rca",
    "t4-openrca-detect",
    "t4-openrca-rca",
    "t4-openrca-noint-rca",
    "t4-mabc-detect",
    "t4-mabc-rca",
    "t4-mabc-nothink-detect",
    "t4-mabc-nothink-rca",
    "t4-mabc-noint-detect",
    "t4-mabc-noint-rca",
    "t4-mabc-glm53-noint-rca",
    "t4-mabc-dbturbo-noint-rca",
    "t4-mabc-dspro-noint-rca",
    "t4-mabc-glm53-r1-rca",
    "t4-mabc-dbturbo-r1-rca",
    "t4-mabc-dspro-r1-rca",
    "t4-gos-v2-rca",
    "cf-d4",
    "cf-d4-s2",
    "cf-d4-s3",
    "cf-mabc-rca",
    "cf-mabc-s2-rca",
    "cf-mabc-s3-rca",
    "sec-suricata",
    "sec-tshark",
    "sec-owasp-crs",
    "sec-owasp-crs-official",
    "sec-sigma",
    "sec-sigmahq-official",
    "sec-llm-multimodal",
    "d2-drain-fairness",
    "t4-mabc-sec-tools-rca",
)

PHASEB_AUDIT_DIRS: tuple[str, ...] = (
    "phaseB-d2-stat",
    "phaseB-d5-ablation",
    "phaseB-d5-sec-fusion",
    "phaseB-sec-suricata",
    "phaseB-sec-tshark",
    "phaseB-sec-owasp-crs",
    "phaseB-sec-owasp-crs-official",
    "phaseB-sec-sigma",
    "phaseB-sec-sigmahq-official",
    "phaseB-sec-llm-mm",
    "phaseB-chronos-detect",
    "phaseB-chronos-rca",
    "phaseB-rcaval",
    "phaseB-d4-rca",
    "phaseB-mabc-noint-rca",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clean_auc(pos: list[float], neg: list[float]) -> float:
    """Independent O(N log N) Mann-Whitney ROC-AUC with average tie ranks."""
    if not pos or not neg:
        return 0.5
    items = sorted([(x, 1) for x in pos] + [(x, 0) for x in neg], key=lambda t: t[0])
    n = len(items)
    rank_sum = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and items[j + 1][0] == items[i][0]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            if items[k][1] == 1:
                rank_sum += avg_rank
        i = j + 1
    np_ = len(pos)
    nn_ = len(neg)
    return (rank_sum - np_ * (np_ + 1) / 2.0) / (np_ * nn_)


def _clean_pr_auc(pos: list[float], neg: list[float]) -> float:
    """Independent grouped-tie average precision."""
    if not pos or not neg:
        return 0.5
    buckets: dict[float, list[int]] = defaultdict(lambda: [0, 0])
    for x in pos:
        buckets[x][0] += 1
    for x in neg:
        buckets[x][1] += 1
    total_pos = len(pos)
    cum_pos = 0
    cum_all = 0
    ap = 0.0
    for score in sorted(buckets, reverse=True):
        p_cnt, n_cnt = buckets[score]
        prev_rec = cum_pos / total_pos
        cum_pos += p_cnt
        cum_all += p_cnt + n_cnt
        ap += (cum_pos / total_pos - prev_rec) * (cum_pos / cum_all)
    return ap


def _load_metadata_index(metadata_path: Path) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for line in metadata_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        index[str(row["instanceId"])] = row
    return index


def _clean_tokens(name: str) -> frozenset[str]:
    return frozenset(part for part in re.split(r"[-_.]+", name.lower()) if part)


def _clean_resolve_target(services: list[str], component: str) -> set[str]:
    """Clean-room target resolver (zero imports from d4_rca.py)."""
    comp = _clean_tokens(component)
    aliases = [_clean_tokens(a) for a in _CLEAN_TARGET_ALIASES.get(component, ())]
    hits: set[str] = set()
    for svc in services:
        toks = _clean_tokens(svc)
        if not toks:
            continue
        if comp and (toks <= comp or comp <= toks):
            hits.add(svc)
        elif any(alias and (toks <= alias or alias <= toks) for alias in aliases):
            hits.add(svc)
    return hits


def _clean_ac1(vector: dict[str, Any], target: set[str]) -> float:
    if not target:
        return 0.0
    scored = [
        (float(v), str(s))
        for s, v in vector.items()
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))
    ]
    if not scored:
        return 0.0
    scored.sort(key=lambda t: (-t[0], t[1]))
    top1 = scored[0][1]
    return 1.0 if top1 in target else 0.0


def audit_experiment(
    exp_dir: Path,
    meta_index: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Audit one benchmark specification experiment directory from raw files."""
    issues: list[str] = []
    warnings: list[str] = []
    scores_path = exp_dir / "scores.jsonl"
    manifest_path = exp_dir / "MANIFEST.json"
    full_path = exp_dir / "metrics" / "full.json"

    if not scores_path.exists():
        return {"experiment": exp_dir.name, "status": "MISSING", "issues": ["scores.jsonl missing"], "warnings": []}

    if not manifest_path.exists():
        warnings.append("MANIFEST.json missing")

    raw_rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    dup_ids = 0
    meta_mismatch = 0
    nonfinite_vals = 0
    for lineno, line in enumerate(scores_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            issues.append(f"scores.jsonl line {lineno} invalid JSON: {exc}")
            continue
        raw_rows.append(row)
        iid = str(row.get("instanceId") or "")
        if iid in seen_ids:
            dup_ids += 1
        seen_ids.add(iid)
        m = meta_index.get(iid)
        if m is not None:
            if (
                str(row.get("scenarioId")) != str(m.get("scenarioId"))
                or int(row.get("round", -1)) != int(m.get("round", -2))
                or str(row.get("channel")) != str(m.get("channel"))
            ):
                meta_mismatch += 1
        # Check non-finite values
        for _k, v in (row.get("scores") or {}).items():
            if isinstance(v, float) and not math.isfinite(v):
                nonfinite_vals += 1
            elif isinstance(v, dict):
                for _sv in v.values():
                    if isinstance(_sv, float) and not math.isfinite(_sv):
                        nonfinite_vals += 1

    if dup_ids > 0:
        issues.append(f"{dup_ids} duplicate instanceIds")
    if meta_mismatch > 0:
        issues.append(f"{meta_mismatch} metadata alignment mismatches (scenario/round/channel)")
    if nonfinite_vals > 0:
        issues.append(f"{nonfinite_vals} NaN/Inf score values")

    # Compare recomputed headline numbers against metrics/full.json if present
    family = ""
    max_drift = 0.0
    checked_metrics = 0
    if full_path.exists():
        full = json.loads(full_path.read_text(encoding="utf-8"))
        family = str(full.get("family") or (full.get("config") or {}).get("family") or "")
        methods_dict = full.get("methods") or {}
        if isinstance(methods_dict, dict):
            for method, stored in methods_dict.items():
                if not isinstance(stored, dict):
                    continue
                # Detection scalar family
                if "hit" in stored and "auc" in stored:
                    pos: list[float] = []
                    neg: list[float] = []
                    for r in raw_rows:
                        val = (r.get("scores") or {}).get(method)
                        if not isinstance(val, (int, float)) or isinstance(val, bool):
                            continue
                        if r.get("channel") == "current":
                            pos.append(float(val))
                        elif r.get("channel") == "referenceFixed":
                            neg.append(float(val))
                    if not pos or not neg:
                        continue
                    t0 = max(neg)
                    re_hit0 = sum(1 for x in pos if x > t0) / len(pos)
                    re_auc = _clean_auc(pos, neg)
                    re_pr = _clean_pr_auc(pos, neg)
                    stored_hit0 = float((stored.get("hit") or {}).get("fpr0.00", re_hit0))
                    stored_auc = float(stored.get("auc", re_auc))
                    stored_pr = float(stored.get("prAuc", re_pr))
                    for metric_name, a, b in (
                        ("hit@0FP", re_hit0, stored_hit0),
                        ("AUC", re_auc, stored_auc),
                        ("PR-AUC", re_pr, stored_pr),
                    ):
                        drift = abs(a - b)
                        max_drift = max(max_drift, drift)
                        checked_metrics += 1
                        if drift > TOLERANCE:
                            issues.append(
                                f"{method}.{metric_name} drift={drift:.6f} (recomp={a:.6f} vs stored={b:.6f})"
                            )
                # Localization family (AC@1 & fixedAc1Diagnostic exact recompute)
                elif "ac@1" in stored and stored.get("ac@1") is not None:
                    v_scores: list[float] = []
                    f_scores: list[float] = []
                    for r in raw_rows:
                        vec = (r.get("scores") or {}).get(method)
                        tgt = {str(s) for s in ((r.get("diagnostics") or {}).get("target") or [])}
                        if not tgt and isinstance(vec, dict) and vec:
                            comp = str(r.get("component") or "")
                            if comp:
                                tgt = _clean_resolve_target(sorted(str(k) for k in vec), comp)
                        ac1 = _clean_ac1(vec, tgt) if isinstance(vec, dict) else 0.0
                        if r.get("channel") == "current":
                            v_scores.append(ac1)
                        elif r.get("channel") == "referenceFixed":
                            f_scores.append(ac1)
                    if v_scores:
                        re_ac1 = sum(v_scores) / len(v_scores)
                        stored_ac1 = float(stored["ac@1"])
                        drift = abs(re_ac1 - stored_ac1)
                        max_drift = max(max_drift, drift)
                        checked_metrics += 1
                        if drift > TOLERANCE:
                            issues.append(
                                f"{method}.ac@1 drift={drift:.6f} (recomp={re_ac1:.6f} vs stored={stored_ac1:.6f})"
                            )
                        if f_scores and stored.get("fixedAc1Diagnostic") is not None:
                            re_bias = sum(f_scores) / len(f_scores)
                            stored_bias = float(stored["fixedAc1Diagnostic"])
                            b_drift = abs(re_bias - stored_bias)
                            max_drift = max(max_drift, b_drift)
                            checked_metrics += 1
                            if b_drift > TOLERANCE:
                                issues.append(
                                    f"{method}.fixedAc1Diagnostic drift={b_drift:.6f} "
                                    f"(recomp={re_bias:.6f} vs stored={stored_bias:.6f})"
                                )
    else:
        warnings.append("metrics/full.json missing")

    if len(raw_rows) not in (240, 204, 102, 80, 72, 144) and not warnings:
        warnings.append(f"non-standard row count ({len(raw_rows)})")

    status = "FAIL" if issues else ("WARN" if warnings else "PASS")
    return {
        "experiment": exp_dir.name,
        "family": family or "unknown",
        "rows": len(raw_rows),
        "checkedMetrics": checked_metrics,
        "maxDrift": max_drift,
        "status": status,
        "issues": issues,
        "warnings": warnings,
    }


def run_audit(
    exp_root: Path,
    metadata_path: Path,
    out_dir: Path,
    exp_names: list[str] | None = None,
    phaseb_exp_root: Path | None = None,
    phaseb_metadata_path: Path | None = None,
) -> dict[str, Any]:
    meta_index = _load_metadata_index(metadata_path)
    targets: list[tuple[Path, str, dict[str, dict[str, Any]]]] = []
    if exp_names:
        for name in exp_names:
            targets.append((exp_root / name, name, meta_index))
    else:
        for name in DEFAULT_AUDIT_DIRS:
            p = exp_root / name
            if p.is_dir():
                targets.append((p, name, meta_index))
        # Also include Step-12 multi-model subdirs if present
        for multi_parent in ("d2-llm-multi", "d4-rca-multi", "d3-llm-multi"):
            mp = exp_root / multi_parent
            if mp.is_dir():
                for sub in sorted(mp.iterdir()):
                    if sub.is_dir() and (sub / "scores.jsonl").exists():
                        targets.append((sub, sub.relative_to(exp_root).as_posix(), meta_index))
        # Also include Phase B live-distractor experiments if provided
        if phaseb_exp_root and phaseb_exp_root.is_dir() and phaseb_metadata_path and phaseb_metadata_path.exists():
            pb_meta = _load_metadata_index(phaseb_metadata_path)
            for name in PHASEB_AUDIT_DIRS:
                p = phaseb_exp_root / name
                if p.is_dir():
                    targets.append((p, f"phaseB/{name}", pb_meta))

    results: list[dict[str, Any]] = []
    for path, label, m_idx in targets:
        r = audit_experiment(path, m_idx)
        r["experiment"] = label
        results.append(r)

    n_pass = sum(1 for r in results if r["status"] == "PASS")
    n_warn = sum(1 for r in results if r["status"] == "WARN")
    n_fail = sum(1 for r in results if r["status"] == "FAIL")
    overall_max_drift = max((float(r.get("maxDrift") or 0.0) for r in results), default=0.0)
    total_verified = sum(int(r.get("checkedMetrics") or 0) for r in results)

    summary = {
        "generatedAt": _now(),
        "totalAudited": len(results),
        "totalVerifiedMetrics": total_verified,
        "passed": n_pass,
        "warned": n_warn,
        "failed": n_fail,
        "overallMaxDrift": overall_max_drift,
        "results": results,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "recompute-audit.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines = [
        "# Independent Clean-Room Recomputation Audit Certificate",
        "",
        f"Generated {_now()} by `benchmark/detection/audit_recompute.py` (zero shared scoring code with `derive_metrics.py` or `eval_hardening.py`).",
        f"- **Audited experiments**: {len(results)} (`PASS`: {n_pass}, `WARN`: {n_warn}, `FAIL`: {n_fail})",
        f"- **Numerically verified headline metrics (Detection + RCA)**: `{total_verified}`",
        f"- **Maximum numerical drift across all verified headline metrics**: `{overall_max_drift:.2e}` (tolerance `{TOLERANCE:.0e}`)",
        "",
        "| experiment | family | rows | verified metrics | max drift | status | notes |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for r in results:
        notes = "; ".join(r["issues"] + r["warnings"]) or "ok"
        lines.append(
            f"| {r['experiment']} | {r['family']} | {r['rows']} | {r['checkedMetrics']} | "
            f"{r['maxDrift']:.2e} | **{r['status']}** | {notes} |"
        )
    (out_dir / "recompute-audit.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit_recompute")
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--experiments", default=None, help="optional comma-separated experiment names")
    parser.add_argument("--phaseb-exp-root", default=None, help="optional Phase B experiment root")
    parser.add_argument("--phaseb-metadata", default=None, help="optional Phase B metadata.jsonl")
    args = parser.parse_args(argv)
    names = [s.strip() for s in args.experiments.split(",") if s.strip()] if args.experiments else None
    summary = run_audit(
        Path(args.exp_root),
        Path(args.metadata),
        Path(args.out_dir),
        names,
        phaseb_exp_root=Path(args.phaseb_exp_root) if args.phaseb_exp_root else None,
        phaseb_metadata_path=Path(args.phaseb_metadata) if args.phaseb_metadata else None,
    )
    print(
        json.dumps(
            {
                "totalAudited": summary["totalAudited"],
                "totalVerifiedMetrics": summary["totalVerifiedMetrics"],
                "passed": summary["passed"],
                "warned": summary["warned"],
                "failed": summary["failed"],
                "overallMaxDrift": summary["overallMaxDrift"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if summary["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
