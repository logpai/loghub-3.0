"""Scenario-clustered statistical inference, dual-denominator RCA tables, and
per-component detection calibration (Top-Venue P0 #5 & Critique #2/#6).

Addresses three core statistical critiques on the 40-scenario x 3-round corpus:
1. Scenario-clustered hypothesis tests (N=40 independent scenario clusters):
   Window-level McNemar over 120 windows treats 3 rounds of the same scenario
   as independent observations and can be anti-conservative. This module
   computes scenario-level paired Wilcoxon signed-rank p-values, exact /
   100k sign-flip permutation p-values over the 40 scenario deltas, and
   scenario-clustered bootstrap 95% CIs on every headline lift and pairwise
   method comparison (all 32+ RCA rows, D5 max_LMP vs LF combiners, CF-mABC
   3-seed rewires, and exclude-integration ablations).
2. Dual-denominator fair reporting for partial-coverage methods:
   Alongside End-to-End AC@1 (full denominator; penalizes crashes/missing
   windows as miss=0), reports Covered-Subset AC@1 & Fixed Bias over the
   exact subset of windows where the method produced a valid suspect ranking
   (e.g., GoS 141/240, mmbaro 153/240, TORAI, dbturbo-r1).
3. Multi-granularity detection calibration:
   Alongside the deployment-strict global 0-FP threshold (max over all 120
   controls), reports per-component 0-FP (max over fixed controls of the same
   component), global hit@5%FP, ROC-AUC (95% cluster CI), and PR-AUC across
   every canonical AIOps and Security detection experiment.

Runs offline on the lab host:

    python3 benchmark/detection/cluster_stats.py \
        --exp-root .runtime/experiments \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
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
import random
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.derive_metrics import (  # noqa: E402
    _auc,
    _bootstrap_auc_ci,
    average_precision,
    mcnemar_exact,
    threshold_at_fpr,
)
from benchmark.detection.eval_hardening import (  # noqa: E402
    CANONICAL_DETECT_EXPS,
    CANONICAL_RCA_EXPS,
    PICK_ONLY_SET,
    _read_jsonl,
    _resolve_row_target,
    load_reference_targets,
    score_vector_ac,
)
from benchmark.detection.pc_loudness import LOUD_SCENARIOS  # noqa: E402

from benchmark.detection.breakdown import (  # noqa: E402
    CLUSTER_SEED,
    per_component_exact_null,
    per_component_hit0fp as per_component_hit0fp,
    within_component_macro_auc,
)

EXTRA_DETECT_EXPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sec-suricata", ("sec_suricata_alerts", "sec_suricata_sev", "sec_suricata_anomalies")),
    ("sec-tshark", ("sec_tshark_expert", "sec_tshark_http_4xx5xx", "sec_tshark_flow_if")),
    ("sec-owasp-crs", ("sec_crs_inbound", "sec_crs_outbound", "sec_crs_total")),
    ("sec-owasp-crs-official", ("crs4_pl1_inbound", "crs4_pl2_inbound", "crs4_pl2_outbound", "crs4_pl2_total")),
    ("sec-sigma", ("sec_sigma_raw", "sec_sigma_delta", "sec_sigma_weighted")),
    ("sec-sigmahq-official", ("sigmahq_raw", "sigmahq_delta", "sigmahq_weighted")),
    ("sec-llm-multimodal", ("sec_llm_mm", "sec_llm_mm_blind")),
    ("d2-drain-fairness", ("pooled_drain_novel", "pooled_drain_pca", "pooled_drain_if", "percomp_drain_novel", "percomp_drain_pca", "percomp_drain_if", "percomp_drain_deeplog", "percomp_drain_logbert")),
    ("d5-ablation-v2", ("d5_L", "d5_M", "d5_P", "d5_T", "d5_LMP", "d5_LMPT")),
)

EXTRA_RCA_EXPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("t4-mabc-sec-tools-rca", "T4 Agent (Security Tools)", ("t4_mabc",)),
    ("t4-mabc-phaseB-rca", "T4 Agent (Phase B Live)", ("t4_mabc",)),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def _pp(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:+.1f}pp"


def _fmt_p(p: float | None) -> str:
    if p is None:
        return "n/a"
    if p < 0.001:
        return f"{p:.2e}"
    return f"{p:.4f}"


# -------------------------------------------- Scenario-clustered inference


def paired_permutation_p(
    deltas: list[float],
    n_resamples: int = 100_000,
    seed: int = CLUSTER_SEED,
) -> float:
    """Two-sided paired sign-flip permutation p-value over scenario-level deltas.

    Uses exact enumeration over all 2^k sign assignments when k <= 18 non-zero
    scenarios, and Monte Carlo (n_resamples) otherwise.
    """
    nz = [d for d in deltas if abs(d) > 1e-12]
    k = len(nz)
    if k == 0:
        return 1.0
    obs = abs(sum(nz))
    tol = 1e-12
    if k <= 18:
        total = 1 << k
        ge = 0
        for mask in range(total):
            s = 0.0
            for i, val in enumerate(nz):
                s += val if (mask >> i) & 1 else -val
            if abs(s) >= obs - tol:
                ge += 1
        return min(1.0, ge / total)
    rng = random.Random(seed)
    ge = 0
    for _ in range(n_resamples):
        s = 0.0
        for val in nz:
            s += val if rng.getrandbits(1) else -val
        if abs(s) >= obs - tol:
            ge += 1
    return min(1.0, (ge + 1) / (n_resamples + 1))


def paired_wilcoxon_p(deltas: list[float]) -> float:
    """Two-sided Wilcoxon signed-rank p-value over scenario-level deltas.

    Delegates to scipy.stats.wilcoxon when available (exact for small N without
    ties, continuity-corrected normal approximation otherwise), with a pure
    Python fallback for environments without scipy.
    """
    nz = [d for d in deltas if abs(d) > 1e-12]
    if not nz:
        return 1.0
    try:
        from scipy.stats import wilcoxon

        res = wilcoxon(nz, zero_method="wilcox", alternative="two-sided")
        val = float(res.pvalue)
        return 1.0 if math.isnan(val) else min(1.0, max(0.0, val))
    except Exception:
        pass
    # Pure-Python normal-approximation fallback with tie correction
    abs_vals = sorted((abs(d), d > 0) for d in nz)
    n = len(abs_vals)
    w_pos = 0.0
    tie_corr = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(abs_vals[j + 1][0] - abs_vals[i][0]) <= 1e-12:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        t = j - i + 1
        tie_corr += t * (t * t - 1)
        for k in range(i, j + 1):
            if abs_vals[k][1]:
                w_pos += avg_rank
        i = j + 1
    mean_w = n * (n + 1) / 4.0
    var_w = (n * (n + 1) * (2 * n + 1) - tie_corr / 2.0) / 24.0
    if var_w <= 0:
        return 1.0
    z = (abs(w_pos - mean_w) - 0.5) / math.sqrt(var_w)
    if z <= 0:
        return 1.0
    return min(1.0, math.erfc(z / math.sqrt(2.0)))


def cluster_bootstrap_mean_ci(
    values: list[float],
    rounds: int = 10_000,
    seed: int = CLUSTER_SEED,
) -> list[float]:
    """Scenario-clustered percentile bootstrap 95% CI on the mean of per-scenario values."""
    n = len(values)
    if n == 0:
        return [0.0, 0.0]
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(rounds):
        s = 0.0
        for _i in range(n):
            s += values[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo = means[int(0.025 * rounds)]
    hi = means[min(int(0.975 * rounds), rounds - 1)]
    return [lo, hi]


def _vector_is_covered(row: dict[str, Any], method: str) -> bool:
    """True when the method emitted a non-empty valid ranking/suspect for this window."""
    raw = (row.get("scores") or {}).get(method)
    if not isinstance(raw, dict) or not raw:
        return False
    diag = row.get("diagnostics") or {}
    if diag.get("parseError") or diag.get("runError"):
        return False
    # Check whether any numeric entry is non-zero (for sparse/0-1 agents or ranked outputs)
    vals = [
        float(v)
        for v in raw.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    ]
    if not vals:
        return False
    if max(vals) <= 0.0 and min(vals) == 0.0 and len(set(vals)) == 1:
        return False
    return True


def _row_has_nonempty_vector(row: dict[str, Any], method: str) -> bool:
    raw = (row.get("scores") or {}).get(method)
    if not isinstance(raw, dict) or not raw:
        return False
    return any(isinstance(v, (int, float)) and not isinstance(v, bool) for v in raw.values())


# -------------------------------------------- 1. Cluster-audited RCA Master


def evaluate_rca_clustered(
    rows: list[dict[str, Any]],
    method: str,
    targets_by_id: dict[str, set[str]],
    *,
    exclude: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Compute end-to-end AND covered-subset RCA metrics with N=40 scenario-clustered tests."""
    pick_only = method in PICK_ONLY_SET
    by_pair: dict[tuple[str, int], dict[str, tuple[float, bool]]] = defaultdict(dict)
    vuln_all: list[float] = []
    fixed_all: list[float] = []
    vuln_cov: list[float] = []
    fixed_cov: list[float] = []
    vuln_by_scen: dict[str, list[float]] = defaultdict(list)
    fixed_by_scen: dict[str, list[float]] = defaultdict(list)
    cov_vuln_n = 0
    cov_fixed_n = 0

    for row in rows:
        vec = (row.get("scores") or {}).get(method)
        ch = str(row.get("channel") or "")
        scen = str(row.get("scenarioId") or "")
        rnd = int(row.get("round") or 0)
        covered = _vector_is_covered(row, method)
        if not isinstance(vec, dict):
            ac1 = 0.0
            covered = False
        else:
            tgt = _resolve_row_target(row, vec, targets_by_id)
            score = score_vector_ac(vec, tgt, 1, pick_only, exclude=exclude)
            ac1 = 0.0 if score is None else float(score)
        if ch == "current":
            vuln_all.append(ac1)
            vuln_by_scen[scen].append(ac1)
            if covered:
                cov_vuln_n += 1
                vuln_cov.append(ac1)
            by_pair[(scen, rnd)]["current"] = (ac1, covered)
        elif ch == "referenceFixed":
            fixed_all.append(ac1)
            fixed_by_scen[scen].append(ac1)
            if covered:
                cov_fixed_n += 1
                fixed_cov.append(ac1)
            by_pair[(scen, rnd)]["referenceFixed"] = (ac1, covered)

    # Window-level McNemar (for direct comparison with prior tables)
    n10 = n01 = 0
    scen_deltas: list[float] = []
    scen_list = sorted(set(vuln_by_scen) & set(fixed_by_scen))
    for scen in scen_list:
        v_mean = sum(vuln_by_scen[scen]) / len(vuln_by_scen[scen])
        f_mean = sum(fixed_by_scen[scen]) / len(fixed_by_scen[scen])
        scen_deltas.append(v_mean - f_mean)
    for pair in by_pair.values():
        if "current" not in pair or "referenceFixed" not in pair:
            continue
        vh = pair["current"][0] >= 0.5
        fh = pair["referenceFixed"][0] >= 0.5
        if vh and not fh:
            n10 += 1
        elif fh and not vh:
            n01 += 1

    mean_v = sum(vuln_all) / len(vuln_all) if vuln_all else 0.0
    mean_f = sum(fixed_all) / len(fixed_all) if fixed_all else 0.0
    lift = mean_v - mean_f
    cov_v = sum(vuln_cov) / len(vuln_cov) if vuln_cov else None
    cov_f = sum(fixed_cov) / len(fixed_cov) if fixed_cov else None
    cov_lift = (cov_v - cov_f) if (cov_v is not None and cov_f is not None) else None

    return {
        "vulnN": len(vuln_all),
        "fixedN": len(fixed_all),
        "scenariosN": len(scen_list),
        "coveredVulnN": cov_vuln_n,
        "coveredFixedN": cov_fixed_n,
        "coverageRate": (cov_vuln_n + cov_fixed_n) / max(1, len(vuln_all) + len(fixed_all)),
        "ac1": mean_v,
        "fixedBias": mean_f,
        "lift": lift,
        "liftClusterCI95": cluster_bootstrap_mean_ci(scen_deltas),
        "windowMcNemarP": mcnemar_exact(n01, n10),
        "clusterPermP": paired_permutation_p(scen_deltas),
        "clusterWilcoxonP": paired_wilcoxon_p(scen_deltas),
        "coveredAc1": cov_v,
        "coveredFixedBias": cov_f,
        "coveredLift": cov_lift,
        "perScenarioDelta": {s: round(d, 6) for s, d in zip(scen_list, scen_deltas)},
    }


def run_cluster_rca_master(
    exp_root: Path,
    targets_by_id: dict[str, set[str]],
    out_dir: Path,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen_rca: set[str] = set()
    all_specs: list[tuple[str, str, tuple[str, ...]]] = []
    for spec in list(CANONICAL_RCA_EXPS) + list(EXTRA_RCA_EXPS):
        if spec[0] not in seen_rca:
            seen_rca.add(spec[0])
            all_specs.append(spec)
    for exp_name, family, methods in all_specs:
        scores_path = exp_root / exp_name / "scores.jsonl"
        if not scores_path.exists():
            continue
        rows = _read_jsonl(scores_path)
        for method in methods:
            res = evaluate_rca_clustered(rows, method, targets_by_id)
            records.append({"family": family, "experiment": exp_name, "method": method, **res})

    multi_root = exp_root / "d4-rca-multi"
    if multi_root.is_dir():
        for sub in sorted(multi_root.iterdir()):
            sp = sub / "scores.jsonl"
            if not sp.exists():
                continue
            rows = _read_jsonl(sp)
            for method in ("d4_llm", "d4_llm_blind"):
                res = evaluate_rca_clustered(rows, method, targets_by_id)
                records.append(
                    {
                        "family": "Step-12 Multi-LLM",
                        "experiment": f"d4-rca-multi/{sub.name}",
                        "method": method,
                        **res,
                    }
                )

    (out_dir / "cluster-rca-master.json").write_text(
        json.dumps({"generatedAt": _now(), "rows": records}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# Scenario-Clustered RCA Master Table (N=40 Inference & Dual-Denominator Coverage)",
        "",
        f"Generated {_now()}. Replaces window-level McNemar reliance with **scenario-clustered** paired inference (exact/100k sign-flip permutation p, Wilcoxon signed-rank p, and cluster bootstrap 95% CI on lift over N scenarios) and reports both **End-to-End** (full denominator) and **Covered-Subset** (conditional on non-empty valid output) AC@1 / Fixed Bias.",
        "",
        "| family | experiment | method | N (V/F) | cov (V/F) | AC@1 | bias | lift | lift 95% cluster CI | win McNemar p | **scen perm p** | **scen Wilcox p** | cov AC@1 / bias |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in records:
        ci = r["liftClusterCI95"]
        ci_s = f"{ci[0] * 100:+.1f}..{ci[1] * 100:+.1f}pp"
        cov_s = f"{r['coveredVulnN']}/{r['coveredFixedN']}"
        cov_m = (
            f"{_pct(r['coveredAc1'])}/{_pct(r['coveredFixedBias'])}"
            if r["coveredVulnN"] < r["vulnN"] or r["coveredFixedN"] < r["fixedN"]
            else "(= full)"
        )
        lines.append(
            f"| {r['family']} | {r['experiment']} | {r['method']} | "
            f"{r['vulnN']}/{r['fixedN']} | {cov_s} | {_pct(r['ac1'])} | {_pct(r['fixedBias'])} | "
            f"{_pp(r['lift'])} | {ci_s} | {_fmt_p(r['windowMcNemarP'])} | "
            f"**{_fmt_p(r['clusterPermP'])}** | {_fmt_p(r['clusterWilcoxonP'])} | {cov_m} |"
        )
    (out_dir / "cluster-rca-master.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return records


# ------------------------------------ 2. Key Pairwise Cluster Comparisons


def _detect_per_scenario_hit(rows: list[dict[str, Any]], method: str) -> dict[str, float]:
    controls = [
        float(r["scores"][method])
        for r in rows
        if r.get("channel") == "referenceFixed"
        and isinstance((r.get("scores") or {}).get(method), (int, float))
        and not isinstance((r.get("scores") or {}).get(method), bool)
    ]
    thr = threshold_at_fpr(controls, 0.0) if controls else 0.0
    by_s: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        if r.get("channel") != "current":
            continue
        raw = (r.get("scores") or {}).get(method)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            by_s[str(r["scenarioId"])].append(1.0 if float(raw) > thr else 0.0)
    return {s: sum(vs) / len(vs) for s, vs in by_s.items() if vs}


def _rca_per_scenario_ac1(
    rows: list[dict[str, Any]],
    method: str,
    targets_by_id: dict[str, set[str]],
    channel: str = "current",
) -> dict[str, float]:
    pick_only = method in PICK_ONLY_SET
    by_s: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        if str(r.get("channel") or "") != channel:
            continue
        vec = (r.get("scores") or {}).get(method)
        if not isinstance(vec, dict):
            ac1 = 0.0
        else:
            tgt = _resolve_row_target(r, vec, targets_by_id)
            score = score_vector_ac(vec, tgt, 1, pick_only)
            ac1 = 0.0 if score is None else float(score)
        by_s[str(r["scenarioId"])].append(ac1)
    return {s: sum(vs) / len(vs) for s, vs in by_s.items() if vs}


def run_cluster_comparisons(
    exp_root: Path,
    targets_by_id: dict[str, set[str]],
    out_dir: Path,
) -> list[dict[str, Any]]:
    comparisons: list[dict[str, Any]] = []

    def add_cmp(label: str, group: str, a_map: dict[str, float], b_map: dict[str, float]) -> None:
        scens = sorted(set(a_map) & set(b_map))
        if not scens:
            return
        deltas = [a_map[s] - b_map[s] for s in scens]
        mean_a = sum(a_map[s] for s in scens) / len(scens)
        mean_b = sum(b_map[s] for s in scens) / len(scens)
        comparisons.append(
            {
                "group": group,
                "comparison": label,
                "scenariosN": len(scens),
                "meanA": mean_a,
                "meanB": mean_b,
                "delta": mean_a - mean_b,
                "deltaClusterCI95": cluster_bootstrap_mean_ci(deltas),
                "clusterPermP": paired_permutation_p(deltas),
                "clusterWilcoxonP": paired_wilcoxon_p(deltas),
                "posScenarios": sum(1 for d in deltas if d > 1e-12),
                "negScenarios": sum(1 for d in deltas if d < -1e-12),
            }
        )

    # 1. LF fusion v2 (max_LMP vs learned combiners & single modalities)
    lf_path = exp_root / "lf-fusion-v2" / "scores.jsonl"
    if lf_path.exists():
        lf_rows = _read_jsonl(lf_path)
        max_lmp = _detect_per_scenario_hit(lf_rows, "max_LMP")
        for other in ("lf_lr", "lf_lr_raw", "lf_gbm", "max_L", "max_M", "max_P"):
            add_cmp(f"max_LMP vs {other}", "LF / D5 Fusion (hit@0FP)", max_lmp, _detect_per_scenario_hit(lf_rows, other))

    # 2. CF-mABC 3 seeds vs original (vuln AC@1 AND lift)
    orig_mabc_path = exp_root / "t4-mabc-rca" / "scores.jsonl"
    if orig_mabc_path.exists():
        orig_rows = _read_jsonl(orig_mabc_path)
        orig_v = _rca_per_scenario_ac1(orig_rows, "t4_mabc", targets_by_id, "current")
        orig_f = _rca_per_scenario_ac1(orig_rows, "t4_mabc", targets_by_id, "referenceFixed")
        orig_lift = {s: orig_v[s] - orig_f[s] for s in set(orig_v) & set(orig_f)}
        for seed_label, exp_id in (
            ("CF-mABC s1 (ragflow)", "cf-mabc-rca"),
            ("CF-mABC s2 (dify)", "cf-mabc-s2-rca"),
            ("CF-mABC s3 (ragflow)", "cf-mabc-s3-rca"),
            ("mABC nothink", "t4-mabc-nothink-rca"),
            ("mABC noint", "t4-mabc-noint-rca"),
            ("mABC sec-tools", "t4-mabc-sec-tools-rca"),
        ):
            p = exp_root / exp_id / "scores.jsonl"
            if not p.exists():
                continue
            r = _read_jsonl(p)
            rv = _rca_per_scenario_ac1(r, "t4_mabc", targets_by_id, "current")
            rf = _rca_per_scenario_ac1(r, "t4_mabc", targets_by_id, "referenceFixed")
            rl = {s: rv[s] - rf[s] for s in set(rv) & set(rf)}
            add_cmp(f"{seed_label} vs orig (vuln AC@1)", "mABC Topology & Hardening", rv, orig_v)
            add_cmp(f"{seed_label} vs orig (lift V-F)", "mABC Topology & Hardening", rl, orig_lift)

    # 3. mABC noint vs nothink (isolating live integration removal)
    nt_p = exp_root / "t4-mabc-nothink-rca" / "scores.jsonl"
    ni_p = exp_root / "t4-mabc-noint-rca" / "scores.jsonl"
    if nt_p.exists() and ni_p.exists():
        nt_r, ni_r = _read_jsonl(nt_p), _read_jsonl(ni_p)
        add_cmp(
            "mABC noint vs nothink (vuln AC@1)",
            "mABC Controlled Ablation",
            _rca_per_scenario_ac1(ni_r, "t4_mabc", targets_by_id, "current"),
            _rca_per_scenario_ac1(nt_r, "t4_mabc", targets_by_id, "current"),
        )
        sec_p = exp_root / "t4-mabc-sec-tools-rca" / "scores.jsonl"
        if sec_p.exists():
            sec_r = _read_jsonl(sec_p)
            add_cmp(
                "mABC sec-tools vs noint (vuln AC@1)",
                "mABC Controlled Ablation",
                _rca_per_scenario_ac1(sec_r, "t4_mabc", targets_by_id, "current"),
                _rca_per_scenario_ac1(ni_r, "t4_mabc", targets_by_id, "current"),
            )
        ni_v = _rca_per_scenario_ac1(ni_r, "t4_mabc", targets_by_id, "current")
        for lbl, vid in (
            ("mABC GLM-5.3 noint (240w)", "t4-mabc-glm53-noint-rca"),
            ("mABC Doubao-2.1 noint (240w)", "t4-mabc-dbturbo-noint-rca"),
            ("mABC DS-V4-Pro noint (240w)", "t4-mabc-dspro-noint-rca"),
        ):
            vp = exp_root / vid / "scores.jsonl"
            if vp.exists():
                vr = _read_jsonl(vp)
                add_cmp(
                    f"{lbl} vs Flash noint (vuln AC@1)",
                    "mABC Cross-Vendor (240w No-Int)",
                    _rca_per_scenario_ac1(vr, "t4_mabc", targets_by_id, "current"),
                    ni_v,
                )

    # 3b. Live exclude-integration ablations for d4_llm and OpenRCA
    d4_orig_p = exp_root / "d4-rca" / "scores.jsonl"
    d4_ni_p = exp_root / "d4-llm-noint" / "scores.jsonl"
    if d4_orig_p.exists() and d4_ni_p.exists():
        d4o, d4n = _read_jsonl(d4_orig_p), _read_jsonl(d4_ni_p)
        for m in ("d4_llm", "d4_llm_blind"):
            add_cmp(
                f"{m} live-noint vs orig (vuln AC@1)",
                "Live No-Int Across Families",
                _rca_per_scenario_ac1(d4n, m, targets_by_id, "current"),
                _rca_per_scenario_ac1(d4o, m, targets_by_id, "current"),
            )
    orca_o_p = exp_root / "t4-openrca-rca" / "scores.jsonl"
    orca_n_p = exp_root / "t4-openrca-noint-rca" / "scores.jsonl"
    if orca_o_p.exists() and orca_n_p.exists():
        oo, on = _read_jsonl(orca_o_p), _read_jsonl(orca_n_p)
        add_cmp(
            "OpenRCA live-noint vs orig (vuln AC@1)",
            "Live No-Int Across Families",
            _rca_per_scenario_ac1(on, "t4_openrca", targets_by_id, "current"),
            _rca_per_scenario_ac1(oo, "t4_openrca", targets_by_id, "current"),
        )

    # 4. d4_graph CF 3 seeds vs original
    d4_p = exp_root / "d4-rca" / "scores.jsonl"
    if d4_p.exists():
        d4_r = _read_jsonl(d4_p)
        d4_v = _rca_per_scenario_ac1(d4_r, "d4_graph", targets_by_id, "current")
        for label, cf_id in (
            ("CF d4_graph s1", "cf-d4"),
            ("CF d4_graph s2", "cf-d4-s2"),
            ("CF d4_graph s3", "cf-d4-s3"),
        ):
            cp = exp_root / cf_id / "scores.jsonl"
            if not cp.exists():
                continue
            add_cmp(
                f"{label} vs orig d4_graph (vuln AC@1)",
                "d4_graph Topology Counterfactual",
                _rca_per_scenario_ac1(_read_jsonl(cp), "d4_graph", targets_by_id, "current"),
                d4_v,
            )

    (out_dir / "cluster-comparisons.json").write_text(
        json.dumps({"generatedAt": _now(), "comparisons": comparisons}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# Scenario-Clustered Pairwise Comparisons (N=40 Independent Clusters)",
        "",
        f"Generated {_now()}. Every headline pairwise claim re-evaluated at the **scenario cluster level** (N=40 independent scenarios; exact/100k sign-flip permutation p, Wilcoxon signed-rank p, and cluster bootstrap 95% CI).",
        "",
        "| group | comparison | N scen | A | B | Δ (A − B) | 95% cluster CI | +/− scen | **scen perm p** | **scen Wilcox p** |",
        "|---|---|---:|---:|---:|---:|---|---|---:|---:|",
    ]
    for c in comparisons:
        ci = c["deltaClusterCI95"]
        lines.append(
            f"| {c['group']} | {c['comparison']} | {c['scenariosN']} | {_pct(c['meanA'])} | "
            f"{_pct(c['meanB'])} | {_pp(c['delta'])} | {ci[0]*100:+.1f}..{ci[1]*100:+.1f}pp | "
            f"{c['posScenarios']}/{c['negScenarios']} | **{_fmt_p(c['clusterPermP'])}** | {_fmt_p(c['clusterWilcoxonP'])} |"
        )
    (out_dir / "cluster-comparisons.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return comparisons


# --------------------------- 3. Multi-granularity Detection Calibration


def run_detect_local_calibration(
    exp_root: Path,
    labels: dict[str, dict[str, Any]],
    out_dir: Path,
) -> list[dict[str, Any]]:
    loud_set = set(LOUD_SCENARIOS) & set(labels)
    llm_set = {s for s, info in labels.items() if info.get("category") == "llm-agent-application"}
    trad_set = {s for s, info in labels.items() if info.get("category") == "traditional-supporting"}
    records: list[dict[str, Any]] = []

    seen_det: set[str] = set()
    det_specs: list[tuple[str, tuple[str, ...]]] = []
    for dspec in list(CANONICAL_DETECT_EXPS) + list(EXTRA_DETECT_EXPS):
        if dspec[0] not in seen_det:
            seen_det.add(dspec[0])
            det_specs.append(dspec)

    for exp_name, methods in det_specs:
        sp = exp_root / exp_name / "scores.jsonl"
        if not sp.exists():
            continue
        rows = _read_jsonl(sp)
        for method in methods:
            all_ctrl = [
                float(r["scores"][method])
                for r in rows
                if r.get("channel") == "referenceFixed"
                and isinstance((r.get("scores") or {}).get(method), (int, float))
                and not isinstance((r.get("scores") or {}).get(method), bool)
            ]
            all_case = [
                float(r["scores"][method])
                for r in rows
                if r.get("channel") == "current"
                and isinstance((r.get("scores") or {}).get(method), (int, float))
                and not isinstance((r.get("scores") or {}).get(method), bool)
            ]
            if not all_ctrl or not all_case:
                continue
            g_t0 = threshold_at_fpr(all_ctrl, 0.0)
            g_t5 = threshold_at_fpr(all_ctrl, 0.05)

            # Per-component control maxima (deployment: each service calibrated on its own healthy runs)
            comp_ctrl: dict[str, list[float]] = defaultdict(list)
            for r in rows:
                if r.get("channel") != "referenceFixed":
                    continue
                val = (r.get("scores") or {}).get(method)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    comp = str(r.get("component") or labels.get(str(r["scenarioId"]), {}).get("component") or "")
                    comp_ctrl[comp].append(float(val))
            comp_t0 = {c: threshold_at_fpr(vs, 0.0) for c, vs in comp_ctrl.items() if vs}

            hit_g0 = hit_g5 = hit_comp0 = 0
            hit_llm = n_llm = hit_trad = n_trad = 0
            loud_v: list[float] = []
            loud_f: list[float] = []
            for r in rows:
                val = (r.get("scores") or {}).get(method)
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    continue
                v = float(val)
                scen = str(r["scenarioId"])
                ch = str(r.get("channel") or "")
                if scen in loud_set:
                    if ch == "current":
                        loud_v.append(v)
                    elif ch == "referenceFixed":
                        loud_f.append(v)
                if ch != "current":
                    continue
                if v > g_t0:
                    hit_g0 += 1
                    if scen in llm_set:
                        hit_llm += 1
                    if scen in trad_set:
                        hit_trad += 1
                if v > g_t5:
                    hit_g5 += 1
                comp = str(r.get("component") or labels.get(scen, {}).get("component") or "")
                if comp in comp_t0 and v > comp_t0[comp]:
                    hit_comp0 += 1
                if scen in llm_set:
                    n_llm += 1
                if scen in trad_set:
                    n_trad += 1

            auc_val = _auc(all_case, all_ctrl)
            auc_ci = _bootstrap_auc_ci(rows, method, 2000, CLUSTER_SEED)
            pr_val = average_precision(all_case, all_ctrl)
            loud_pr = average_precision(loud_v, loud_f) if (loud_v and loud_f) else 0.5
            pc_hit0 = hit_comp0 / len(all_case)
            pc_null, pc_cont_null = per_component_exact_null(rows, method, labels)
            wc_auc, wc_auc_ci = within_component_macro_auc(rows, method, labels, 2000, CLUSTER_SEED)
            records.append(
                {
                    "experiment": exp_name,
                    "method": method,
                    "hit0fpGlobal": hit_g0 / len(all_case),
                    "hit0fpPerComponent": pc_hit0,
                    "hit0fpPerComponentNull": pc_null,
                    "hit0fpPerComponentContinuousNull": pc_cont_null,
                    "hit0fpPerComponentLift": pc_hit0 - pc_null,
                    "withinCompAuc": wc_auc,
                    "withinCompAucCI95": wc_auc_ci,
                    "hit5fpGlobal": hit_g5 / len(all_case),
                    "auc": auc_val,
                    "aucCI95": auc_ci,
                    "prAuc": pr_val,
                    "loudPrAuc": loud_pr,
                    "llmAppHit0fp": hit_llm / max(1, n_llm),
                    "tradHit0fp": hit_trad / max(1, n_trad),
                }
            )

    (out_dir / "detect-local-calibration.json").write_text(
        json.dumps({"generatedAt": _now(), "rows": records}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    cont_null_pct = (records[0]["hit0fpPerComponentContinuousNull"] * 100.0) if records else 17.8
    lines = [
        "# Multi-Granularity Detection Calibration (Global 0-FP vs Null-Adjusted Per-Component 0-FP & Within-Component AUC)",
        "",
        f"Generated {_now()}. Contrasts deployment-strict **Global 0-FP** (single threshold = max across all 120 controls) against **Per-Component 0-FP** alongside its **exact combinatorial within-component permutation null** (`Tie Null`, reducing to `{cont_null_pct:.1f}%` for tie-free continuous scores across 27 components and `0.0%` for all-tied constant scores), **Null-Adjusted Per-Comp Lift**, and **Within-Component Weighted Macro ROC-AUC** (exact null `0.500` regardless of component size $K$ or ties).",
        "",
        "| experiment | method | Global 0-FP | Per-Comp 0-FP | Tie Null | **Per-Comp Lift** | **Within-Comp AUC** | Global 5%FP | Global ROC-AUC (95% CI) | PR-AUC | Loud PR | LLM / Trad |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---|",
    ]
    for r in records:
        ci = r["aucCI95"]
        lines.append(
            f"| {r['experiment']} | {r['method']} | {_pct(r['hit0fpGlobal'])} | "
            f"{_pct(r['hit0fpPerComponent'])} | {_pct(r['hit0fpPerComponentNull'])} | "
            f"**{_pp(r['hit0fpPerComponentLift'])}** | **{r['withinCompAuc']:.3f}** | "
            f"{_pct(r['hit5fpGlobal'])} | {r['auc']:.3f} ({ci[0]:.3f}–{ci[1]:.3f}) | "
            f"{r['prAuc']:.3f} | {r['loudPrAuc']:.3f} | {_pct(r['llmAppHit0fp'])}/{_pct(r['tradHit0fp'])} |"
        )
    (out_dir / "detect-local-calibration.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cluster_stats")
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)

    exp_root = Path(args.exp_root)
    metadata_path = Path(args.metadata)
    runs_root = Path(args.runs_root)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    targets_by_id, _has_lines, labels = load_reference_targets(exp_root, metadata_path, runs_root)
    rca_rows = run_cluster_rca_master(exp_root, targets_by_id, out_dir)
    cmps = run_cluster_comparisons(exp_root, targets_by_id, out_dir)
    det_rows = run_detect_local_calibration(exp_root, labels, out_dir)
    print(
        json.dumps(
            {
                "rcaRows": len(rca_rows),
                "comparisons": len(cmps),
                "detectRows": len(det_rows),
                "outDir": str(out_dir),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
