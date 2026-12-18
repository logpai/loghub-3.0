"""Offline stratified detection and RCA evaluation (scores-only + graph-level ablation).

Produces four canonical benchmark specification experiment directories and publication-ready
Markdown/JSON snapshots without touching any upstream detector score:

1. ``hardening-stratified-detect``:
   Observability-stratified detection table across every canonical T2
   experiment: Full (40), T1-Any-Observable (36), T1-Logs-Observable (28),
   T1-Blind (4), Loud Operational/Resource (10), Quiet Security (30),
   LLM/Agent Apps (23), and Traditional Supporting (17). Reports BOTH
   global-control hit@0FP (single threshold over all 120 controls) and
   stratum-local hit@0FP (threshold over controls inside the stratum —
   most generous upper bound), plus hit@5%FP, ROC-AUC, PR-AUC, and
   scenarios detected.

2. ``hardening-stratified-rca``:
   Observability-stratified localization table across every canonical D4/T4
   experiment: All (40), Target-Has-Trigger-Logs (excluding silent-target
   windows), Target-Silent, Loud (10), Quiet (30), LLM-App (23),
   Traditional (17). Reports vuln AC@1 (95% CI), AC@3, Avg@5, fixed AC@1
   (bias), anomaly lift (vuln - fixed), and paired vuln-vs-fixed exact
   McNemar p-value.

3. ``hardening-exclude-integration``:
   Probe-container confound ablation across every D4/T4/multi-model RCA
   experiment. Asserts ``integration`` is never a ground-truth target
   (0/240), measures per-method ``integration`` top-1 pick rates on vuln
   and fixed windows, re-ranks every method with ``integration`` stripped
   (paired McNemar vs original), and re-runs ``d4_graph`` (MicroRCA
   personalized PageRank) at GRAPH level with the ``integration`` node and
   incident edges removed before weighting and walking.

4. ``hardening-rca-master``:
   Unified master localization table across every completed RCA method
   (including Chronos, BARO, mmbaro, TORAI, MicroRCA, log baselines,
   Step-12 multi-model LLMs, OpenRCA, mABC variants, GoS, SigLLM) with
   complete fixed-window bias, paired lift, paired McNemar p-values,
   and exclude-integration AC@1.

Runs on the lab host:

    python3 benchmark/detection/eval_hardening.py \
        --exp-root .runtime/experiments \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --snapshot-dir .runtime/eval/hardening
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
from benchmark.detection.d4_rca import (  # noqa: E402
    COMPOSE_FILES_DEFAULT,
    compose_edges,
    d4_graph_scores,
    resolve_target,
    window_services,
)
from benchmark.detection.derive_metrics import (  # noqa: E402
    _auc,
    _bootstrap_ac_ci,
    average_precision,
    mcnemar_exact,
    threshold_at_fpr,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.pc_loudness import LOUD_SCENARIOS  # noqa: E402

CANONICAL_DETECT_EXPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("d2-statistical-rerun", ("d2a", "d2b", "d2c", "d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host", "floor")),
    ("d2-traditional-rerun", ("d2e", "d2f", "d2g", "d2h")),
    ("d2-neural-port", ("d2i", "d2j")),
    ("d2-neural-port-logbert", ("d2l",)),
    ("d2m-loso", ("d2m",)),
    ("d2-llm-judge", ("d2n", "d2n_blind", "d2o", "d2o_blind")),
    ("d5-ablation", ("d5_L", "d5_M", "d5_P", "d5_LM", "d5_LP", "d5_MP", "d5_LMP")),
    ("lf-fusion-v2", ("max_LMP", "lf_lr", "lf_lr_raw", "lf_gbm")),
    ("t4-chronos-detect", ("t4_chronos",)),
    ("t4-lograg", ("t4_lograg",)),
    ("t4-sigllm-detect", ("t4_sigllm",)),
    ("sec-suricata", ("sec_suricata_alerts", "sec_suricata_sev", "sec_suricata_anomalies")),
    ("sec-tshark", ("sec_tshark_expert", "sec_tshark_http_4xx5xx", "sec_tshark_flow_if")),
    ("sec-owasp-crs", ("sec_crs_inbound", "sec_crs_outbound", "sec_crs_total")),
    ("sec-owasp-crs-official", ("crs4_pl1_inbound", "crs4_pl2_inbound", "crs4_pl2_outbound", "crs4_pl2_total")),
    ("sec-sigma", ("sec_sigma_raw", "sec_sigma_delta", "sec_sigma_weighted")),
    ("sec-sigmahq-official", ("sigmahq_raw", "sigmahq_delta", "sigmahq_weighted")),
    ("sec-llm-multimodal", ("sec_llm_mm", "sec_llm_mm_blind")),
    ("d2-drain-fairness", ("pooled_drain_novel", "pooled_drain_pca", "pooled_drain_if", "percomp_drain_novel", "percomp_drain_pca", "percomp_drain_if", "percomp_drain_deeplog", "percomp_drain_logbert")),
    ("d5-ablation-v2", ("d5_L", "d5_M", "d5_P", "d5_T", "d5_LMP", "d5_LMPT")),
    ("d5-sec-fusion", ("sec_rules", "sec_official_rules", "sec_all_det", "sec_all_llm", "d5_LMP_SecRules", "d5_LMP_OfficialSec", "d5_LMP_SecAll", "d5_LMP_SecLLM", "d5_LMPT_SecAll")),
)

CANONICAL_RCA_EXPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("d4-rca", "D4 Classical & LLM", ("d4_errkey", "d4_vol", "d4_novel", "d4_graph", "d4_llm", "d4_llm_blind")),
    ("d4-llm-noint", "D4 Hardening (Live No-Int)", ("d4_graph", "d4_llm", "d4_llm_blind")),
    ("d5-rca-ablation", "D5 RCA Ablation", ("d4_mem", "d4_logs_fused", "d4_fused")),
    ("t4-chronos-rca", "T4 TSFM", ("t4_chronos",)),
    ("t4-rcaval", "T4 Change-Point", ("baro", "mmbaro")),
    ("t4-torai", "T4 Causal", ("torai",)),
    ("t4-openrca-rca", "T4 Agent", ("t4_openrca",)),
    ("t4-openrca-noint-rca", "T4 Agent (Hardening)", ("t4_openrca",)),
    ("t4-mabc-rca", "T4 Agent", ("t4_mabc",)),
    ("t4-mabc-nothink-rca", "T4 Agent (Hardening)", ("t4_mabc",)),
    ("t4-mabc-noint-rca", "T4 Agent (Hardening)", ("t4_mabc",)),
    ("t4-mabc-sec-tools-rca", "T4 Agent (Security Tools)", ("t4_mabc",)),
    ("t4-mabc-glm53-noint-rca", "T4 Agent (Cross-Model 240w No-Int)", ("t4_mabc",)),
    ("t4-mabc-dbturbo-noint-rca", "T4 Agent (Cross-Model 240w No-Int)", ("t4_mabc",)),
    ("t4-mabc-dspro-noint-rca", "T4 Agent (Cross-Model 240w No-Int)", ("t4_mabc",)),
    ("t4-mabc-glm53-r1-rca", "T4 Agent (Cross-Model R1)", ("t4_mabc",)),
    ("t4-mabc-dbturbo-r1-rca", "T4 Agent (Cross-Model R1)", ("t4_mabc",)),
    ("t4-mabc-dspro-r1-rca", "T4 Agent (Cross-Model R1)", ("t4_mabc",)),
    ("t4-gos-v2-rca", "T4 Agent", ("t4_gos",)),
    ("t4-sigllm-rca", "T4 LLM-TS", ("t4_sigllm",)),
)

PICK_ONLY_SET = frozenset({"d4_llm", "d4_llm_blind"})
SPARSE_AGENT_METHODS = frozenset({"t4_mabc", "t4_openrca", "t4_gos"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _pp(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:+.1f}pp"


def _fmt_p(p: float | None) -> str:
    if p is None:
        return "n/a"
    if p < 0.001:
        return f"{p:.2e}"
    return f"{p:.4f}"


# ------------------------------------------------------------------ targets


def load_reference_targets(
    exp_root: Path,
    metadata_path: Path,
    runs_root: Path | None = None,
) -> tuple[dict[str, set[str]], dict[str, bool], dict[str, dict[str, Any]]]:
    """Return authoritative per-instance ground-truth target service sets,
    ``targetHasTriggerLines`` flags (from d4-rca diagnostics), and
    per-scenario metadata labels."""
    instances = load_instances(metadata_path)
    labels = build_labels(instances)
    targets_by_id: dict[str, set[str]] = {}
    has_lines_by_id: dict[str, bool] = {}

    d4_scores = exp_root / "d4-rca" / "scores.jsonl"
    for row in _read_jsonl(d4_scores):
        iid = str(row["instanceId"])
        diag = row.get("diagnostics") or {}
        tgt = {str(s) for s in (diag.get("target") or [])}
        if tgt:
            targets_by_id[iid] = tgt
        if "targetHasTriggerLines" in diag:
            has_lines_by_id[iid] = bool(diag["targetHasTriggerLines"])

    # fallback for any instance absent from d4-rca (e.g. unit tests)
    for inst in instances:
        iid = str(inst["instanceId"])
        if iid in targets_by_id:
            continue
        comp = str(inst.get("component") or "")
        if runs_root is not None:
            logs_dir = runs_root / iid / "evidence" / "logs"
            if logs_dir.is_dir():
                stems = {p.stem for p in logs_dir.glob("*.log")}
                resolved = resolve_target(stems, comp)
                if resolved:
                    targets_by_id[iid] = resolved
    return targets_by_id, has_lines_by_id, labels


def _resolve_row_target(
    row: dict[str, Any],
    vector: dict[str, Any],
    targets_by_id: dict[str, set[str]],
    *,
    prefer_vector_fallback: bool = True,
) -> set[str]:
    """Match derive_metrics.d4_window_ac target resolution verbatim so orig
    numbers align bit-for-bit with canonical benchmark specification headline tables."""
    diag_t = {str(s) for s in ((row.get("diagnostics") or {}).get("target") or [])}
    if diag_t:
        return diag_t
    comp = str(row.get("component") or "")
    if prefer_vector_fallback and comp and vector:
        return resolve_target(sorted(vector), comp)
    iid = str(row["instanceId"])
    if iid in targets_by_id and targets_by_id[iid]:
        return targets_by_id[iid]
    return set()


def score_vector_ac(
    vector: dict[str, Any],
    target: set[str],
    k: int,
    pick_only: bool,
    exclude: frozenset[str] = frozenset(),
) -> float | None:
    if pick_only and k > 1:
        return None
    if not target:
        return 0.0
    filtered = {
        str(s): float(v)
        for s, v in vector.items()
        if str(s) not in exclude and isinstance(v, (int, float)) and not isinstance(v, bool)
    }
    if not filtered:
        return 0.0
    ranked = sorted(filtered, key=lambda s: (-filtered[s], s))[:k]
    hits = sum(1 for service in ranked if service in target)
    return hits / min(k, len(target))


def top1_service(vector: dict[str, Any], exclude: frozenset[str] = frozenset()) -> str:
    filtered = {
        str(s): float(v)
        for s, v in vector.items()
        if str(s) not in exclude and isinstance(v, (int, float)) and not isinstance(v, bool)
    }
    if not filtered:
        return ""
    # for sparse 0/1 LLM vectors where all entries are 0.0, there is no pick
    if max(filtered.values()) <= 0.0 and min(filtered.values()) == 0.0 and len(set(filtered.values())) == 1:
        return ""
    return sorted(filtered, key=lambda s: (-filtered[s], s))[0]


# --------------------------------------------------- 1. Stratified detection


def _load_execution_paths(labels: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Resolve per-scenario executionPath from labels or triggerability-plan.yaml."""
    paths: dict[str, str] = {}
    plan_path = ROOT / "atrium" / "security-lab" / "triggerability-plan.yaml"
    if plan_path.exists():
        try:
            import yaml

            doc = yaml.safe_load(plan_path.read_text(encoding="utf-8")) or {}
            for s in (doc.get("spec") or {}).get("scenarios") or []:
                sid = str(s.get("id") or "")
                ep = str(s.get("executionPath") or "")
                if sid and ep:
                    paths[sid] = ep
        except Exception:
            pass
    for sid, info in labels.items():
        if sid not in paths and info.get("executionPath"):
            paths[sid] = str(info["executionPath"])
    return paths


def build_detect_strata(
    labels: dict[str, dict[str, Any]],
    t1_attr_path: Path,
) -> dict[str, set[str]]:
    all_scenarios = set(labels)
    loud = set(LOUD_SCENARIOS) & all_scenarios
    quiet = all_scenarios - loud
    llm_apps = {s for s, info in labels.items() if info.get("category") == "llm-agent-application"}
    traditional = {s for s, info in labels.items() if info.get("category") == "traditional-supporting"}
    exec_paths = _load_execution_paths(labels)
    build_time = {s for s in all_scenarios if exec_paths.get(s) == "build-time"}
    native_lib = {s for s in all_scenarios if exec_paths.get(s) == "native-library-worker"}
    runtime_only = all_scenarios - build_time
    live_networked = all_scenarios - build_time - native_lib

    t1_any: set[str] = set()
    t1_logs: set[str] = set()
    if t1_attr_path.exists():
        attr = json.loads(t1_attr_path.read_text(encoding="utf-8"))
        for scen, rec in attr.items():
            if scen not in all_scenarios:
                continue
            if rec.get("logs"):
                t1_logs.add(scen)
            if rec.get("logs") or rec.get("metrics") or rec.get("pcap"):
                t1_any.add(scen)
    t1_blind = all_scenarios - t1_any if t1_any else set()

    return {
        "all_40": all_scenarios,
        "live_networked": live_networked,
        "runtime_only": runtime_only,
        "native_lib": native_lib,
        "t1_any_obs": t1_any,
        "t1_logs_obs": t1_logs,
        "t1_blind": t1_blind,
        "loud_10": loud,
        "quiet_30": quiet,
        "llm_app": llm_apps,
        "traditional": traditional,
    }


def evaluate_detect_stratum(
    rows: list[dict[str, Any]],
    method: str,
    scenario_set: set[str],
    global_t0: float,
    global_t5: float,
) -> dict[str, Any]:
    sub = [r for r in rows if str(r["scenarioId"]) in scenario_set]
    cases: list[float] = []
    controls: list[float] = []
    per_scen_global: dict[str, list[int]] = defaultdict(list)
    per_scen_local: dict[str, list[int]] = defaultdict(list)

    for r in sub:
        raw = (r.get("scores") or {}).get(method)
        if not (isinstance(raw, (int, float)) and not isinstance(raw, bool)):
            continue
        val = float(raw)
        if r.get("channel") == "current":
            cases.append(val)
            per_scen_global[str(r["scenarioId"])].append(1 if val > global_t0 else 0)
        elif r.get("channel") == "referenceFixed":
            controls.append(val)

    local_t0 = threshold_at_fpr(controls, 0.0) if controls else 0.0
    for r in sub:
        raw = (r.get("scores") or {}).get(method)
        if not (isinstance(raw, (int, float)) and not isinstance(raw, bool)):
            continue
        if r.get("channel") == "current":
            per_scen_local[str(r["scenarioId"])].append(1 if float(raw) > local_t0 else 0)

    n_cases = len(cases)
    hit0_global = sum(1 for c in cases if c > global_t0) / n_cases if n_cases else 0.0
    hit5_global = sum(1 for c in cases if c > global_t5) / n_cases if n_cases else 0.0
    hit0_local = sum(1 for c in cases if c > local_t0) / n_cases if n_cases else 0.0
    scen_det_global = sum(1 for v in per_scen_global.values() if sum(v) * 2 >= len(v))
    scen_det_local = sum(1 for v in per_scen_local.values() if sum(v) * 2 >= len(v))
    return {
        "vulnWindows": n_cases,
        "ctrlWindows": len(controls),
        "scenariosTotal": len(per_scen_global),
        "hit0fpGlobal": hit0_global,
        "hit5fpGlobal": hit5_global,
        "hit0fpLocal": hit0_local,
        "scenariosDetectedGlobal": scen_det_global,
        "scenariosDetectedLocal": scen_det_local,
        "auc": _auc(cases, controls),
        "prAuc": average_precision(cases, controls),
    }


def run_stratified_detect(
    exp_root: Path,
    metadata_path: Path,
    t1_attr_path: Path,
    out_id: str = "hardening-stratified-detect",
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)
    strata = build_detect_strata(labels, t1_attr_path)
    stratum_order = [
        "all_40",
        "live_networked",
        "runtime_only",
        "native_lib",
        "t1_any_obs",
        "t1_logs_obs",
        "loud_10",
        "quiet_30",
        "llm_app",
        "traditional",
        "t1_blind",
    ]

    results: dict[str, Any] = {}
    md_lines = [
        "# Observability-Stratified Detection Performance (Construct-Validity Hardening)",
        "",
        f"Generated {_now()}. Every canonical detection baseline re-evaluated offline from its "
        "benchmark specification `scores.jsonl` across observability, execution-path (`Live-Networked` excludes build-time + native-library-worker), loudness, and platform-category strata.",
        "- **Global 0-FP**: threshold = max over ALL 120 fixed-channel controls (deployment semantics).",
        "- **Local 0-FP**: threshold = max over fixed controls INSIDE that stratum only (generous critic upper bound).",
        "",
        "Stratum sizes: "
        + ", ".join(f"`{k}`={len(strata[k])}" for k in stratum_order if strata[k]),
        "",
        "## Global 0-FP Hit Rate Across Strata (with Stratum-Local 0-FP in parentheses)",
        "",
        "| experiment | method | All (40) | Live-Net (34) | Runtime (39) | T1-Any (36) | T1-Logs (28) | Loud (10) | Quiet (30) | LLM-App (23) | Trad (17) |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    auc_lines = [
        "",
        "## ROC-AUC / PR-AUC Across Observability Strata",
        "",
        "| experiment | method | All AUC/PR | T1-Any AUC/PR | T1-Logs AUC/PR | Loud AUC/PR | Quiet AUC/PR |",
        "|---|---|---|---|---|---|---|",
    ]

    for exp_id, methods in CANONICAL_DETECT_EXPS:
        scores_path = exp_root / exp_id / "scores.jsonl"
        if not scores_path.exists():
            continue
        rows = _read_jsonl(scores_path)
        for method in methods:
            all_ctrls = [
                float(r["scores"][method])
                for r in rows
                if r.get("channel") == "referenceFixed"
                and isinstance((r.get("scores") or {}).get(method), (int, float))
                and not isinstance((r.get("scores") or {}).get(method), bool)
            ]
            if not all_ctrls:
                continue
            g_t0 = threshold_at_fpr(all_ctrls, 0.0)
            g_t5 = threshold_at_fpr(all_ctrls, 0.05)
            key = f"{exp_id}::{method}"
            per_s: dict[str, Any] = {}
            for sname in stratum_order:
                if not strata[sname]:
                    continue
                per_s[sname] = evaluate_detect_stratum(rows, method, strata[sname], g_t0, g_t5)
            results[key] = {"experiment": exp_id, "method": method, "strata": per_s}

            def _cell(sname: str) -> str:
                st = per_s.get(sname)
                if not st:
                    return "—"
                return f"{st['hit0fpGlobal']:.1%} ({st['hit0fpLocal']:.1%})"

            def _auc_cell(sname: str) -> str:
                st = per_s.get(sname)
                if not st:
                    return "—"
                return f"{st['auc']:.3f}/{st['prAuc']:.3f}"

            md_lines.append(
                f"| {exp_id} | {method} | {_cell('all_40')} | {_cell('live_networked')} | {_cell('runtime_only')} "
                f"| {_cell('t1_any_obs')} | {_cell('t1_logs_obs')} "
                f"| {_cell('loud_10')} | {_cell('quiet_30')} | {_cell('llm_app')} | {_cell('traditional')} |"
            )
            auc_lines.append(
                f"| {exp_id} | {method} | {_auc_cell('all_40')} | {_auc_cell('t1_any_obs')} "
                f"| {_auc_cell('t1_logs_obs')} | {_auc_cell('loud_10')} | {_auc_cell('quiet_30')} |"
            )

    headline = "\n".join(md_lines + auc_lines) + "\n"
    full = {
        "generatedAt": _now(),
        "stratumSizes": {k: len(v) for k, v in strata.items()},
        "stratumScenarios": {k: sorted(v) for k, v in strata.items()},
        "results": results,
    }
    exp = ExperimentDir(
        exp_root,
        out_id,
        {"family": "hardening-stratified-detect", "tier": "analysis", "bootstrapSeed": BOOTSTRAP_SEED},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
        allow_reopen=False,
    )
    exp.write_labels(labels)
    exp.write_metrics(full, headline)
    exp.close()
    return {"expDir": str(exp.path), "full": full, "headline": headline}


# --------------------------------------------------- 2. Stratified RCA


def _evaluate_rca_subset(
    rows: list[dict[str, Any]],
    method: str,
    targets_by_id: dict[str, set[str]],
    exclude: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    pick_only = method in PICK_ONLY_SET
    vuln_rows = [r for r in rows if r.get("channel") == "current"]
    fixed_rows = [r for r in rows if r.get("channel") == "referenceFixed"]

    def _collect(subset: list[dict[str, Any]], k: int) -> list[float]:
        vals: list[float] = []
        for r in subset:
            raw_vec = (r.get("scores") or {}).get(method)
            vec = raw_vec if isinstance(raw_vec, dict) else {}
            tgt = _resolve_row_target(r, vec, targets_by_id)
            v = score_vector_ac(vec, tgt, k, pick_only, exclude=exclude)
            if v is not None:
                vals.append(v)
        return vals

    ac: dict[int, float | None] = {}
    for k in (1, 2, 3, 4, 5):
        vals = _collect(vuln_rows, k)
        ac[k] = (sum(vals) / len(vals)) if vals else None
    defined = [v for v in ac.values() if v is not None]
    avg5 = (sum(defined) / len(defined)) if defined else None

    per_scen: dict[str, list[float]] = defaultdict(list)
    vuln_hits_pair: dict[tuple[str, int], int] = {}
    for r in vuln_rows:
        raw_vec = (r.get("scores") or {}).get(method)
        vec = raw_vec if isinstance(raw_vec, dict) else {}
        tgt = _resolve_row_target(r, vec, targets_by_id)
        val = score_vector_ac(vec, tgt, 1, pick_only, exclude=exclude) or 0.0
        per_scen[str(r["scenarioId"])].append(val)
        vuln_hits_pair[(str(r["scenarioId"]), int(r["round"]))] = int(val >= 1.0)

    fixed_vals: list[float] = []
    fixed_hits_pair: dict[tuple[str, int], int] = {}
    for r in fixed_rows:
        raw_vec = (r.get("scores") or {}).get(method)
        vec = raw_vec if isinstance(raw_vec, dict) else {}
        tgt = _resolve_row_target(r, vec, targets_by_id)
        val = score_vector_ac(vec, tgt, 1, pick_only, exclude=exclude) or 0.0
        fixed_vals.append(val)
        fixed_hits_pair[(str(r["scenarioId"]), int(r["round"]))] = int(val >= 1.0)

    fixed_ac1 = (sum(fixed_vals) / len(fixed_vals)) if fixed_vals else None
    lift = (ac[1] - fixed_ac1) if (ac[1] is not None and fixed_ac1 is not None) else None

    shared_keys = sorted(set(vuln_hits_pair) & set(fixed_hits_pair))
    n_vuln_only = sum(1 for k_ in shared_keys if vuln_hits_pair[k_] and not fixed_hits_pair[k_])
    n_fixed_only = sum(1 for k_ in shared_keys if fixed_hits_pair[k_] and not vuln_hits_pair[k_])
    p_lift = mcnemar_exact(n_vuln_only, n_fixed_only) if shared_keys else None

    ci = _bootstrap_ac_ci(per_scen, {"bootstrapRounds": 2000, "bootstrapSeed": BOOTSTRAP_SEED}) if per_scen else [0.0, 0.0]
    scen_located = sum(1 for v in per_scen.values() if sum(v) * 2 >= len(v))

    return {
        "vulnWindows": len(vuln_rows),
        "fixedWindows": len(fixed_rows),
        "ac@1": ac[1],
        "ac1CI95": ci,
        "ac@3": ac[3],
        "avg@5": avg5,
        "fixedAc1": fixed_ac1,
        "lift": lift,
        "pairedVulnOnly": n_vuln_only,
        "pairedFixedOnly": n_fixed_only,
        "pairedLiftP": p_lift,
        "scenariosLocated": scen_located,
        "scenariosTotal": len(per_scen),
    }


def run_stratified_rca(
    exp_root: Path,
    metadata_path: Path,
    runs_root: Path,
    out_id: str = "hardening-stratified-rca",
) -> dict[str, Any]:
    targets_by_id, has_lines_by_id, labels = load_reference_targets(exp_root, metadata_path, runs_root)
    loud = set(LOUD_SCENARIOS)
    llm_apps = {s for s, info in labels.items() if info.get("category") == "llm-agent-application"}
    traditional = {s for s, info in labels.items() if info.get("category") == "traditional-supporting"}
    exec_paths = _load_execution_paths(labels)
    non_net = {s for s, ep in exec_paths.items() if ep in {"build-time", "native-library-worker"}}
    live_net = set(labels) - non_net

    def _filter_rows(rows: list[dict[str, Any]], stratum: str) -> list[dict[str, Any]]:
        if stratum == "all":
            return rows
        if stratum == "live_networked":
            return [r for r in rows if str(r["scenarioId"]) in live_net]
        if stratum == "target_has_logs":
            return [r for r in rows if has_lines_by_id.get(str(r["instanceId"]), False)]
        if stratum == "target_silent":
            return [r for r in rows if not has_lines_by_id.get(str(r["instanceId"]), False)]
        if stratum == "loud_10":
            return [r for r in rows if str(r["scenarioId"]) in loud]
        if stratum == "quiet_30":
            return [r for r in rows if str(r["scenarioId"]) not in loud]
        if stratum == "llm_app":
            return [r for r in rows if str(r["scenarioId"]) in llm_apps]
        if stratum == "traditional":
            return [r for r in rows if str(r["scenarioId"]) in traditional]
        return rows

    strata_order = ("all", "live_networked", "target_has_logs", "target_silent", "loud_10", "quiet_30", "llm_app", "traditional")
    results: dict[str, Any] = {}
    lines = [
        "# Observability-Stratified RCA Localization & Structural-Prior Lift",
        "",
        f"Generated {_now()}. Every cell shows `vuln AC@1 / fixed bias (lift)`.",
        "Crucially, `Live-Net (34)` excludes build-time (`autogen-studio`) and native-library-worker scenarios, and `Target-Has-Logs` restricts strictly to windows where the ground-truth "
        "target service emitted >=1 trigger-window log line (excluding silent-target windows).",
        "",
        "| experiment | method | All | Live-Net (34) | Target-Has-Logs | Target-Silent | Loud (10) | Quiet (30) | LLM-App | Trad |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]

    for exp_id, _family_label, methods in CANONICAL_RCA_EXPS:
        scores_path = exp_root / exp_id / "scores.jsonl"
        if not scores_path.exists():
            continue
        rows = _read_jsonl(scores_path)
        for method in methods:
            if not any(method in (r.get("scores") or {}) for r in rows):
                continue
            per_s: dict[str, Any] = {}
            for sname in strata_order:
                sub = _filter_rows(rows, sname)
                per_s[sname] = _evaluate_rca_subset(sub, method, targets_by_id)
            results[f"{exp_id}::{method}"] = {"experiment": exp_id, "method": method, "strata": per_s}

            def _cell(sname: str) -> str:
                st = per_s[sname]
                if st["vulnWindows"] == 0:
                    return "—"
                return f"{_pct(st['ac@1'])}/{_pct(st['fixedAc1'])} ({_pp(st['lift'])})"

            lines.append(
                f"| {exp_id} | {method} | {_cell('all')} | {_cell('live_networked')} | {_cell('target_has_logs')} | {_cell('target_silent')} "
                f"| {_cell('loud_10')} | {_cell('quiet_30')} | {_cell('llm_app')} | {_cell('traditional')} |"
            )

    headline = "\n".join(lines) + "\n"
    full = {"generatedAt": _now(), "strata": list(strata_order), "results": results}
    exp = ExperimentDir(
        exp_root,
        out_id,
        {"family": "hardening-stratified-rca", "tier": "analysis", "bootstrapSeed": BOOTSTRAP_SEED},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
        allow_reopen=False,
    )
    exp.write_labels(labels)
    exp.write_metrics(full, headline)
    exp.close()
    return {"expDir": str(exp.path), "full": full, "headline": headline}


# ----------------------------------------- 3. Exclude-integration confound


def _graph_level_exclude_integration(
    metadata_path: Path,
    runs_root: Path,
    compose_paths: list[Path],
    orig_d4_rows: list[dict[str, Any]],
    targets_by_id: dict[str, set[str]],
) -> dict[str, Any]:
    """Re-run d4_graph (MicroRCA personalized PageRank) with ``integration``
    removed from BOTH stats and compose edges before weighting & walking."""
    raw_edges = compose_edges(compose_paths)
    clean_edges = {
        caller: [c for c in callees if c != "integration"]
        for caller, callees in raw_edges.items()
        if caller != "integration"
    }
    instances = load_instances(metadata_path)
    new_rows: list[dict[str, Any]] = []
    for inst in sorted(instances, key=lambda x: str(x["instanceId"])):
        markers = inst.get("markers") or {}
        rs = str(markers.get("RUN_START") or "")
        ts = str(markers.get("TRIGGER_START") or "")
        te = str(markers.get("TRIGGER_END") or "")
        if not (rs and ts and te):
            continue
        iid = str(inst["instanceId"])
        stats = window_services(runs_root / iid, rs, ts, te)
        stats.pop("integration", None)
        gscores, fallback = d4_graph_scores(stats, clean_edges)
        new_rows.append(
            {
                "instanceId": iid,
                "scenarioId": str(inst["scenarioId"]),
                "round": int(inst["round"]),
                "channel": str(inst["channel"]),
                "component": str(inst.get("component") or ""),
                "markers": markers,
                "scores": {"d4_graph_no_int_graph": gscores},
                "diagnostics": {
                    "target": sorted(targets_by_id.get(iid, set())),
                    "graphPersonalizationFallback": fallback,
                },
            }
        )
    metrics = _evaluate_rca_subset(new_rows, "d4_graph_no_int_graph", targets_by_id)

    # paired McNemar vs original d4_graph on vulnerable windows
    orig_hit: dict[str, int] = {}
    for r in orig_d4_rows:
        if r.get("channel") != "current":
            continue
        vec = (r.get("scores") or {}).get("d4_graph") or {}
        tgt = _resolve_row_target(r, vec, targets_by_id)
        orig_hit[str(r["instanceId"])] = int((score_vector_ac(vec, tgt, 1, False) or 0.0) >= 1.0)
    new_hit: dict[str, int] = {}
    for r in new_rows:
        if r.get("channel") != "current":
            continue
        vec = (r.get("scores") or {}).get("d4_graph_no_int_graph") or {}
        tgt = _resolve_row_target(r, vec, targets_by_id)
        new_hit[str(r["instanceId"])] = int((score_vector_ac(vec, tgt, 1, False) or 0.0) >= 1.0)
    shared = sorted(set(orig_hit) & set(new_hit))
    n_orig_only = sum(1 for i in shared if orig_hit[i] and not new_hit[i])
    n_new_only = sum(1 for i in shared if new_hit[i] and not orig_hit[i])
    return {
        "metrics": metrics,
        "rows": new_rows,
        "pairedVsOrigGraph": {
            "sharedWindows": len(shared),
            "onlyOrig": n_orig_only,
            "onlyNoIntGraph": n_new_only,
            "pTwoSided": mcnemar_exact(n_orig_only, n_new_only),
        },
    }


def run_exclude_integration(
    exp_root: Path,
    metadata_path: Path,
    runs_root: Path,
    compose_paths: list[Path],
    out_id: str = "hardening-exclude-integration",
) -> dict[str, Any]:
    targets_by_id, _has_lines, labels = load_reference_targets(exp_root, metadata_path, runs_root)
    int_in_target = sum(1 for t in targets_by_id.values() if "integration" in t)
    if int_in_target != 0:
        raise RuntimeError(f"Expected integration never in ground-truth target, found {int_in_target}")

    excl = frozenset({"integration"})
    exp_entries: list[tuple[str, tuple[str, ...]]] = [
        (exp_id, methods) for exp_id, _fam, methods in CANONICAL_RCA_EXPS
    ]
    # Also include Step-12 multi-model D4 LLM dirs
    multi_root = exp_root / "d4-rca-multi"
    if multi_root.is_dir():
        for sub in sorted(multi_root.iterdir()):
            if sub.is_dir() and (sub / "scores.jsonl").exists():
                exp_entries.append((f"d4-rca-multi/{sub.name}", ("d4_llm", "d4_llm_blind")))

    results: dict[str, Any] = {}
    lines = [
        "# Probe-Container (`integration`) Confound Ablation",
        "",
        f"Generated {_now()}. Asserted `integration` is in **0/{len(targets_by_id)}** ground-truth target sets.",
        "For every localization method we measure how often `integration` was ranked top-1 (vuln/fixed), "
        "then re-rank with `integration` masked out of the candidate pool (plus graph-level node/edge "
        "removal for `d4_graph`). Single-suspect methods (`d4_llm*`, `t4_mabc`, `t4_openrca`, `t4_gos`) "
        "cannot fall back to a #2 candidate post-hoc — see live tool-surface run `t4-mabc-noint` for "
        "the causal agent ablation.",
        "",
        "| experiment | method | int top-1 (V/F) | orig AC@1 / bias (lift) | excl-int AC@1 / bias (lift) | ΔAC@1 | McNemar p |",
        "|---|---|---|---|---|---|---|",
    ]

    orig_d4_rows: list[dict[str, Any]] = []
    for exp_rel, methods in exp_entries:
        scores_path = exp_root / exp_rel / "scores.jsonl"
        if not scores_path.exists():
            continue
        rows = _read_jsonl(scores_path)
        if exp_rel == "d4-rca":
            orig_d4_rows = rows
        for method in methods:
            if not any(method in (r.get("scores") or {}) for r in rows):
                continue
            orig = _evaluate_rca_subset(rows, method, targets_by_id, exclude=frozenset())
            masked = _evaluate_rca_subset(rows, method, targets_by_id, exclude=excl)

            vuln_rows = [r for r in rows if r.get("channel") == "current"]
            fixed_rows = [r for r in rows if r.get("channel") == "referenceFixed"]
            int_v = sum(1 for r in vuln_rows if top1_service((r.get("scores") or {}).get(method) or {}) == "integration")
            int_f = sum(1 for r in fixed_rows if top1_service((r.get("scores") or {}).get(method) or {}) == "integration")

            pick_only = method in PICK_ONLY_SET
            n_orig_only = 0
            n_excl_only = 0
            for r in vuln_rows:
                vec = (r.get("scores") or {}).get(method)
                if not isinstance(vec, dict):
                    continue
                tgt = _resolve_row_target(r, vec, targets_by_id)
                h0 = int((score_vector_ac(vec, tgt, 1, pick_only) or 0.0) >= 1.0)
                h1 = int((score_vector_ac(vec, tgt, 1, pick_only, exclude=excl) or 0.0) >= 1.0)
                if h0 and not h1:
                    n_orig_only += 1
                elif h1 and not h0:
                    n_excl_only += 1
            p_diff = mcnemar_exact(n_orig_only, n_excl_only)
            delta = ((masked["ac@1"] or 0.0) - (orig["ac@1"] or 0.0)) if (orig["ac@1"] is not None and masked["ac@1"] is not None) else None

            results[f"{exp_rel}::{method}"] = {
                "experiment": exp_rel,
                "method": method,
                "integrationTop1Vuln": int_v,
                "integrationTop1Fixed": int_f,
                "vulnTotal": len(vuln_rows),
                "fixedTotal": len(fixed_rows),
                "orig": orig,
                "exclIntegration": masked,
                "deltaAc1": delta,
                "pairedMcNemar": {"onlyOrig": n_orig_only, "onlyExcl": n_excl_only, "pTwoSided": p_diff},
            }
            lines.append(
                f"| {exp_rel} | {method} | {int_v}/{len(vuln_rows)} · {int_f}/{len(fixed_rows)} "
                f"| {_pct(orig['ac@1'])}/{_pct(orig['fixedAc1'])} ({_pp(orig['lift'])}) "
                f"| {_pct(masked['ac@1'])}/{_pct(masked['fixedAc1'])} ({_pp(masked['lift'])}) "
                f"| {_pp(delta)} | {_fmt_p(p_diff)} |"
            )

    graph_ablation: dict[str, Any] = {}
    if compose_paths and runs_root.is_dir():
        graph_res = _graph_level_exclude_integration(
            metadata_path, runs_root, compose_paths, orig_d4_rows, targets_by_id
        )
        gm = graph_res["metrics"]
        gp = graph_res["pairedVsOrigGraph"]
        orig_g = (results.get("d4-rca::d4_graph") or {}).get("orig") or {}
        delta_g = (gm["ac@1"] - orig_g["ac@1"]) if (orig_g.get("ac@1") is not None and gm["ac@1"] is not None) else None
        graph_ablation = {"metrics": gm, "pairedVsOrigGraph": gp}
        lines.extend(
            [
                "",
                "## Graph-Level Node & Edge Removal (`d4_graph` MicroRCA)",
                "",
                "Removes the `integration` node and all incident `depends_on` edges BEFORE anomaly weighting and personalized PageRank:",
                "",
                "| variant | AC@1 | 95% CI | AC@3 | Avg@5 | fixed AC@1 (bias) | lift | ΔAC@1 vs orig | McNemar p |",
                "|---|---|---|---|---|---|---|---|---|",
                f"| d4_graph (original) | {_pct(orig_g.get('ac@1'))} | "
                f"{orig_g.get('ac1CI95', [0, 0])[0]:.1%}–{orig_g.get('ac1CI95', [0, 0])[1]:.1%} "
                f"| {_pct(orig_g.get('ac@3'))} | {_pct(orig_g.get('avg@5'))} | {_pct(orig_g.get('fixedAc1'))} "
                f"| {_pp(orig_g.get('lift'))} | — | — |",
                f"| d4_graph (graph-level excl `integration`) | {_pct(gm['ac@1'])} | "
                f"{gm['ac1CI95'][0]:.1%}–{gm['ac1CI95'][1]:.1%} | {_pct(gm['ac@3'])} | {_pct(gm['avg@5'])} "
                f"| {_pct(gm['fixedAc1'])} | {_pp(gm['lift'])} | {_pp(delta_g)} | {_fmt_p(gp['pTwoSided'])} |",
            ]
        )
        score_rows = graph_res["rows"]
    else:
        score_rows = []

    headline = "\n".join(lines) + "\n"
    full = {
        "generatedAt": _now(),
        "integrationInGroundTruthCount": int_in_target,
        "postRankingAblation": results,
        "graphLevelAblation": graph_ablation,
    }
    exp = ExperimentDir(
        exp_root,
        out_id,
        {"family": "hardening-exclude-integration", "tier": "analysis", "bootstrapSeed": BOOTSTRAP_SEED},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
        allow_reopen=False,
    )
    exp.write_labels(labels)
    for r in score_rows:
        exp.write_score_row(r)
    exp.write_metrics(full, headline)
    exp.close()
    return {"expDir": str(exp.path), "full": full, "headline": headline}


# ----------------------------------------- 4. Unified Master RCA Table


def run_rca_master(
    exp_root: Path,
    metadata_path: Path,
    runs_root: Path,
    excl_results: dict[str, Any],
    out_id: str = "hardening-rca-master",
) -> dict[str, Any]:
    targets_by_id, _has_lines, labels = load_reference_targets(exp_root, metadata_path, runs_root)
    rows_out: list[dict[str, Any]] = []
    lines = [
        "# Unified Master Root-Cause Localization Table (Complete Bias & Paired Lift)",
        "",
        f"Generated {_now()}. Every localization method scored uniformly via `resolve_target` + "
        "RCAEval AC@k, with complete healthy-window bias (`fixed AC@1`), anomaly lift (`vuln - fixed`), "
        "exact two-sided paired McNemar p-value (vuln hit vs paired fixed hit), and `excl-integration` AC@1.",
        "",
        "| family | experiment | method | N (V/F) | AC@1 | 95% CI | AC@3 | Avg@5 | fixed bias | lift | lift p | excl-int AC@1 | scenarios |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]

    entries: list[tuple[str, str, tuple[str, ...]]] = list(CANONICAL_RCA_EXPS)
    multi_root = exp_root / "d4-rca-multi"
    if multi_root.is_dir():
        for sub in sorted(multi_root.iterdir()):
            if sub.is_dir() and (sub / "scores.jsonl").exists():
                entries.append((f"d4-rca-multi/{sub.name}", "Step-12 Multi-LLM", ("d4_llm", "d4_llm_blind")))

    for exp_rel, family_label, methods in entries:
        scores_path = exp_root / exp_rel / "scores.jsonl"
        if not scores_path.exists():
            continue
        rows = _read_jsonl(scores_path)
        for method in methods:
            if not any(method in (r.get("scores") or {}) for r in rows):
                continue
            st = _evaluate_rca_subset(rows, method, targets_by_id)
            excl_rec = (excl_results.get("postRankingAblation") or {}).get(f"{exp_rel}::{method}") or {}
            excl_ac1 = (excl_rec.get("exclIntegration") or {}).get("ac@1")
            rec = {
                "family": family_label,
                "experiment": exp_rel,
                "method": method,
                **st,
                "exclIntegrationAc1": excl_ac1,
            }
            rows_out.append(rec)
            ci = st["ac1CI95"]
            lines.append(
                f"| {family_label} | {exp_rel} | {method} | {st['vulnWindows']}/{st['fixedWindows']} "
                f"| {_pct(st['ac@1'])} | {ci[0]:.1%}–{ci[1]:.1%} | {_pct(st['ac@3'])} | {_pct(st['avg@5'])} "
                f"| {_pct(st['fixedAc1'])} | {_pp(st['lift'])} | {_fmt_p(st['pairedLiftP'])} "
                f"| {_pct(excl_ac1)} | {st['scenariosLocated']}/{st['scenariosTotal']} |"
            )

    headline = "\n".join(lines) + "\n"
    full = {"generatedAt": _now(), "methods": rows_out}
    exp = ExperimentDir(
        exp_root,
        out_id,
        {"family": "hardening-rca-master", "tier": "analysis", "bootstrapSeed": BOOTSTRAP_SEED},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
        allow_reopen=False,
    )
    exp.write_labels(labels)
    exp.write_metrics(full, headline)
    exp.close()
    return {"expDir": str(exp.path), "full": full, "headline": headline}


def _next_exp_id(exp_root: Path, base_id: str) -> str:
    """Append-only benchmark specification helper: use base_id if free, else -v2, -v3, ..."""
    if not (exp_root / base_id).exists():
        return base_id
    idx = 2
    while (exp_root / f"{base_id}-v{idx}").exists():
        idx += 1
    return f"{base_id}-v{idx}"


def run_all(
    exp_root: Path,
    metadata_path: Path,
    runs_root: Path,
    compose_paths: list[Path],
    snapshot_dir: Path | None = None,
) -> dict[str, Any]:
    t1_attr_path = exp_root / "d5-ablation" / "features" / "t1-attribution.json"
    s_det = run_stratified_detect(
        exp_root, metadata_path, t1_attr_path, out_id=_next_exp_id(exp_root, "hardening-stratified-detect")
    )
    s_rca = run_stratified_rca(
        exp_root, metadata_path, runs_root, out_id=_next_exp_id(exp_root, "hardening-stratified-rca")
    )
    s_int = run_exclude_integration(
        exp_root,
        metadata_path,
        runs_root,
        compose_paths,
        out_id=_next_exp_id(exp_root, "hardening-exclude-integration"),
    )
    s_mas = run_rca_master(
        exp_root,
        metadata_path,
        runs_root,
        s_int["full"],
        out_id=_next_exp_id(exp_root, "hardening-rca-master"),
    )

    if snapshot_dir is not None:
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        for name, bundle in (
            ("stratified-detect", s_det),
            ("stratified-rca", s_rca),
            ("exclude-integration", s_int),
            ("rca-master", s_mas),
        ):
            (snapshot_dir / f"{name}.md").write_text(bundle["headline"], encoding="utf-8")
            (snapshot_dir / f"{name}.json").write_text(
                json.dumps(bundle["full"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

    return {
        "generatedAt": _now(),
        "expDirs": {
            "stratifiedDetect": s_det["expDir"],
            "stratifiedRca": s_rca["expDir"],
            "excludeIntegration": s_int["expDir"],
            "rcaMaster": s_mas["expDir"],
        },
        "snapshotDir": str(snapshot_dir) if snapshot_dir else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval_hardening")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--metadata", default=str(ROOT / ".runtime" / "dataset-40" / "metadata.jsonl"))
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--compose", nargs="*", default=None)
    parser.add_argument("--snapshot-dir", default=str(ROOT / "docs" / "dataset" / "hardening"))
    args = parser.parse_args(argv)
    compose_paths = [
        p if p.is_absolute() else ROOT / p
        for p in (Path(x) for x in (args.compose or COMPOSE_FILES_DEFAULT))
        if (p if p.is_absolute() else ROOT / p).exists()
    ]
    summary = run_all(
        Path(args.exp_root),
        Path(args.metadata),
        Path(args.runs_root),
        compose_paths,
        Path(args.snapshot_dir) if args.snapshot_dir else None,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
