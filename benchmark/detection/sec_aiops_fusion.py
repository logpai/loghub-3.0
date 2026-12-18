"""Offline Cross-Domain Fusion: AIOps {L, M, P, T} + Security {IDS, WAF, Sigma, Flow}.

Answers the direct RQ3 follow-up: "Does fusing AIOps multi-modal signals with
security detectors (Suricata 7, TShark 4.2, Flow-IF, OWASP CRS v4, Sigma, and
Security Multimodal LLM) break the 20.0% global zero-FP ceiling?"

Uses the exact same pre-registered zero-leakage control-normalized max fusion
rule as ``d5_ablation.py`` (each component score divided by its maximum across
all 120 fixed-channel controls; subset score = max ratio; 0-FP on controls by
construction), writes an benchmark specification experiment directory ``d5-sec-fusion``, and
reports Global 0-FP, Per-Component 0-FP, ROC-AUC, PR-AUC, scenarios detected,
and N=40 scenario-clustered paired permutation p vs ``d5_LMP``.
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

from benchmark.detection.cluster_stats import (  # noqa: E402
    cluster_bootstrap_mean_ci,
    paired_permutation_p,
    paired_wilcoxon_p,
    per_component_hit0fp,
)
from benchmark.detection.d2_single_channel import build_labels, load_instances  # noqa: E402
from benchmark.detection.derive_metrics import _auc, average_precision, derive, threshold_at_fpr  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402
from benchmark.detection.eval_hardening import _read_jsonl  # noqa: E402

L_COMPONENTS = ("d2a", "d2b", "d2c", "floor")
M_COMPONENTS = ("d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host")
P_COMPONENTS = ("d5_pcap_bytes", "d5_pcap_pkts", "d5_pcap_flows", "d5_pcap_syns")
T_COMPONENTS = ("t_trace_audit", "t_trace_spans", "t_trace_conflict")
SEC_RULE_COMPONENTS = ("sec_suricata_alerts", "sec_suricata_anomalies", "sec_crs_inbound", "sec_sigma_delta")
SEC_OFFICIAL_RULE_COMPONENTS = ("sec_suricata_alerts", "sec_suricata_anomalies", "crs4_pl1_inbound", "crs4_pl2_total", "sigmahq_delta")
SEC_NETML_COMPONENTS = ("sec_tshark_expert", "sec_tshark_flow_if")
SEC_LLM_COMPONENTS = ("sec_llm_mm",)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _index_scores(scores_path: Path) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for row in _read_jsonl(scores_path):
        iid = str(row["instanceId"])
        entry: dict[str, float] = {}
        for k, v in (row.get("scores") or {}).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                entry[str(k)] = float(v)
        out[iid] = entry
    return out


def _control_max(raw: dict[str, dict[str, float]], ctrl_ids: list[str], components: tuple[str, ...]) -> dict[str, float]:
    cmax: dict[str, float] = {}
    for comp in components:
        vals = [raw.get(iid, {}).get(comp, 0.0) for iid in ctrl_ids]
        cmax[comp] = max(vals) if vals else 0.0
    return cmax


def _norm_ratio(val: float, denom: float) -> float:
    if denom > 0.0:
        return val / denom
    return 1.0 + val if val > 0.0 else 0.0


def run_fusion(
    exp_root: Path,
    metadata_path: Path,
    out_dir: Path,
    exp_id: str = "d5-sec-fusion",
    source_prefix: str = "",
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    ctrl_ids = [str(inst["instanceId"]) for inst in instances if inst.get("channel") == "referenceFixed"]

    # Merge raw component scores from canonical benchmark specification directories
    merged: dict[str, dict[str, float]] = {str(inst["instanceId"]): {} for inst in instances}
    p = source_prefix
    sources = [
        exp_root / f"{p}d5-ablation" / "scores.jsonl",
        exp_root / f"{p}d5-ablation-v2" / "scores.jsonl",
        exp_root / f"{p}sec-suricata" / "scores.jsonl",
        exp_root / f"{p}sec-tshark" / "scores.jsonl",
        exp_root / f"{p}sec-owasp-crs" / "scores.jsonl",
        exp_root / f"{p}sec-owasp-crs-official" / "scores.jsonl",
        exp_root / f"{p}sec-sigma" / "scores.jsonl",
        exp_root / f"{p}sec-sigmahq-official" / "scores.jsonl",
        exp_root / f"{p}sec-llm-multimodal" / "scores.jsonl",
        exp_root / f"{p}sec-llm-mm" / "scores.jsonl",
    ]
    for sp in sources:
        if not sp.exists():
            continue
        idx = _index_scores(sp)
        for iid, vals in idx.items():
            if iid in merged:
                merged[iid].update(vals)

    all_comps = tuple(
        dict.fromkeys(
            L_COMPONENTS
            + M_COMPONENTS
            + P_COMPONENTS
            + T_COMPONENTS
            + SEC_RULE_COMPONENTS
            + SEC_OFFICIAL_RULE_COMPONENTS
            + SEC_NETML_COMPONENTS
            + SEC_LLM_COMPONENTS
        )
    )
    cmax = _control_max(merged, ctrl_ids, all_comps)

    subsets: list[tuple[str, str, tuple[str, ...]]] = [
        ("sec_rules", "Security Rules Only (Suricata+CRS+Sigma)", SEC_RULE_COMPONENTS),
        ("sec_official_rules", "Official Upstream Rules (Suricata+CRS v4.31+SigmaHQ)", SEC_OFFICIAL_RULE_COMPONENTS),
        ("sec_all_det", "All Deterministic Security (+TShark/Flow-IF)", SEC_RULE_COMPONENTS + SEC_NETML_COMPONENTS),
        ("sec_all_llm", "All Security (+Security Multimodal LLM)", SEC_RULE_COMPONENTS + SEC_NETML_COMPONENTS + SEC_LLM_COMPONENTS),
        ("d5_LMP", "AIOps 3-Modality {L,M,P} (Anchor)", L_COMPONENTS + M_COMPONENTS + P_COMPONENTS),
        ("d5_LMP_SecRules", "AIOps {L,M,P} + Security Rules", L_COMPONENTS + M_COMPONENTS + P_COMPONENTS + SEC_RULE_COMPONENTS),
        (
            "d5_LMP_OfficialSec",
            "AIOps {L,M,P} + Official Upstream Security (Suricata+CRS v4.31+SigmaHQ+TShark+LLM)",
            L_COMPONENTS + M_COMPONENTS + P_COMPONENTS + SEC_OFFICIAL_RULE_COMPONENTS + SEC_NETML_COMPONENTS + SEC_LLM_COMPONENTS,
        ),
        (
            "d5_LMP_SecAll",
            "AIOps {L,M,P} + All Deterministic Security",
            L_COMPONENTS + M_COMPONENTS + P_COMPONENTS + SEC_RULE_COMPONENTS + SEC_NETML_COMPONENTS,
        ),
        (
            "d5_LMP_SecLLM",
            "AIOps {L,M,P} + All Security + Sec MM-LLM",
            L_COMPONENTS + M_COMPONENTS + P_COMPONENTS + SEC_RULE_COMPONENTS + SEC_NETML_COMPONENTS + SEC_LLM_COMPONENTS,
        ),
        (
            "d5_LMPT_SecAll",
            "4-Modality {L,M,P,T} + All Deterministic Security",
            L_COMPONENTS + M_COMPONENTS + P_COMPONENTS + T_COMPONENTS + SEC_RULE_COMPONENTS + SEC_NETML_COMPONENTS,
        ),
    ]
    method_names = [m for m, _, _ in subsets]

    score_rows: list[dict[str, Any]] = []
    for inst in instances:
        iid = str(inst["instanceId"])
        raw_i = merged[iid]
        row_scores: dict[str, float] = {}
        for mname, _label, comps in subsets:
            present = [c for c in comps if c in raw_i]
            row_scores[mname] = max((_norm_ratio(raw_i[c], cmax[c]) for c in present), default=0.0)
        score_rows.append(
            {
                "instanceId": iid,
                "scenarioId": str(inst["scenarioId"]),
                "round": int(inst["round"]),
                "channel": str(inst["channel"]),
                "component": str(inst.get("component") or ""),
                "scores": row_scores,
            }
        )

    # Write benchmark specification experiment directory (replace only if regenerating this derived fusion dir)
    exp_dir_path = exp_root / exp_id
    if not exp_dir_path.exists():
        labels = build_labels(instances)
        config = {
            "family": "d5-sec-fusion",
            "methods": method_names,
            "controlMax": cmax,
            "bootstrapRounds": 2000,
            "bootstrapSeed": 20261119,
        }
        exp = ExperimentDir(exp_root, exp_id, config, {"metadata": str(metadata_path)})
        exp.write_labels(labels)
        for sr in score_rows:
            exp.write_score_row(sr)
        exp.close()
        derive(exp_dir_path)

    # Evaluate Global 0-FP, Per-Component 0-FP, ROC-AUC, PR-AUC, and N=40 cluster p vs d5_LMP
    def _hits_by_scenario(m: str) -> dict[str, float]:
        neg = [float(r["scores"][m]) for r in score_rows if r["channel"] == "referenceFixed"]
        thr = threshold_at_fpr(neg, 0.0)
        by_s: dict[str, list[float]] = {}
        for r in score_rows:
            if r["channel"] == "current":
                by_s.setdefault(str(r["scenarioId"]), []).append(1.0 if float(r["scores"][m]) > thr else 0.0)
        return {s: sum(v) / len(v) for s, v in by_s.items()}

    anchor_by_s = _hits_by_scenario("d5_LMP")
    scenarios = sorted(anchor_by_s)

    summary_rows: list[dict[str, Any]] = []
    for mname, label, _comps in subsets:
        pos = [float(r["scores"][mname]) for r in score_rows if r["channel"] == "current"]
        neg = [float(r["scores"][mname]) for r in score_rows if r["channel"] == "referenceFixed"]
        t0 = threshold_at_fpr(neg, 0.0)
        t5 = threshold_at_fpr(neg, 0.05)
        hit0 = sum(1 for x in pos if x > t0) / max(1, len(pos))
        hit5 = sum(1 for x in pos if x > t5) / max(1, len(pos))
        pc_hit0 = per_component_hit0fp(score_rows, mname)
        auc = _auc(pos, neg)
        pr = average_precision(pos, neg)
        m_by_s = _hits_by_scenario(mname)
        scen_det = sum(1 for s in scenarios if m_by_s[s] >= 0.5)
        deltas = [m_by_s[s] - anchor_by_s[s] for s in scenarios]
        diff = sum(deltas) / max(1, len(deltas))
        ci = cluster_bootstrap_mean_ci(deltas) if mname != "d5_LMP" else [0.0, 0.0]
        p_perm = paired_permutation_p(deltas) if mname != "d5_LMP" else 1.0
        p_wil = paired_wilcoxon_p(deltas) if mname != "d5_LMP" else 1.0
        summary_rows.append(
            {
                "method": mname,
                "label": label,
                "hit0fpGlobal": hit0,
                "hit0fpPerComponent": pc_hit0,
                "hit5fpGlobal": hit5,
                "auc": auc,
                "prAuc": pr,
                "scenariosDetected": scen_det,
                "scenariosTotal": len(scenarios),
                "deltaVsLMP": diff,
                "deltaCI95": ci,
                "scenPermP": p_perm,
                "scenWilcoxP": p_wil,
            }
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"generatedAt": _now(), "expDir": str(exp_dir_path), "rows": summary_rows}
    (out_dir / "aiops-sec-fusion.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        "# Cross-Domain AIOps + Security Multi-Modal Fusion (Offline RQ3 Follow-Up)",
        "",
        f"Generated {_now()}. Zero-leakage control-normalized max fusion over {len(score_rows)}-window benchmark specification scores (controls = {len(ctrl_ids)} fixed runs; N={len(scenarios)} scenario-clustered paired permutation p vs `d5_LMP`).",
        "",
        "| subset | Global 0-FP | **Per-Comp 0-FP** | Global 5%FP | ROC-AUC | PR-AUC | scenarios | Δ vs `d5_LMP` (95% CI) | N=40 perm p |",
        "|---|---:|---:|---:|---:|---:|---:|---|---:|",
    ]
    for r in summary_rows:
        d_str = "ref" if r["method"] == "d5_LMP" else f"{r['deltaVsLMP']*100:+.1f}pp ({r['deltaCI95'][0]*100:+.1f}..{r['deltaCI95'][1]*100:+.1f}pp)"
        p_str = "—" if r["method"] == "d5_LMP" else f"{r['scenPermP']:.4f}"
        md.append(
            f"| {r['label']} | {r['hit0fpGlobal']*100:.1f}% | **{r['hit0fpPerComponent']*100:.1f}%** | "
            f"{r['hit5fpGlobal']*100:.1f}% | {r['auc']:.3f} | {r['prAuc']:.3f} | "
            f"{r['scenariosDetected']}/{r['scenariosTotal']} | {d_str} | {p_str} |"
        )
    (out_dir / "aiops-sec-fusion.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_aiops_fusion")
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--exp-id", default="d5-sec-fusion")
    parser.add_argument("--source-prefix", default="", help="optional source dir prefix (e.g., 'phaseB-')")
    args = parser.parse_args(argv)
    res = run_fusion(Path(args.exp_root), Path(args.metadata), Path(args.out_dir), args.exp_id, args.source_prefix)
    print(json.dumps({"rows": len(res["rows"]), "expDir": res["expDir"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
