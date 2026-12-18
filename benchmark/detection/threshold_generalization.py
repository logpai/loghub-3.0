"""Offline out-of-sample threshold generalization audit (zero Docker runs).

Reads existing benchmark specification ``scores.jsonl`` files for the base corpus (240 runs,
40 CVEs x 3 rounds) and the independent live-load corpus (``phaseB-v2``,
80 runs, 40 CVEs x 1 round) and evaluates:

1. Retrospective base operating points: TPR@0%-FP, TPR@1%-FPR, TPR@5%-FPR,
   and ROC-AUC, each with 95% scenario-clustered bootstrap CIs.
2. Leave-one-CVE-out (LOCO, 40 folds): threshold calibrated strictly on the
   other 39 CVEs' 117 blocked runs, evaluated on held-out CVE's exploited and
   unseen blocked runs (both TPR and FPR).
3. Leave-one-round-out (LORO, 3 folds): threshold calibrated strictly on 2
   rounds' 80 blocked runs (all 40 CVEs seen), evaluated on the held-out round's
   40 exploited and 40 unseen blocked runs (both TPR and FPR).
4. Cross-corpus frozen-threshold transfer (Base -> Live-load): threshold frozen
   strictly on all 120 base blocked runs and applied unchanged to the 80 unseen
   live-load runs (40 exploited + 40 blocked).
5. Negative-pool-size sensitivity (500 stratified draws for |N_cal| in
   {12, 30, 60, 90}): held-out exploited TPR and unseen-blocked FPR under
   max-threshold calibration.

For multi-source union fusions (d5_LMP, d5_LMP_OfficialSec, sec_official_rules),
all per-source normalization denominators are recomputed strictly inside each
calibration split (zero leakage).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import random
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.detection.derive_metrics import _auc, threshold_at_fpr  # noqa: E402

SEED = 20261128
BOOT_ROUNDS = 2000
SUBSAMPLE_DRAWS = 500
POOL_SIZES = (12, 30, 60, 90)

# Canonical 19 single-source detectors from Table 4 (tab3_q2_detection.py)
# (label, base_exp, pb_exp_or_none, method)
SINGLE_DETECTORS: list[tuple[str, str, str | None, str]] = [
    ("Template novelty", "d2-statistical-rerun", "phaseB-d2-stat", "d2a"),
    ("Memory growth", "d2-statistical-rerun", "phaseB-d2-stat", "d2d_intra_mem"),
    ("PCA (raw logs)", "d2-traditional-rerun", None, "d2e"),
    ("PCA (per-comp)", "d2-drain-fairness", None, "percomp_drain_pca"),
    ("DeepLog (per-comp)", "d2-drain-fairness", None, "percomp_drain_deeplog"),
    ("LogBERT (per-comp)", "d2-drain-fairness", None, "percomp_drain_logbert"),
    ("DeepLog (pooled)", "d2-neural-port", None, "d2i"),
    ("LogAnomaly (pooled)", "d2-neural-port", None, "d2j"),
    ("RobustLog", "d2m-loso", None, "d2m"),
    ("Chronos", "t4-chronos-detect", "phaseB-chronos-detect", "t4_chronos"),
    ("SigLLM", "t4-sigllm-detect", None, "t4_sigllm"),
    ("LogRAG", "t4-lograg", None, "t4_lograg"),
    ("LLM judge", "d2-llm-judge", None, "d2n"),
    ("Suricata 7", "sec-suricata", "phaseB-sec-suricata", "sec_suricata_anomalies"),
    ("OWASP CRS v4.31", "sec-owasp-crs-official", "phaseB-sec-owasp-crs-official", "crs4_pl1_inbound"),
    ("SigmaHQ", "sec-sigmahq-official", "phaseB-sec-sigmahq-official", "sigmahq_delta"),
    ("TShark 4.2", "sec-tshark", "phaseB-sec-tshark", "sec_tshark_expert"),
    ("Flow Isolation Forest", "sec-tshark", "phaseB-sec-tshark", "sec_tshark_flow_if"),
    ("Multimodal LLM", "sec-llm-multimodal", "phaseB-sec-llm-mm", "sec_llm_mm"),
]

L_COMPONENTS = ("d2a", "d2b", "d2c", "floor")
M_COMPONENTS = ("d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host")
P_COMPONENTS = ("d5_pcap_bytes", "d5_pcap_pkts", "d5_pcap_flows", "d5_pcap_syns")
SEC_OFFICIAL_RULE_COMPONENTS = (
    "sec_suricata_alerts",
    "sec_suricata_anomalies",
    "crs4_pl1_inbound",
    "crs4_pl2_total",
    "sigmahq_delta",
)
SEC_NETML_COMPONENTS = ("sec_tshark_expert", "sec_tshark_flow_if")
SEC_LLM_COMPONENTS = ("sec_llm_mm",)

FUSION_SPECS: list[tuple[str, str, tuple[str, ...]]] = [
    ("Union {L,M,P}", "d5_LMP", L_COMPONENTS + M_COMPONENTS + P_COMPONENTS),
    (
        "Union {L,M,P} + security",
        "d5_LMP_OfficialSec",
        L_COMPONENTS
        + M_COMPONENTS
        + P_COMPONENTS
        + SEC_OFFICIAL_RULE_COMPONENTS
        + SEC_NETML_COMPONENTS
        + SEC_LLM_COMPONENTS,
    ),
    ("Security engines alone", "sec_official_rules", SEC_OFFICIAL_RULE_COMPONENTS),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def _extract_records(path: Path, method: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in _read_jsonl(path):
        val = (row.get("scores") or {}).get(method)
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        ch = str(row.get("channel") or "")
        if ch not in ("current", "referenceFixed"):
            continue
        out.append(
            {
                "scenarioId": str(row["scenarioId"]),
                "round": int(row.get("round") or 0),
                "channel": ch,
                "score": float(val),
            }
        )
    return out


def _cluster_rate_ci(
    hits_by_scen: dict[str, tuple[int, int]],
    rounds: int = BOOT_ROUNDS,
    seed: int = SEED,
) -> tuple[float, list[float]]:
    scens = sorted(hits_by_scen)
    if not scens:
        return 0.0, [0.0, 0.0]
    tot_h = sum(hits_by_scen[s][0] for s in scens)
    tot_n = sum(hits_by_scen[s][1] for s in scens)
    point = tot_h / max(1, tot_n)
    rng = random.Random(seed)
    n_s = len(scens)
    boots: list[float] = []
    for _ in range(rounds):
        bh = bn = 0
        for _i in range(n_s):
            h, n = hits_by_scen[scens[rng.randrange(n_s)]]
            bh += h
            bn += n
        boots.append(bh / max(1, bn))
    boots.sort()
    return point, [boots[int(0.025 * rounds)], boots[min(int(0.975 * rounds), rounds - 1)]]


def _cluster_auc_ci(
    records: list[dict[str, Any]],
    rounds: int = BOOT_ROUNDS,
    seed: int = SEED,
) -> tuple[float, list[float]]:
    pos_all = [r["score"] for r in records if r["channel"] == "current"]
    neg_all = [r["score"] for r in records if r["channel"] == "referenceFixed"]
    point = _auc(pos_all, neg_all) if (pos_all and neg_all) else 0.5
    by_scen: dict[str, tuple[list[float], list[float]]] = {}
    for r in records:
        p, n = by_scen.setdefault(r["scenarioId"], ([], []))
        if r["channel"] == "current":
            p.append(r["score"])
        else:
            n.append(r["score"])
    scens = sorted(by_scen)
    rng = random.Random(seed)
    n_s = len(scens)
    boots: list[float] = []
    for _ in range(rounds):
        bp: list[float] = []
        bn: list[float] = []
        for _i in range(n_s):
            p, n = by_scen[scens[rng.randrange(n_s)]]
            bp.extend(p)
            bn.extend(n)
        boots.append(_auc(bp, bn) if (bp and bn) else 0.5)
    boots.sort()
    return point, [boots[int(0.025 * rounds)], boots[min(int(0.975 * rounds), rounds - 1)]]


def _eval_single(
    base_recs: list[dict[str, Any]],
    pb_recs: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    base_pos = [r for r in base_recs if r["channel"] == "current"]
    base_neg = [r for r in base_recs if r["channel"] == "referenceFixed"]
    neg_scores = [r["score"] for r in base_neg]

    # 1. Retrospective operating points on Base
    retro: dict[str, Any] = {}
    for tag, fpr in (("0fp", 0.0), ("1fp", 0.01), ("5fp", 0.05)):
        tau = threshold_at_fpr(neg_scores, fpr)
        by_s: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for r in base_pos:
            by_s[r["scenarioId"]][1] += 1
            if r["score"] > tau:
                by_s[r["scenarioId"]][0] += 1
        pt, ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in by_s.items()})
        retro[f"tpr_{tag}"] = pt
        retro[f"tpr_{tag}_ci95"] = ci
        retro[f"tau_{tag}"] = tau
    auc_pt, auc_ci = _cluster_auc_ci(base_recs)
    retro["roc_auc"] = auc_pt
    retro["roc_auc_ci95"] = auc_ci

    # 2. Leave-One-CVE-Out (LOCO, 40 folds)
    scens = sorted({r["scenarioId"] for r in base_recs})
    loco: dict[str, Any] = {}
    for tag, fpr in (("0fp", 0.0), ("5fp", 0.05)):
        tpr_s: dict[str, tuple[int, int]] = {}
        fpr_s: dict[str, tuple[int, int]] = {}
        for s in scens:
            cal_neg = [r["score"] for r in base_neg if r["scenarioId"] != s]
            tau = threshold_at_fpr(cal_neg, fpr)
            s_pos = [r for r in base_pos if r["scenarioId"] == s]
            s_neg = [r for r in base_neg if r["scenarioId"] == s]
            tpr_s[s] = (sum(1 for r in s_pos if r["score"] > tau), len(s_pos))
            fpr_s[s] = (sum(1 for r in s_neg if r["score"] > tau), len(s_neg))
        t_pt, t_ci = _cluster_rate_ci(tpr_s)
        f_pt, f_ci = _cluster_rate_ci(fpr_s)
        loco[f"tpr_{tag}"] = t_pt
        loco[f"tpr_{tag}_ci95"] = t_ci
        loco[f"fpr_{tag}"] = f_pt
        loco[f"fpr_{tag}_ci95"] = f_ci

    # 3. Leave-One-Round-Out (LORO, 3 folds)
    rounds_set = sorted({r["round"] for r in base_recs if r["round"] > 0})
    loro: dict[str, Any] = {}
    if len(rounds_set) >= 2:
        for tag, fpr in (("0fp", 0.0), ("5fp", 0.05)):
            tpr_s_acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
            fpr_s_acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
            for k in rounds_set:
                cal_neg = [r["score"] for r in base_neg if r["round"] != k]
                tau = threshold_at_fpr(cal_neg, fpr)
                for r in base_pos:
                    if r["round"] == k:
                        tpr_s_acc[r["scenarioId"]][1] += 1
                        if r["score"] > tau:
                            tpr_s_acc[r["scenarioId"]][0] += 1
                for r in base_neg:
                    if r["round"] == k:
                        fpr_s_acc[r["scenarioId"]][1] += 1
                        if r["score"] > tau:
                            fpr_s_acc[r["scenarioId"]][0] += 1
            t_pt, t_ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in tpr_s_acc.items()})
            f_pt, f_ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in fpr_s_acc.items()})
            loro[f"tpr_{tag}"] = t_pt
            loro[f"tpr_{tag}_ci95"] = t_ci
            loro[f"fpr_{tag}"] = f_pt
            loro[f"fpr_{tag}_ci95"] = f_ci

    # 4. Base -> Live-load frozen threshold
    live_transfer: dict[str, Any] | None = None
    if pb_recs:
        pb_pos = [r for r in pb_recs if r["channel"] == "current"]
        pb_neg = [r for r in pb_recs if r["channel"] == "referenceFixed"]
        live_transfer = {}
        for tag in ("0fp", "5fp"):
            tau = retro[f"tau_{tag}"]
            tpr_s = {
                r["scenarioId"]: (1 if r["score"] > tau else 0, 1)
                for r in pb_pos
            }
            fpr_s = {
                r["scenarioId"]: (1 if r["score"] > tau else 0, 1)
                for r in pb_neg
            }
            t_pt, t_ci = _cluster_rate_ci(tpr_s)
            f_pt, f_ci = _cluster_rate_ci(fpr_s)
            live_transfer[f"tpr_{tag}"] = t_pt
            live_transfer[f"tpr_{tag}_ci95"] = t_ci
            live_transfer[f"fpr_{tag}"] = f_pt
            live_transfer[f"fpr_{tag}_ci95"] = f_ci
        pb_auc, pb_auc_ci = _cluster_auc_ci(pb_recs)
        live_transfer["live_roc_auc"] = pb_auc
        live_transfer["live_roc_auc_ci95"] = pb_auc_ci

    # 5. Negative-pool-size sensitivity (max threshold on random k blocked runs)
    rng = random.Random(SEED)
    pool_sens: dict[str, Any] = {}
    n_neg = len(base_neg)
    pos_vals = [r["score"] for r in base_pos]
    for k in POOL_SIZES:
        if k >= n_neg:
            continue
        tprs: list[float] = []
        fprs: list[float] = []
        indices = list(range(n_neg))
        for _ in range(SUBSAMPLE_DRAWS):
            cal_idx = set(rng.sample(indices, k))
            tau = max(base_neg[i]["score"] for i in cal_idx)
            unseen = [base_neg[i]["score"] for i in indices if i not in cal_idx]
            tprs.append(sum(1 for v in pos_vals if v > tau) / len(pos_vals))
            fprs.append(sum(1 for v in unseen if v > tau) / len(unseen))
        tprs.sort()
        fprs.sort()
        pool_sens[str(k)] = {
            "tpr_med": tprs[len(tprs) // 2],
            "tpr_ci95": [tprs[int(0.025 * len(tprs))], tprs[int(0.975 * len(tprs))]],
            "unseen_fpr_med": fprs[len(fprs) // 2],
            "unseen_fpr_ci95": [fprs[int(0.025 * len(fprs))], fprs[int(0.975 * len(fprs))]],
        }

    return {
        "retrospective": retro,
        "loco": loco,
        "loro": loro,
        "base_to_live_frozen": live_transfer,
        "pool_sensitivity": pool_sens,
    }


def _load_merged_raw(exp_root: Path, prefix: str = "") -> list[dict[str, Any]]:
    sources = [
        exp_root / f"{prefix}d5-ablation" / "scores.jsonl",
        exp_root / f"{prefix}sec-suricata" / "scores.jsonl",
        exp_root / f"{prefix}sec-tshark" / "scores.jsonl",
        exp_root / f"{prefix}sec-owasp-crs-official" / "scores.jsonl",
        exp_root / f"{prefix}sec-sigmahq-official" / "scores.jsonl",
        exp_root / f"{prefix}sec-llm-multimodal" / "scores.jsonl",
        exp_root / f"{prefix}sec-llm-mm" / "scores.jsonl",
    ]
    by_iid: dict[str, dict[str, Any]] = {}
    for sp in sources:
        if not sp.exists():
            continue
        for row in _read_jsonl(sp):
            iid = str(row["instanceId"])
            ch = str(row.get("channel") or "")
            if ch not in ("current", "referenceFixed"):
                continue
            rec = by_iid.setdefault(
                iid,
                {
                    "instanceId": iid,
                    "scenarioId": str(row["scenarioId"]),
                    "round": int(row.get("round") or 0),
                    "channel": ch,
                    "raw": {},
                },
            )
            for k, v in (row.get("scores") or {}).items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    rec["raw"][str(k)] = float(v)
    return list(by_iid.values())


def _fuse_score(raw: dict[str, float], denoms: dict[str, float], comps: tuple[str, ...]) -> float:
    best = 0.0
    for c in comps:
        val = float(raw.get(c, 0.0))
        d = denoms[c]
        if d > 0.0:
            r = val / d
        else:
            r = 1.0 + val if val > 0.0 else 0.0
        if r > best:
            best = r
    return best


def _fit_denoms(cal_neg: list[dict[str, Any]], comps: tuple[str, ...]) -> dict[str, float]:
    out: dict[str, float] = {}
    for c in comps:
        vals = [float(r["raw"].get(c, 0.0)) for r in cal_neg]
        out[c] = max(vals) if vals else 0.0
    return out


def _eval_union_zero_leakage(
    base_raw: list[dict[str, Any]],
    pb_raw: list[dict[str, Any]],
    comps: tuple[str, ...],
) -> dict[str, Any]:
    base_pos = [r for r in base_raw if r["channel"] == "current"]
    base_neg = [r for r in base_raw if r["channel"] == "referenceFixed"]

    # 1. Retrospective on base (denoms on all 120 base blocked; alarm if fused > 1.0)
    full_denoms = _fit_denoms(base_neg, comps)
    full_recs = [
        {
            "scenarioId": r["scenarioId"],
            "round": r["round"],
            "channel": r["channel"],
            "score": _fuse_score(r["raw"], full_denoms, comps),
        }
        for r in base_raw
    ]
    neg_scores = [r["score"] for r in full_recs if r["channel"] == "referenceFixed"]
    pos_recs = [r for r in full_recs if r["channel"] == "current"]

    retro: dict[str, Any] = {}
    for tag, fpr in (("0fp", 0.0), ("1fp", 0.01), ("5fp", 0.05)):
        tau = threshold_at_fpr(neg_scores, fpr)
        by_s: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for r in pos_recs:
            by_s[r["scenarioId"]][1] += 1
            if r["score"] > tau:
                by_s[r["scenarioId"]][0] += 1
        pt, ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in by_s.items()})
        retro[f"tpr_{tag}"] = pt
        retro[f"tpr_{tag}_ci95"] = ci
    auc_pt, auc_ci = _cluster_auc_ci(full_recs)
    retro["roc_auc"] = auc_pt
    retro["roc_auc_ci95"] = auc_ci

    # 2. Zero-leakage LOCO (recompute per-source denoms strictly on 39 other CVEs)
    scens = sorted({r["scenarioId"] for r in base_raw})
    tpr_s: dict[str, tuple[int, int]] = {}
    fpr_s: dict[str, tuple[int, int]] = {}
    for s in scens:
        cal_neg = [r for r in base_neg if r["scenarioId"] != s]
        denoms = _fit_denoms(cal_neg, comps)
        s_pos = [r for r in base_pos if r["scenarioId"] == s]
        s_neg = [r for r in base_neg if r["scenarioId"] == s]
        tpr_s[s] = (sum(1 for r in s_pos if _fuse_score(r["raw"], denoms, comps) > 1.0), len(s_pos))
        fpr_s[s] = (sum(1 for r in s_neg if _fuse_score(r["raw"], denoms, comps) > 1.0), len(s_neg))
    lt_pt, lt_ci = _cluster_rate_ci(tpr_s)
    lf_pt, lf_ci = _cluster_rate_ci(fpr_s)
    loco = {
        "tpr_0fp": lt_pt,
        "tpr_0fp_ci95": lt_ci,
        "fpr_0fp": lf_pt,
        "fpr_0fp_ci95": lf_ci,
    }

    # 3. Zero-leakage LORO (recompute per-source denoms strictly on other 2 rounds)
    rounds_set = sorted({r["round"] for r in base_raw if r["round"] > 0})
    tpr_r: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    fpr_r: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for k in rounds_set:
        cal_neg = [r for r in base_neg if r["round"] != k]
        denoms = _fit_denoms(cal_neg, comps)
        for r in base_pos:
            if r["round"] == k:
                tpr_r[r["scenarioId"]][1] += 1
                if _fuse_score(r["raw"], denoms, comps) > 1.0:
                    tpr_r[r["scenarioId"]][0] += 1
        for r in base_neg:
            if r["round"] == k:
                fpr_r[r["scenarioId"]][1] += 1
                if _fuse_score(r["raw"], denoms, comps) > 1.0:
                    fpr_r[r["scenarioId"]][0] += 1
    rt_pt, rt_ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in tpr_r.items()})
    rf_pt, rf_ci = _cluster_rate_ci({s: (v[0], v[1]) for s, v in fpr_r.items()})
    loro = {
        "tpr_0fp": rt_pt,
        "tpr_0fp_ci95": rt_ci,
        "fpr_0fp": rf_pt,
        "fpr_0fp_ci95": rf_ci,
    }

    # 4. Zero-leakage Base -> Live-load frozen (base denoms frozen, alarm if fused > 1.0)
    # Exclude components that are identically zero across the entire base corpus
    # (e.g., d2d pre-vs-in-window z-score, inactive without warm-up load).
    active_comps = tuple(
        c for c in comps if any(float(r["raw"].get(c, 0.0)) != 0.0 for r in base_raw)
    )
    pb_pos = [r for r in pb_raw if r["channel"] == "current"]
    pb_neg = [r for r in pb_raw if r["channel"] == "referenceFixed"]
    pb_scored = [
        {
            "scenarioId": r["scenarioId"],
            "round": r["round"],
            "channel": r["channel"],
            "score": _fuse_score(r["raw"], full_denoms, active_comps),
        }
        for r in pb_raw
    ]
    pb_tpr_s = {
        r["scenarioId"]: (1 if _fuse_score(r["raw"], full_denoms, active_comps) > 1.0 else 0, 1)
        for r in pb_pos
    }
    pb_fpr_s = {
        r["scenarioId"]: (1 if _fuse_score(r["raw"], full_denoms, active_comps) > 1.0 else 0, 1)
        for r in pb_neg
    }
    pt_pt, pt_ci = _cluster_rate_ci(pb_tpr_s)
    pf_pt, pf_ci = _cluster_rate_ci(pb_fpr_s)
    pb_auc, pb_auc_ci = _cluster_auc_ci(pb_scored)
    live_transfer = {
        "active_components": list(active_comps),
        "tpr_0fp": pt_pt,
        "tpr_0fp_ci95": pt_ci,
        "fpr_0fp": pf_pt,
        "fpr_0fp_ci95": pf_ci,
        "live_roc_auc": pb_auc,
        "live_roc_auc_ci95": pb_auc_ci,
    }

    # 5. Negative-pool-size sensitivity (zero-leakage denom fit on k blocked runs)
    rng = random.Random(SEED)
    pool_sens: dict[str, Any] = {}
    n_neg = len(base_neg)
    indices = list(range(n_neg))
    for k in POOL_SIZES:
        tprs: list[float] = []
        fprs: list[float] = []
        for _ in range(SUBSAMPLE_DRAWS):
            cal_idx = set(rng.sample(indices, k))
            cal_neg = [base_neg[i] for i in cal_idx]
            unseen = [base_neg[i] for i in indices if i not in cal_idx]
            denoms = _fit_denoms(cal_neg, comps)
            tprs.append(sum(1 for r in base_pos if _fuse_score(r["raw"], denoms, comps) > 1.0) / len(base_pos))
            fprs.append(sum(1 for r in unseen if _fuse_score(r["raw"], denoms, comps) > 1.0) / len(unseen))
        tprs.sort()
        fprs.sort()
        pool_sens[str(k)] = {
            "tpr_med": tprs[len(tprs) // 2],
            "tpr_ci95": [tprs[int(0.025 * len(tprs))], tprs[int(0.975 * len(tprs))]],
            "unseen_fpr_med": fprs[len(fprs) // 2],
            "unseen_fpr_ci95": [fprs[int(0.025 * len(fprs))], fprs[int(0.975 * len(fprs))]],
        }

    return {
        "retrospective": retro,
        "loco": loco,
        "loro": loro,
        "base_to_live_frozen": live_transfer,
        "pool_sensitivity": pool_sens,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exp-root", type=Path, default=ROOT / ".runtime" / "experiments")
    parser.add_argument("--phaseb-root", type=Path, default=ROOT / ".runtime" / "experiments" / "phaseB-v2")
    args = parser.parse_args()

    single_results: list[dict[str, Any]] = []
    for label, base_exp, pb_exp, method in SINGLE_DETECTORS:
        bp = args.exp_root / base_exp / "scores.jsonl"
        if not bp.exists():
            continue
        base_recs = _extract_records(bp, method)
        pb_recs = None
        if pb_exp:
            pp = args.phaseb_root / pb_exp / "scores.jsonl"
            if pp.exists():
                pb_recs = _extract_records(pp, method)
        res = _eval_single(base_recs, pb_recs)
        single_results.append(
            {"label": label, "base_exp": base_exp, "pb_exp": pb_exp, "method": method, **res}
        )

    base_raw = _load_merged_raw(args.exp_root, "")
    pb_raw = _load_merged_raw(args.phaseb_root, "phaseB-")
    fusion_results: list[dict[str, Any]] = []
    for label, method, comps in FUSION_SPECS:
        res = _eval_union_zero_leakage(base_raw, pb_raw, comps)
        fusion_results.append({"label": label, "method": method, "components": list(comps), **res})

    payload = {
        "generatedAt": _now(),
        "seed": SEED,
        "bootRounds": BOOT_ROUNDS,
        "subsampleDraws": SUBSAMPLE_DRAWS,
        "singleDetectors": single_results,
        "fusions": fusion_results,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
