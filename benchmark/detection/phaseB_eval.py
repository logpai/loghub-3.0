"""Phase B Live-Distractor Evaluation & Clean-vs-Live Comparison (benchmark specification ④).

Compares detection (D2 statistical, D5 fusion ladder, Security baselines,
Security Multimodal LLM) and RCA (d4_errkey, d4_graph, t4_mabc-noint) on the
Clean canonical corpus (Round 1 = 80w, matched round count for fair 1:1
comparison) versus the Phase B live-distractor corpus (40 scenarios x 2 channels
x 1 round = 80 live runs with real benign HTTP background load + real neighbor
container restarts).

Produces Markdown + JSON snapshots verifying:
1. Verdict neutrality (all 40 scenarios remain ``differential-verified``);
2. Distractor audit counts (total benign HTTP bursts + real neighbor restarts);
3. Detection Clean-R1 vs Phase-B-R1 hit@0FP, hit@5%FP, AUC, PR-AUC (and whether
   D5 modality fusion remains monotone under real ambient traffic);
4. RCA Clean-R1 vs Phase-B-R1 AC@1, fixed bias, lift, and scenario-clustered p.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.cluster_stats import evaluate_rca_clustered  # noqa: E402
from benchmark.detection.derive_metrics import _auc, average_precision, threshold_at_fpr  # noqa: E402
from benchmark.detection.eval_hardening import _read_jsonl, load_reference_targets  # noqa: E402


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def _pp(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:+.1f}pp"


def _eval_detect_rows(rows: list[dict[str, Any]], method: str, *, round_filter: int | None = None) -> dict[str, float]:
    sub = [r for r in rows if round_filter is None or int(r.get("round") or 0) == round_filter]
    pos = [
        float(r["scores"][method])
        for r in sub
        if r.get("channel") == "current"
        and isinstance((r.get("scores") or {}).get(method), (int, float))
        and not isinstance((r.get("scores") or {}).get(method), bool)
    ]
    neg = [
        float(r["scores"][method])
        for r in sub
        if r.get("channel") == "referenceFixed"
        and isinstance((r.get("scores") or {}).get(method), (int, float))
        and not isinstance((r.get("scores") or {}).get(method), bool)
    ]
    if not pos or not neg:
        return {"hit0fp": 0.0, "hit5fp": 0.0, "auc": 0.5, "prAuc": 0.5, "n": 0.0}
    t0 = threshold_at_fpr(neg, 0.0)
    t5 = threshold_at_fpr(neg, 0.05)
    return {
        "hit0fp": sum(1 for x in pos if x > t0) / len(pos),
        "hit5fp": sum(1 for x in pos if x > t5) / len(pos),
        "auc": _auc(pos, neg),
        "prAuc": average_precision(pos, neg),
        "n": float(len(pos)),
    }


def audit_distractor_logs(phase_b_meta_path: Path, runs_root: Path) -> dict[str, Any]:
    rows = _read_jsonl(phase_b_meta_path)
    total_bursts = 0
    total_restarts = 0
    verified = 0
    for r in rows:
        if r.get("comparisonStatus") == "differential-verified":
            verified += 1
        dpath = runs_root / str(r["instanceId"]) / "evidence" / "distractors.jsonl"
        if not dpath.exists():
            continue
        for line in dpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("kind") == "benign_http_burst":
                total_bursts += 1
            elif ev.get("kind") == "neighbor_restart_done" and ev.get("rc") == 0:
                total_restarts += 1
    return {
        "instances": len(rows),
        "differentialVerifiedInstances": verified,
        "benignHttpBursts": total_bursts,
        "completedNeighborRestarts": total_restarts,
    }


def audit_http200_compliance(phase_b_meta_path: Path, runs_root: Path) -> dict[str, Any]:
    """Audit strict HTTP-200 benign traffic compliance across Phase B distractors.jsonl."""
    rows = _read_jsonl(phase_b_meta_path)
    ok_200 = 0
    non_200 = 0
    post_gate_ok = 0
    post_gate_non = 0
    verified_services: set[str] = set()
    pruned_count = 0
    benign_windows = 0
    benign_pcaps = 0
    for r in rows:
        ev_dir = runs_root / str(r["instanceId"]) / "evidence"
        if (ev_dir / "benign-window.json").exists():
            benign_windows += 1
        if any(p.stat().st_size > 24 for p in ev_dir.glob("pretrigger-net-*.pcap")):
            benign_pcaps += 1
        dpath = ev_dir / "distractors.jsonl"
        if not dpath.exists():
            continue
        saw_gate = False
        for line in dpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("kind")
            if kind == "http200_gate":
                saw_gate = True
                for svc in ev.get("verifiedServices") or []:
                    verified_services.add(str(svc))
                pruned_count += len(ev.get("prunedTargets") or [])
            elif kind == "benign_http_burst":
                o = int(ev.get("ok200Count") or 0)
                n = int(ev.get("non200Count") or 0)
                ok_200 += o
                non_200 += n
                if saw_gate and int(ev.get("burst") or 0) > 1:
                    post_gate_ok += o
                    post_gate_non += n
    tot = ok_200 + non_200
    pg_tot = post_gate_ok + post_gate_non
    return {
        "ok200Requests": ok_200,
        "non200Requests": non_200,
        "http200Rate": (ok_200 / tot) if tot else None,
        "postGateOk200": post_gate_ok,
        "postGateNon200": post_gate_non,
        "postGateHttp200Rate": (post_gate_ok / pg_tot) if pg_tot else None,
        "verifiedServices": sorted(verified_services),
        "prunedTargetsTotal": pruned_count,
        "benignWindowsCaptured": benign_windows,
        "benignPcapsNonEmpty": benign_pcaps,
    }


def compute_decoy_hijack_stats(
    phase_b_exp_root: Path,
    phase_b_meta_path: Path,
    runs_root: Path,
) -> list[dict[str, Any]]:
    """Quantify exactly how often the single restarted neighbor container (and
    benign-HTTP targets) stole Rank-1 / Top-3 in Phase B RCA localization."""
    rows = _read_jsonl(phase_b_meta_path)
    restarted_by_iid: dict[str, str] = {}
    http_by_iid: dict[str, set[str]] = {}
    for r in rows:
        iid = str(r["instanceId"])
        dpath = runs_root / iid / "evidence" / "distractors.jsonl"
        if not dpath.exists():
            continue
        http_svcs: set[str] = set()
        for line in dpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("kind")
            svc = str(ev.get("service") or "")
            if kind == "init":
                for url in ev.get("trafficTargets") or []:
                    host = urlparse(str(url)).hostname
                    if host:
                        http_svcs.add(host)
            elif kind == "neighbor_restart_done" and ev.get("rc") == 0 and svc:
                restarted_by_iid[iid] = svc
            elif kind == "benign_http_burst" and svc:
                http_svcs.add(svc)
        http_by_iid[iid] = http_svcs

    specs: list[tuple[str, str, str]] = [
        ("phaseB-d4-rca", "d4_errkey", "d4_errkey"),
        ("phaseB-d4-rca", "d4_vol", "d4_vol"),
        ("phaseB-d4-rca", "d4_novel", "d4_novel"),
        ("phaseB-d4-rca", "d4_graph", "d4_graph (MicroRCA)"),
        ("phaseB-chronos-rca", "t4_chronos", "Chronos (TMLR'24)"),
        ("phaseB-rcaval", "baro", "BARO (FSE'24)"),
        ("phaseB-rcaval", "mmbaro", "mmbaro (FSE'24)"),
        ("phaseB-mabc-noint-rca", "t4_mabc", "mABC (no-think + no-int)"),
    ]
    out: list[dict[str, Any]] = []
    for exp_id, method, label in specs:
        sp = phase_b_exp_root / exp_id / "scores.jsonl"
        if not sp.exists():
            continue
        srows = _read_jsonl(sp)
        stats: dict[str, dict[str, int]] = {
            "current": {"n": 0, "restartTop1": 0, "restartTop3": 0, "httpTop1": 0, "anyDistractorTop1": 0},
            "referenceFixed": {"n": 0, "restartTop1": 0, "restartTop3": 0, "httpTop1": 0, "anyDistractorTop1": 0},
        }
        top1_counts: dict[str, int] = {}
        for sr in srows:
            ch = str(sr.get("channel") or "")
            if ch not in stats:
                continue
            iid = str(sr.get("instanceId") or "")
            vec = (sr.get("scores") or {}).get(method)
            if not isinstance(vec, dict) or not vec:
                stats[ch]["n"] += 1
                continue
            ranked = sorted(
                (
                    (float(v), str(s))
                    for s, v in vec.items()
                    if isinstance(v, (int, float)) and not isinstance(v, bool)
                ),
                key=lambda t: (-t[0], t[1]),
            )
            stats[ch]["n"] += 1
            if not ranked:
                continue
            top1 = ranked[0][1]
            top3 = {s for _, s in ranked[:3]}
            top1_counts[top1] = top1_counts.get(top1, 0) + 1
            rsvc = restarted_by_iid.get(iid, "")
            hsvcs = http_by_iid.get(iid, set())
            if rsvc and top1 == rsvc:
                stats[ch]["restartTop1"] += 1
            if rsvc and rsvc in top3:
                stats[ch]["restartTop3"] += 1
            if top1 in hsvcs:
                stats[ch]["httpTop1"] += 1
            if (rsvc and top1 == rsvc) or (top1 in hsvcs):
                stats[ch]["anyDistractorTop1"] += 1

        top_picked = sorted(top1_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        out.append(
            {
                "label": label,
                "method": method,
                "vuln": stats["current"],
                "fixed": stats["referenceFixed"],
                "topPickedServices": [{"service": s, "count": c} for s, c in top_picked],
            }
        )
    return out


def run_compare(
    clean_exp_root: Path,
    phase_b_exp_root: Path,
    clean_meta_path: Path,
    phase_b_meta_path: Path,
    runs_root: Path,
    out_dir: Path,
) -> dict[str, Any]:
    distractor_audit = audit_distractor_logs(phase_b_meta_path, runs_root)
    http200_audit = audit_http200_compliance(phase_b_meta_path, runs_root)

    detect_pairs: list[tuple[str, str, str, str]] = [
        ("d2-statistical-rerun", "phaseB-d2-stat", "d2a", "D2a Novel Templates"),
        ("d2-statistical-rerun", "phaseB-d2-stat", "d2b", "D2b Poisson Freq"),
        ("d2-statistical-rerun", "phaseB-d2-stat", "d2d_intra_mem", "D2d Intra-Win Mem"),
        ("d2-statistical-rerun", "phaseB-d2-stat", "floor", "Floor (Line Volume)"),
        ("d5-ablation", "phaseB-d5-ablation", "d5_L", "D5 {Logs}"),
        ("d5-ablation", "phaseB-d5-ablation", "d5_M", "D5 {Metrics}"),
        ("d5-ablation", "phaseB-d5-ablation", "d5_P", "D5 {Pcap}"),
        ("d5-ablation", "phaseB-d5-ablation", "d5_LMP", "D5 {Logs,Metrics,Pcap}"),
        ("sec-suricata", "phaseB-sec-suricata", "sec_suricata_alerts", "Suricata 7 IDS"),
        ("sec-tshark", "phaseB-sec-tshark", "sec_tshark_expert", "TShark 4.2 Expert"),
        ("sec-tshark", "phaseB-sec-tshark", "sec_tshark_flow_if", "Network Flow IF (LOSO)"),
        ("sec-owasp-crs-official", "phaseB-sec-owasp-crs-official", "crs4_pl1_inbound", "OWASP CRS v4.31 (PL1 Official)"),
        ("sec-owasp-crs-official", "phaseB-sec-owasp-crs-official", "crs4_pl2_total", "OWASP CRS v4.31 (PL2 Official)"),
        ("sec-sigmahq-official", "phaseB-sec-sigmahq-official", "sigmahq_delta", "SigmaHQ r2026-07 (Official)"),
        ("sec-owasp-crs", "phaseB-sec-owasp-crs", "sec_crs_inbound", "OWASP CRS Legacy (Inbound)"),
        ("sec-sigma", "phaseB-sec-sigma", "sec_sigma_delta", "Sigma Legacy"),
        ("sec-llm-multimodal", "phaseB-sec-llm-mm", "sec_llm_mm", "Security Multimodal LLM"),
        ("t4-chronos-detect", "phaseB-chronos-detect", "t4_chronos", "Chronos (TMLR'24)"),
        ("d5-sec-fusion", "phaseB-d5-sec-fusion", "d5_LMP_OfficialSec", "D5 {L,M,P} + Official Upstream Security"),
        ("d5-sec-fusion", "phaseB-d5-sec-fusion", "d5_LMP_SecAll", "D5 {L,M,P} + Det Security"),
        ("d5-sec-fusion", "phaseB-d5-sec-fusion", "d5_LMP_SecLLM", "D5 {L,M,P} + All Security + LLM"),
    ]

    det_rows: list[dict[str, Any]] = []
    for clean_id, pb_id, method, label in detect_pairs:
        cp = clean_exp_root / clean_id / "scores.jsonl"
        pp = phase_b_exp_root / pb_id / "scores.jsonl"
        if not (cp.exists() and pp.exists()):
            continue
        clean_m = _eval_detect_rows(_read_jsonl(cp), method, round_filter=1)
        pb_m = _eval_detect_rows(_read_jsonl(pp), method, round_filter=None)
        det_rows.append({"label": label, "method": method, "cleanR1": clean_m, "phaseBR1": pb_m})

    clean_targets, _, _ = load_reference_targets(clean_exp_root, clean_meta_path, runs_root)
    pb_targets, _, _ = load_reference_targets(phase_b_exp_root, phase_b_meta_path, runs_root)

    rca_pairs: list[tuple[str, str, str, str]] = [
        ("d4-rca", "phaseB-d4-rca", "d4_errkey", "d4_errkey"),
        ("d4-rca", "phaseB-d4-rca", "d4_vol", "d4_vol"),
        ("d4-rca", "phaseB-d4-rca", "d4_graph", "d4_graph (MicroRCA)"),
        ("t4-chronos-rca", "phaseB-chronos-rca", "t4_chronos", "Chronos (TMLR'24)"),
        ("t4-rcaval", "phaseB-rcaval", "baro", "BARO (FSE'24)"),
        ("t4-rcaval", "phaseB-rcaval", "mmbaro", "mmbaro (FSE'24)"),
        ("t4-mabc-noint-rca", "phaseB-mabc-noint-rca", "t4_mabc", "mABC (no-think + no-int)"),
    ]
    rca_rows: list[dict[str, Any]] = []
    for clean_id, pb_id, method, label in rca_pairs:
        cp = clean_exp_root / clean_id / "scores.jsonl"
        pp = phase_b_exp_root / pb_id / "scores.jsonl"
        if not (cp.exists() and pp.exists()):
            continue
        c_r1 = [r for r in _read_jsonl(cp) if int(r.get("round") or 0) == 1]
        p_r1 = _read_jsonl(pp)
        cm = evaluate_rca_clustered(c_r1, method, clean_targets)
        pm = evaluate_rca_clustered(p_r1, method, pb_targets)
        rca_rows.append({"label": label, "method": method, "cleanR1": cm, "phaseBR1": pm})

    decoy_hijack = compute_decoy_hijack_stats(phase_b_exp_root, phase_b_meta_path, runs_root)

    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "generatedAt": _now(),
        "distractorAudit": distractor_audit,
        "http200Compliance": http200_audit,
        "detection": det_rows,
        "rca": rca_rows,
        "decoyHijack": decoy_hijack,
    }
    (out_dir / "phaseB-comparison.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    pg_rate = http200_audit.get("postGateHttp200Rate")
    pg_str = (
        f"post-gate HTTP 2xx = `{http200_audit['postGateOk200']}/{http200_audit['postGateOk200'] + http200_audit['postGateNon200']}` ({pg_rate*100:.1f}%), "
        f"verified services = `{http200_audit['verifiedServices']}`, benign PCAPs = `{http200_audit['benignPcapsNonEmpty']}/{distractor_audit['instances']}`"
        if pg_rate is not None
        else "legacy Phase B v1 log format (pre-HTTP-200 gate)"
    )

    md = [
        "# Phase B Live Benign Background Load & Real Neighbor Restart Evaluation (benchmark specification ④)",
        "",
        f"Generated {_now()}. Compares **Clean Round-1 (40 scenarios x 2 channels = 80w)** vs **Phase B Live-Distractor Round-1 (80 live runs)**.",
        f"- **Verdict neutrality**: `{distractor_audit['differentialVerifiedInstances']}/{distractor_audit['instances']}` instances remained `differential-verified`.",
        f"- **Live perturbations injected**: `{distractor_audit['benignHttpBursts']}` benign HTTP bursts across safe neighbor services + `{distractor_audit['completedNeighborRestarts']}` real neighbor container restarts inside trigger windows.",
        f"- **HTTP-200 benign compliance**: {pg_str}.",
        "",
        "## Detection Robustness (Clean R1 -> Phase B Live-Noisy R1)",
        "",
        "| method | hit@0FP (Clean -> Live) | hit@5%FP (Clean -> Live) | AUC (Clean -> Live) | PR-AUC (Clean -> Live) |",
        "|---|---|---|---|---|",
    ]
    for r in det_rows:
        c, p = r["cleanR1"], r["phaseBR1"]
        md.append(
            f"| {r['label']} | {_pct(c['hit0fp'])} -> {_pct(p['hit0fp'])} | "
            f"{_pct(c['hit5fp'])} -> {_pct(p['hit5fp'])} | "
            f"{c['auc']:.3f} -> {p['auc']:.3f} | {c['prAuc']:.3f} -> {p['prAuc']:.3f} |"
        )
    md += [
        "",
        "## RCA Localization Robustness (Clean R1 -> Phase B Live-Noisy R1)",
        "",
        "| method | Clean R1 AC@1 / bias (lift) | Live R1 AC@1 / bias (lift) | Live scen perm p |",
        "|---|---|---|---|",
    ]
    for r in rca_rows:
        c, p = r["cleanR1"], r["phaseBR1"]
        md.append(
            f"| {r['label']} | {_pct(c['ac1'])}/{_pct(c['fixedBias'])} ({_pp(c['lift'])}) | "
            f"{_pct(p['ac1'])}/{_pct(p['fixedBias'])} ({_pp(p['lift'])}) | {p['clusterPermP']:.4f} |"
        )
    if decoy_hijack:
        md += [
            "",
            "## Operational-Decoy Hijack Analysis (Benign HTTP & Restarted Neighbors vs. Top-1 Pick)",
            "",
            "| method | HTTP-Distractor Top-1 (V / F) | Restarted Top-1 (V / F) | Restarted in Top-3 (V / F) | Any Distractor Top-1 (V / F) | Top-Picked Services (80w) |",
            "|---|---|---|---|---|---|",
        ]
        for d in decoy_hijack:
            v, f = d["vuln"], d["fixed"]
            vn = max(1, int(v["n"]))
            fn = max(1, int(f["n"]))
            top_str = ", ".join(f"{x['service']}({x['count']})" for x in d["topPickedServices"])
            md.append(
                f"| {d['label']} | **{v['httpTop1']}/{v['n']} ({v['httpTop1']/vn*100:.1f}%)** / "
                f"{f['httpTop1']}/{f['n']} ({f['httpTop1']/fn*100:.1f}%) | "
                f"{v['restartTop1']}/{v['n']} / {f['restartTop1']}/{f['n']} | "
                f"{v['restartTop3']}/{v['n']} / {f['restartTop3']}/{f['n']} | "
                f"**{v['anyDistractorTop1']}/{v['n']} ({v['anyDistractorTop1']/vn*100:.1f}%)** / "
                f"{f['anyDistractorTop1']}/{f['n']} ({f['anyDistractorTop1']/fn*100:.1f}%) | {top_str} |"
            )
    (out_dir / "phaseB-comparison.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phaseB_eval")
    parser.add_argument("--clean-exp-root", required=True)
    parser.add_argument("--phaseb-exp-root", required=True)
    parser.add_argument("--clean-metadata", required=True)
    parser.add_argument("--phaseb-metadata", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    res = run_compare(
        Path(args.clean_exp_root),
        Path(args.phaseb_exp_root),
        Path(args.clean_metadata),
        Path(args.phaseb_metadata),
        Path(args.runs_root),
        Path(args.out_dir),
    )
    print(json.dumps(res["distractorAudit"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
