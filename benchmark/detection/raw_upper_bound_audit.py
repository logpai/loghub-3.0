"""Offline Empirical Oracle & Semantic Request-Response/State Observability Audit.

Reads ONLY existing base (240w), v2-traces, and live-load phaseB-v2 (80w)
corpora and canonical benchmark specification score files on the lab host (zero containers,
zero edits to runtime artifacts) and writes a reproducible JSON snapshot
quantifying:

1. Loud (10) vs. Quiet (30) dissection of global and within-component detection
   (showing what drives Table 5's 0.608 within-component AUC / +27.3pp lift);
2. Frozen per-component base thresholds evaluated on live-load (phaseB-v2);
3. Hindsight single-stream empirical oracle across all 66 single standard
   telemetry detector/channel streams (global 0-FP, >=2/3 rounds);
4. Supervised empirical oracles (LogReg, RF, GBM) under LOCO (unseen CVE) and
   LORO (known CVE/product, 2 rounds train -> 1 round test) over:
   (a) all 66 standard detector/channel streams,
   (b) direct un-aggregated standard telemetry (Drain log template TF-IDF + raw
       container metrics + raw pcap flow/byte/packet/SYN + raw trace + raw
       security engine counts), and
   (c) 3-state raw Drain templates (Exploited vs. Blocked U Benign);
5. Strong semantic request-response, cross-service egress, state-change, and
   PEP-578 runtime oracle (33 features extracted directly from mirrored pcaps and
   audit traces, WITHOUT P* policy bounds) under:
   (a) LOCO (unseen CVE, 2-state & 3-state),
   (b) LORO (known CVE & product, 2-state & 3-state, with and without product ID),
   (c) Base-to-Live transfer (trained on all 3 base rounds of all 40 known CVEs
       & 27 known products, tested on phaseB-v2 live load with benign traffic);
6. Exact mutually exclusive 4-way attribution of all 30 quiet CVEs.

Usage on the test host:
    python3 benchmark/detection/raw_upper_bound_audit.py \
        --out .runtime/eval/audit/raw-telemetry-upper-bound.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from math import comb
from pathlib import Path
from typing import Any

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "benchmark" / "detection") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmark" / "detection"))

from benchmark.detection.d2_drain_percomp import split_run_log_segments  # noqa: E402
from benchmark.detection.drain_parser import DrainParser  # noqa: E402
from atrium.tools.detection.invmon.invariants import ADMIN_ROUTE, CRED_ROUTE, SECRET_KEY, WRITE  # noqa: E402
from atrium.tools.detection.invmon.wire import ip_names, principal_digest, read_pcap  # noqa: E402
from benchmark.detection.pc_loudness import LOUD_SCENARIOS  # noqa: E402

CANONICAL_EXPS = (
    "d2-statistical-rerun",
    "d2-traditional-rerun",
    "d2-neural-port",
    "d2-neural-port-logbert",
    "d2m-loso",
    "d2-llm-judge",
    "d2-drain-fairness",
    "t4-chronos-detect",
    "t4-lograg",
    "t4-sigllm-detect",
    "sec-suricata",
    "sec-tshark",
    "sec-owasp-crs-official",
    "sec-sigmahq-official",
    "sec-llm-multimodal",
    "d5-ablation-v2",
    "d5-sec-fusion",
)

FUSION_METHODS = frozenset({
    "d5_LM", "d5_LP", "d5_LT", "d5_MP", "d5_MT", "d5_PT",
    "d5_LMP", "d5_LMT", "d5_LPT", "d5_MPT", "d5_LMPT",
    "d5_LMP_SecRules", "d5_LMP_OfficialSec", "d5_LMP_SecAll",
    "d5_LMP_SecLLM", "d5_LMPT_SecAll",
    "sec_rules", "sec_official_rules", "sec_all_det", "sec_all_llm",
})

DECODED_12 = frozenset({
    "apache-apisix-batch-access-control",
    "dify-provider-credential-scope",
    "langflow-agentic-validation",
    "langgraph-checkpoint-deserialization",
    "langroid-path-traversal",
    "langroid-sql-validation",
    "librechat-mcp-ssrf-egress",
    "librechat-mcp-stdio-authorization",
    "lobehub-crawler-egress",
    "n8n-graphql-credential-egress",
    "nextcloud-dav-comment-scope",
    "onyx-slack-token-authorization",
})

UNDECODED_VISIBLE_11 = frozenset({
    "apache-apisix-forward-auth",
    "erpnext-genericode-import",
    "langflow-unauth-upload",
    "librechat-oidc-cookie-tokens",
    "n8n-oauth-dcr-storage",
    "open-webui-ydoc-awareness-spoofing",
    "open-webui-ydoc-identity-spoofing",
    "opensearch-dls-alias",
    "praisonai-api-authentication",
    "rabbitmq-oauth-bootstrap",
    "ragflow-tenant-authorization",
})

VANTAGE_ABSENT_7 = frozenset({
    "anythingllm-chart-caption-xss",
    "autogen-studio-extension-resolution",
    "frappe-password-reset-enumeration",
    "keycloak-ldap-referral",
    "ollama-gguf-admission",
    "open-webui-session-ownership",
    "prometheus-metric-label-rendering",
})

RAW_NUM_KEYS = (
    ("d2-statistical-rerun", "d2d_intra_mem"),
    ("d2-statistical-rerun", "d2d_intra_cpu"),
    ("d2-statistical-rerun", "d2d_host"),
    ("d5-ablation-v2", "d5_pcap_flows"),
    ("d5-ablation-v2", "d5_pcap_syns"),
    ("d5-ablation-v2", "d5_pcap_bytes"),
    ("d5-ablation-v2", "d5_pcap_pkts"),
    ("d5-ablation-v2", "d5_T"),
    ("sec-suricata", "sec_suricata_alerts"),
    ("sec-suricata", "sec_suricata_anomalies"),
    ("sec-tshark", "sec_tshark_expert"),
    ("sec-tshark", "sec_tshark_http_4xx5xx"),
    ("sec-owasp-crs-official", "crs4_pl1_inbound"),
    ("sec-sigmahq-official", "sigmahq_raw"),
)

TR_AUDIT_KEYS = (
    "runtime.audit.dynamic_exec",
    "runtime.audit.file_open",
    "runtime.audit.os.system",
    "runtime.audit.subprocess.Popen",
    "runtime.audit.socket_connect",
    "runtime.audit.sqlite_connect",
    "runtime.audit.import",
)


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _extract_semantic_one(job: tuple[str, dict[str, Any], str | None]) -> tuple[str, list[float], list[float]]:
    """Extract 33 semantic req-resp, cross-service, state-change & PEP-578 features (no P*)."""
    rt_str, rec, v2_iid = job
    rt = Path(rt_str)
    iid = str(rec["instanceId"])
    ev = rt / "defect-runs" / iid / "evidence"
    mk = rec.get("markers") or {}
    t0 = _ts(mk["TRIGGER_START"]) if "TRIGGER_START" in mk else None
    t1 = _ts(mk["TRIGGER_END"]) if "TRIGGER_END" in mk else None

    txns: list[tuple[Any, dict[str, str]]] = []
    for pc in sorted(ev.glob("pretrigger-net-*.pcap")) + sorted(ev.glob("net-*.pcap")):
        if pc.stat().st_size <= 24:
            continue
        tx = read_pcap(pc)
        base = pc.name[len("pretrigger-"):] if pc.name.startswith("pretrigger-") else pc.name
        if base.startswith("net-lo-"):
            svc = base[len("net-lo-"):-len(".pcap")]
            names = {"127.0.0.1": svc, "::1": svc}
        else:
            names = ip_names(tx)
        for t in tx:
            txns.append((t, names))
    txns.sort(key=lambda p: p[0].t_req)

    def feat_window(subset: list[tuple[Any, dict[str, str]]]) -> list[float]:
        f: Counter[str] = Counter()
        hosts: set[str] = set()
        paths: set[str] = set()
        src_dst: set[tuple[str, str]] = set()
        path_principals: dict[str, set[str]] = defaultdict(set)
        seen_4xx = False
        req_bytes = resp_bytes = max_resp = 0
        for t, names in subset:
            st = t.status or 0
            if 200 <= st < 300:
                f["s2xx"] += 1
            elif 300 <= st < 400:
                f["s3xx"] += 1
            elif st in (401, 403):
                f["s401_403"] += 1
                seen_4xx = True
            elif 400 <= st < 500:
                f["s4xx_other"] += 1
                seen_4xx = True
            elif st >= 500:
                f["s5xx"] += 1
            else:
                f["s0"] += 1
            hdrs = {k.lower(): v for k, v in (t.req_headers or {}).items()}
            pdig = principal_digest(hdrs)
            has_auth = int(bool(pdig))
            is_write = int((t.method or "").upper() in WRITE)
            ok = int(200 <= st < 300)
            if ok and is_write and has_auth:
                f["auth_write_2xx"] += 1
            if ok and is_write and not has_auth:
                f["unauth_write_2xx"] += 1
            if ok and not is_write and has_auth:
                f["auth_read_2xx"] += 1
            if ok and not is_write and not has_auth:
                f["unauth_read_2xx"] += 1
            path = (t.uri or "").split("?", 1)[0]
            paths.add(path)
            if CRED_ROUTE.search(path):
                f["cred_route_req"] += 1
                if ok:
                    f["cred_route_2xx"] += 1
            if ADMIN_ROUTE.search(path):
                f["admin_route_req"] += 1
                if ok:
                    f["admin_route_2xx"] += 1
            if SECRET_KEY.search(t.req_body or ""):
                f["req_secret_key"] += 1
            if SECRET_KEY.search(t.resp_body or ""):
                f["resp_secret_key"] += 1
            if seen_4xx and ok:
                f["ok_after_4xx"] += 1
            src = names.get(t.src, t.src)
            dst = names.get(t.dst, t.dst)
            hosts.add(t.host or dst)
            src_dst.add((src, dst))
            if has_auth:
                f["auth_outbound"] += 1
                path_principals[path].add(pdig)
            rb = len(t.req_body or "")
            sb = len(t.resp_body or "")
            req_bytes += rb
            resp_bytes += sb
            if sb > max_resp:
                max_resp = sb
        multi_p_paths = sum(1 for ps in path_principals.values() if len(ps) > 1)
        return [
            float(len(subset)), float(f["s2xx"]), float(f["s3xx"]), float(f["s401_403"]),
            float(f["s4xx_other"]), float(f["s5xx"]), float(f["s0"]),
            float(f["auth_write_2xx"]), float(f["unauth_write_2xx"]),
            float(f["auth_read_2xx"]), float(f["unauth_read_2xx"]),
            float(f["cred_route_req"]), float(f["cred_route_2xx"]),
            float(f["admin_route_req"]), float(f["admin_route_2xx"]),
            float(f["req_secret_key"]), float(f["resp_secret_key"]), float(f["ok_after_4xx"]),
            float(len(hosts)), float(len(paths)), float(len(src_dst)),
            float(f["auth_outbound"]), float(multi_p_paths),
            float(req_bytes), float(resp_bytes), float(max_resp),
        ]

    trig_sub = [(t, n) for t, n in txns if t0 is not None and t1 is not None and t0 <= t.t_req <= t1 + 5.0]
    ben_sub = [(t, n) for t, n in txns if t0 is not None and t.t_req < t0]

    tr_ev = ev
    if v2_iid and (rt / "defect-runs" / v2_iid / "evidence" / "agent-traces.jsonl").exists():
        tr_ev = rt / "defect-runs" / v2_iid / "evidence"
    tr_counts: Counter[str] = Counter()
    tp = tr_ev / "agent-traces.jsonl"
    if tp.exists():
        for line in tp.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            nm = str(r.get("name") or "")
            tr_counts[nm] += 1
            if nm == "gen_ai.runtime.process_summary":
                for k, v in (r.get("attributes") or {}).get("trace.event_counts", {}).items():
                    tr_counts[k] = max(tr_counts[k], int(v))
    tr_vec = [float(tr_counts[k]) for k in TR_AUDIT_KEYS]
    return iid, feat_window(trig_sub) + tr_vec, feat_window(ben_sub) + [0.0] * len(TR_AUDIT_KEYS)


def within_comp_stats(
    smap: dict[str, float],
    by_id: dict[str, dict[str, Any]],
    scen_filter: set[str],
) -> dict[str, Any]:
    by_comp: dict[str, tuple[list[float], list[float]]] = defaultdict(lambda: ([], []))
    all_y: list[int] = []
    all_s: list[float] = []
    for iid, m in by_id.items():
        if m["scenarioId"] not in scen_filter or iid not in smap:
            continue
        y = 1 if m["channel"] == "current" else 0
        by_comp[m["component"]][y].append(smap[iid])
        all_y.append(y)
        all_s.append(smap[iid])

    num, den = 0.0, 0
    hits, tot, null_sum = 0, 0, 0.0
    for _comp, (neg, pos) in by_comp.items():
        if not neg or not pos:
            continue
        wins = sum(1.0 if p > n else (0.5 if p == n else 0.0) for p in pos for n in neg)
        auc = wins / (len(pos) * len(neg))
        num += auc * len(pos)
        den += len(pos)
        tau = max(neg)
        hits += sum(1 for p in pos if p > tau)
        tot += len(pos)
        pool = neg + pos
        n_neg = len(neg)
        m_tot = len(pool)
        exp_h = 0.0
        for v in pool:
            lt = sum(1 for u in pool if u < v)
            if lt >= n_neg:
                exp_h += comb(lt, n_neg) / comb(m_tot, n_neg)
        null_sum += exp_h

    g_auc = float(roc_auc_score(all_y, all_s)) if len(set(all_y)) == 2 else 0.5
    pc_rate = hits / tot if tot else 0.0
    pc_null = null_sum / tot if tot else 0.0
    return {
        "globalAuc": round(g_auc, 4),
        "withinCompAuc": round(num / den if den else 0.0, 4),
        "perComp0Fp": round(pc_rate, 4),
        "perCompNull": round(pc_null, 4),
        "perCompLift": round(pc_rate - pc_null, 4),
        "perCompHits": hits,
        "perCompTotal": tot,
    }


def eval_predictions(
    pred: np.ndarray,
    y: np.ndarray,
    scens: np.ndarray,
    comps: np.ndarray,
    loud: set[str],
    quiet: set[str],
    ben_pred: np.ndarray | None = None,
) -> dict[str, Any]:
    is_loud = np.array([s in loud for s in scens])
    is_quiet = np.array([s in quiet for s in scens])
    is_dec12 = np.array([s in DECODED_12 for s in scens])
    tau = float(pred[y == 0].max())
    tau5 = float(np.quantile(pred[y == 0], 0.95))

    by_c_neg: dict[str, list[float]] = defaultdict(list)
    for i in range(len(y)):
        if y[i] == 0:
            by_c_neg[str(comps[i])].append(float(pred[i]))

    all_scens = sorted(loud | quiet)
    g_l = sum(1 for s in loud if (pred[(scens == s) & (y == 1)] > tau).sum() >= 2)
    g_q = sum(1 for s in quiet if (pred[(scens == s) & (y == 1)] > tau).sum() >= 2)
    g_d12 = sum(1 for s in DECODED_12 if (pred[(scens == s) & (y == 1)] > tau).sum() >= 2)

    pc_q = 0
    pc_d12 = 0
    for s in all_scens:
        idx = np.where((scens == s) & (y == 1))[0]
        c = str(comps[idx[0]])
        hits = int((pred[idx] > max(by_c_neg[c])).sum())
        if s in quiet and hits >= 2:
            pc_q += 1
        if s in DECODED_12 and hits >= 2:
            pc_d12 += 1

    res: dict[str, Any] = {
        "aucAll": round(float(roc_auc_score(y, pred)), 4),
        "aucLoud": round(float(roc_auc_score(y[is_loud], pred[is_loud])), 4),
        "aucQuiet": round(float(roc_auc_score(y[is_quiet], pred[is_quiet])), 4),
        "aucDec12": round(float(roc_auc_score(y[is_dec12], pred[is_dec12])), 4),
        "global0FpRunsAll": round(float((pred[y == 1] > tau).mean()), 4),
        "global0FpRunsQuiet": round(float((pred[(y == 1) & is_quiet] > tau).mean()), 4),
        "global0FpCvesAll": g_l + g_q,
        "global0FpCvesLoud": g_l,
        "global0FpCvesQuiet": g_q,
        "global0FpCvesDec12": g_d12,
        "perComp0FpCvesQuiet": pc_q,
        "perComp0FpCvesDec12": pc_d12,
        "quietTprAt5Fp": round(float((pred[(y == 1) & is_quiet] > tau5).mean()), 4),
    }
    if ben_pred is not None:
        tau3 = float(max(tau, ben_pred.max()))
        res["global0Fp3StateCvesQuiet"] = sum(
            1 for s in quiet if (pred[(scens == s) & (y == 1)] > tau3).sum() >= 2
        )
        res["global0Fp3StateCvesDec12"] = sum(
            1 for s in DECODED_12 if (pred[(scens == s) & (y == 1)] > tau3).sum() >= 2
        )
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-root", type=Path, default=Path(".runtime"))
    ap.add_argument("--out", type=Path, default=Path(".runtime/eval/audit/raw-telemetry-upper-bound.json"))
    ap.add_argument("--workers", type=int, default=32)
    args = ap.parse_args()

    rt = args.runtime_root
    exp_root = rt / "experiments"
    runs_root = rt / "defect-runs"

    meta_base = [
        json.loads(line)
        for line in (rt / "dataset-40" / "metadata.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    by_id = {m["instanceId"]: m for m in meta_base}
    iids = sorted(by_id.keys())
    loud = set(LOUD_SCENARIOS)
    all_scens = {m["scenarioId"] for m in meta_base}
    quiet = all_scens - loud

    assert len(all_scens) == 40 and len(loud) == 10 and len(quiet) == 30
    assert (DECODED_12 | UNDECODED_VISIBLE_11 | VANTAGE_ABSENT_7) == quiet
    assert len(DECODED_12 & UNDECODED_VISIBLE_11) == 0
    assert len(DECODED_12 & VANTAGE_ABSENT_7) == 0
    assert len(UNDECODED_VISIBLE_11 & VANTAGE_ABSENT_7) == 0

    scores: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)
    markers_by_id: dict[str, dict[str, Any]] = {}
    for e in CANONICAL_EXPS:
        p = exp_root / e / "scores.jsonl"
        if not p.exists():
            continue
        for line in p.read_text("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            iid = r.get("instanceId")
            if iid not in by_id:
                continue
            if r.get("markers") and iid not in markers_by_id:
                markers_by_id[iid] = r["markers"]
            for mname, val in (r.get("scores") or {}).items():
                if val is not None:
                    scores[(e, mname)][iid] = float(val)

    single_streams = sorted(k for k in scores if k[1] not in FUSION_METHODS and len(scores[k]) == 240)

    # 1. Loud vs Quiet dissection
    dissection_targets = [
        ("d5-sec-fusion", "d5_LMP_OfficialSec"),
        ("d5-ablation-v2", "d5_LMP"),
        ("d5-ablation-v2", "d5_L"),
        ("d5-ablation-v2", "d5_M"),
        ("d5-ablation-v2", "d5_P"),
        ("d2-statistical-rerun", "d2d_intra_mem"),
        ("d2-statistical-rerun", "d2a"),
        ("sec-tshark", "sec_tshark_expert"),
        ("sec-owasp-crs-official", "crs4_pl1_inbound"),
    ]
    loud_quiet_dissection: dict[str, Any] = {}
    for key in dissection_targets:
        smap = scores[key]
        loud_quiet_dissection[f"{key[0]}::{key[1]}"] = {
            "all40": within_comp_stats(smap, by_id, all_scens),
            "loud10": within_comp_stats(smap, by_id, loud),
            "quiet30": within_comp_stats(smap, by_id, quiet),
        }

    # 2. Frozen per-component base thresholds -> live-load (phaseB-v2)
    meta_live = [
        json.loads(line)
        for line in (rt / "dataset-40-phaseB-v2" / "metadata.jsonl").read_text("utf-8").splitlines()
        if line.strip()
    ]
    by_id_live = {m["instanceId"]: m for m in meta_live}
    live_transfer: dict[str, Any] = {}
    for base_e, live_e, meth in (
        ("d5-sec-fusion", "phaseB-v2/phaseB-d5-sec-fusion", "d5_LMP_OfficialSec"),
        ("d5-ablation-v2", "phaseB-v2/phaseB-d5-ablation", "d5_LMP"),
        ("d2-statistical-rerun", "phaseB-v2/phaseB-d2-stat", "d2a"),
    ):
        b_neg: dict[str, list[float]] = defaultdict(list)
        for iid, m in by_id.items():
            if m["channel"] != "current":
                b_neg[m["component"]].append(scores[(base_e, meth)][iid])
        tau_c = {c: max(v) for c, v in b_neg.items()}
        cnt = {"all": [0, 0, 0, 0], "loud": [0, 0, 0, 0], "quiet": [0, 0, 0, 0]}
        for line in (exp_root / live_e / "scores.jsonl").read_text("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            iid = r.get("instanceId")
            if iid not in by_id_live or meth not in (r.get("scores") or {}):
                continue
            sc = float(r["scores"][meth])
            m = by_id_live[iid]
            hit = int(sc > tau_c[m["component"]])
            grp = "quiet" if m["scenarioId"] in quiet else "loud"
            for bucket in ("all", grp):
                if m["channel"] == "current":
                    cnt[bucket][0] += hit
                    cnt[bucket][1] += 1
                else:
                    cnt[bucket][2] += hit
                    cnt[bucket][3] += 1
        live_transfer[meth] = {
            k: {
                "tp": v[0], "pTot": v[1], "tpr": round(v[0] / v[1], 4) if v[1] else 0.0,
                "fp": v[2], "nTot": v[3], "fpr": round(v[2] / v[3], 4) if v[3] else 0.0,
            }
            for k, v in cnt.items()
        }

    # 3. Hindsight oracle best single raw stream across all 66 single streams
    det_pos: dict[str, list[str]] = defaultdict(list)
    det_neg: dict[str, list[str]] = defaultdict(list)
    for k in single_streams:
        smap = scores[k]
        negs = [smap[iid] for iid in iids if by_id[iid]["channel"] != "current"]
        tau_hi, tau_lo = max(negs), min(negs)
        by_s: dict[str, list[float]] = defaultdict(list)
        for iid in iids:
            if by_id[iid]["channel"] == "current":
                by_s[by_id[iid]["scenarioId"]].append(smap[iid])
        for s, vals in by_s.items():
            if sum(1 for x in vals if x > tau_hi) >= 2:
                det_pos[s].append(f"{k[0]}:{k[1]}")
            if sum(1 for x in vals if x < tau_lo) >= 2:
                det_neg[s].append(f"{k[0]}:{k[1]}")

    oracle_quiet = set(det_pos.keys()) & quiet
    oracle_loud = set(det_pos.keys()) & loud
    oracle_two_sided = set(det_pos.keys()) | set(det_neg.keys())
    oracle_single = {
        "numRawStreams": len(single_streams),
        "positiveTail": {
            "all40": len(det_pos),
            "loud10": len(oracle_loud),
            "quiet30": len(oracle_quiet),
            "dec12": len(set(det_pos.keys()) & DECODED_12),
            "quietScenarios": sorted(oracle_quiet),
            "loudScenarios": sorted(oracle_loud),
            "hitsByScenario": {s: det_pos[s] for s in sorted(det_pos)},
        },
        "twoSided": {
            "all40": len(oracle_two_sided),
            "loud10": len(oracle_two_sided & loud),
            "quiet30": len(oracle_two_sided & quiet),
            "dec12": len(oracle_two_sided & DECODED_12),
        },
    }

    # 4A. Supervised empirical oracles on all 66 single standard telemetry streams
    y = np.array([1 if by_id[iid]["channel"] == "current" else 0 for iid in iids])
    scens = np.array([by_id[iid]["scenarioId"] for iid in iids])
    comps = np.array([by_id[iid]["component"] for iid in iids])
    rounds = np.array([by_id[iid]["round"] for iid in iids])
    X_66 = np.array([[scores[k][iid] for k in single_streams] for iid in iids], dtype=float)

    clf_specs = [
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0)),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42)),
        ("gbm", lambda: GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)),
    ]

    sup_66: dict[str, Any] = {}
    for cname, make_clf in clf_specs:
        sup_66[cname] = {}
        for mode in ("loco", "loro"):
            oof = np.zeros(len(iids))
            folds = sorted(all_scens) if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                sc = StandardScaler()
                Xtr = sc.fit_transform(X_66[tr])
                Xte = sc.transform(X_66[te])
                clf = make_clf()
                clf.fit(Xtr, y[tr])
                oof[te] = clf.predict_proba(Xte)[:, 1]
            sup_66[cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet)

    # 4B. Direct un-aggregated standard telemetry (Drain templates + raw metrics/pcap/traces/sec)
    parser = DrainParser()
    trig_docs: list[str] = []
    ben_docs: list[str] = []
    for iid in iids:
        m = by_id[iid]
        rdir = runs_root / m.get("runId", iid)
        if not rdir.exists():
            rdir = Path(m.get("runDir", ""))
        mk = markers_by_id.get(iid) or m.get("markers") or {}
        _, ben_lines, trig_lines = split_run_log_segments(rdir, mk)
        trig_docs.append(" ".join(f"t{parser.fit_line(line)}" for line in trig_lines))
        ben_docs.append(" ".join(f"t{parser.fit_line(line)}" for line in ben_lines))

    pcap_raw = json.loads((rt / "dataset-40" / "d5-features" / "window-pcap.json").read_text("utf-8"))
    X_num = np.array([
        [scores[k].get(iid, 0.0) for k in RAW_NUM_KEYS] + [
            float(pcap_raw.get(iid, {}).get("totalPackets", 0)),
            float(pcap_raw.get(iid, {}).get("totalBytes", 0)),
            float(pcap_raw.get(iid, {}).get("tcpFlows", 0)),
            float(pcap_raw.get(iid, {}).get("synFlows", 0)),
        ]
        for iid in iids
    ], dtype=float)

    sup_raw: dict[str, Any] = {"drainClusters": parser.cluster_count, "rawNumFeatures": X_num.shape[1]}
    for cname, make_clf in clf_specs:
        sup_raw[cname] = {}
        for mode in ("loco", "loro"):
            oof = np.zeros(len(iids))
            folds = sorted(all_scens) if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                vec = TfidfVectorizer(token_pattern=r"t\d+", min_df=2, lowercase=False)
                Xtr_t = vec.fit_transform([trig_docs[i] for i in np.where(tr)[0]])
                Xte_t = vec.transform([trig_docs[i] for i in np.where(te)[0]])
                sc = StandardScaler()
                Xtr_n = sc.fit_transform(X_num[tr])
                Xte_n = sc.transform(X_num[te])
                Xtr = hstack([Xtr_t, csr_matrix(Xtr_n)])
                Xte = hstack([Xte_t, csr_matrix(Xte_n)])
                if cname == "gbm":
                    Xtr, Xte = Xtr.toarray(), Xte.toarray()
                clf = make_clf()
                clf.fit(Xtr, y[tr])
                oof[te] = clf.predict_proba(Xte)[:, 1]
            sup_raw[cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet)

    # 4C. 3-state supervised on raw Drain templates (Exploited vs Blocked U Benign)
    is_quiet = np.array([s in quiet for s in scens])
    sup_3state: dict[str, Any] = {}
    for cname, make_clf in (
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42, class_weight="balanced")),
    ):
        sup_3state[cname] = {}
        for mode in ("loco", "loro"):
            oof_t = np.zeros(len(iids))
            oof_b = np.zeros(len(iids))
            folds = sorted(all_scens) if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr_idx = np.where((scens != f) if mode == "loco" else (rounds != f))[0]
                te_idx = np.where((scens == f) if mode == "loco" else (rounds == f))[0]
                docs_tr = [trig_docs[i] for i in tr_idx] + [ben_docs[i] for i in tr_idx]
                y_tr = np.concatenate([y[tr_idx], np.zeros(len(tr_idx), dtype=int)])
                vec = TfidfVectorizer(token_pattern=r"t\d+", min_df=2, lowercase=False)
                Xtr = vec.fit_transform(docs_tr)
                clf = make_clf().fit(Xtr, y_tr)
                oof_t[te_idx] = clf.predict_proba(vec.transform([trig_docs[i] for i in te_idx]))[:, 1]
                oof_b[te_idx] = clf.predict_proba(vec.transform([ben_docs[i] for i in te_idx]))[:, 1]
            tau_3 = float(max(oof_t[y == 0].max(), oof_b.max()))
            neg_3 = np.concatenate([oof_t[y == 0], oof_b])
            tau5_3 = float(np.quantile(neg_3, 0.95))
            sup_3state[cname][mode] = {
                "quietAucExplVsBlk": round(float(roc_auc_score(y[is_quiet], oof_t[is_quiet])), 4),
                "quietAuc3State": round(float(roc_auc_score(
                    np.concatenate([y[is_quiet], np.zeros(int(is_quiet.sum()), dtype=int)]),
                    np.concatenate([oof_t[is_quiet], oof_b[is_quiet]]),
                )), 4),
                "quiet0Fp3StateCves": sum(1 for s in quiet if (oof_t[(scens == s) & (y == 1)] > tau_3).sum() >= 2),
                "dec120Fp3StateCves": sum(1 for s in DECODED_12 if (oof_t[(scens == s) & (y == 1)] > tau_3).sum() >= 2),
                "quietTprAt5Fp3State": round(float((oof_t[(y == 1) & is_quiet] > tau5_3).mean()), 4),
            }

    # 5. Strong Semantic Request-Response + State-Change + PEP-578 Oracle (33 features, NO P*)
    v2_map: dict[tuple[str, str, int], str] = {}
    v2_meta_path = rt / "dataset-40-v2" / "metadata.jsonl"
    if v2_meta_path.exists():
        for line in v2_meta_path.read_text("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            v2_map[(str(r["scenarioId"]), str(r["channel"]), int(r["round"]))] = str(r["instanceId"])

    base_jobs = [
        (str(rt), by_id[iid], v2_map.get((str(by_id[iid]["scenarioId"]), str(by_id[iid]["channel"]), int(by_id[iid]["round"]))))
        for iid in iids
    ]
    live_iids = sorted(by_id_live.keys())
    live_jobs = [(str(rt), by_id_live[iid], None) for iid in live_iids]

    with ProcessPoolExecutor(args.workers) as ex:
        base_sem = {iid: (tf, bf) for iid, tf, bf in ex.map(_extract_semantic_one, base_jobs)}
        live_sem = {iid: (tf, bf) for iid, tf, bf in ex.map(_extract_semantic_one, live_jobs)}

    X_sem_trig = np.array([base_sem[iid][0] for iid in iids], dtype=float)
    X_sem_ben = np.array([base_sem[iid][1] for iid in iids], dtype=float)
    X_live_trig = np.array([live_sem[iid][0] for iid in live_iids], dtype=float)
    y_live = np.array([1 if by_id_live[iid]["channel"] == "current" else 0 for iid in live_iids])
    scens_live = np.array([by_id_live[iid]["scenarioId"] for iid in live_iids])
    comps_live = np.array([by_id_live[iid]["component"] for iid in live_iids])
    is_quiet_live = np.array([s in quiet for s in scens_live])
    is_dec12_live = np.array([s in DECODED_12 for s in scens_live])

    # Component one-hot for known-product conditioning
    ohe = OneHotEncoder(sparse_output=False, handle_unknown="ignore")
    comp_oh_base = ohe.fit_transform(comps.reshape(-1, 1))
    comp_oh_live = ohe.transform(comps_live.reshape(-1, 1))

    sem_clf_2st = [
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0)),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42)),
        ("gbm", lambda: GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)),
    ]
    sem_clf_3st = [
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42, class_weight="balanced")),
        ("gbm", lambda: GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)),
    ]

    sem_oracle: dict[str, Any] = {
        "numFeatures": int(X_sem_trig.shape[1]),
        "twoState": {},
        "threeState": {},
        "knownProductLoro": {},
        "baseToLiveKnownCve": {},
    }

    for cname, make_clf in sem_clf_2st:
        sem_oracle["twoState"][cname] = {}
        for mode in ("loco", "loro"):
            oof = np.zeros(len(iids))
            oof_b = np.zeros(len(iids))
            folds = sorted(all_scens) if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                sc = StandardScaler()
                clf = make_clf().fit(sc.fit_transform(X_sem_trig[tr]), y[tr])
                oof[te] = clf.predict_proba(sc.transform(X_sem_trig[te]))[:, 1]
                oof_b[te] = clf.predict_proba(sc.transform(X_sem_ben[te]))[:, 1]
            sem_oracle["twoState"][cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet, ben_pred=oof_b)

        # Known-product + known-CVE LORO (adding explicit component one-hot)
        oof_p = np.zeros(len(iids))
        oof_pb = np.zeros(len(iids))
        for rnd in (1, 2, 3):
            tr = rounds != rnd
            te = ~tr
            sc = StandardScaler()
            Xtr = np.hstack([sc.fit_transform(X_sem_trig[tr]), comp_oh_base[tr]])
            Xte = np.hstack([sc.transform(X_sem_trig[te]), comp_oh_base[te]])
            Xbe = np.hstack([sc.transform(X_sem_ben[te]), comp_oh_base[te]])
            clf = make_clf().fit(Xtr, y[tr])
            oof_p[te] = clf.predict_proba(Xte)[:, 1]
            oof_pb[te] = clf.predict_proba(Xbe)[:, 1]
        sem_oracle["knownProductLoro"][cname] = eval_predictions(oof_p, y, scens, comps, loud, quiet, ben_pred=oof_pb)

        # Train on ALL 3 base rounds (all 40 known CVEs & 27 known products) -> test on live-load phaseB-v2!
        sc = StandardScaler()
        Xtr_all = np.hstack([sc.fit_transform(X_sem_trig), comp_oh_base])
        Xte_live = np.hstack([sc.transform(X_live_trig), comp_oh_live])
        clf = make_clf().fit(Xtr_all, y)
        p_live = clf.predict_proba(Xte_live)[:, 1]
        # Base-calibrated 0-FP threshold from OOF LORO (honest threshold transfer)
        tau_live_frozen = float(oof_p[y == 0].max())
        tau_live_retro = float(p_live[y_live == 0].max())
        sem_oracle["baseToLiveKnownCve"][cname] = {
            "quietAuc": round(float(roc_auc_score(y_live[is_quiet_live], p_live[is_quiet_live])), 4),
            "dec12Auc": round(float(roc_auc_score(y_live[is_dec12_live], p_live[is_dec12_live])), 4),
            "frozenBaseTauQuietTp": int((p_live[(y_live == 1) & is_quiet_live] > tau_live_frozen).sum()),
            "frozenBaseTauQuietFp": int((p_live[(y_live == 0) & is_quiet_live] > tau_live_frozen).sum()),
            "frozenBaseTauDec12Tp": int((p_live[(y_live == 1) & is_dec12_live] > tau_live_frozen).sum()),
            "frozenBaseTauDec12Fp": int((p_live[(y_live == 0) & is_dec12_live] > tau_live_frozen).sum()),
            "retro0FpQuietTp": int((p_live[(y_live == 1) & is_quiet_live] > tau_live_retro).sum()),
            "retro0FpDec12Tp": int((p_live[(y_live == 1) & is_dec12_live] > tau_live_retro).sum()),
        }

    for cname, make_clf in sem_clf_3st:
        sem_oracle["threeState"][cname] = {}
        for mode in ("loco", "loro"):
            oof = np.zeros(len(iids))
            oof_b = np.zeros(len(iids))
            folds = sorted(all_scens) if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                Xtr_all = np.vstack([X_sem_trig[tr], X_sem_ben[tr]])
                ytr_all = np.concatenate([y[tr], np.zeros(int(tr.sum()), dtype=int)])
                sc = StandardScaler()
                clf = make_clf().fit(sc.fit_transform(Xtr_all), ytr_all)
                oof[te] = clf.predict_proba(sc.transform(X_sem_trig[te]))[:, 1]
                oof_b[te] = clf.predict_proba(sc.transform(X_sem_ben[te]))[:, 1]
            sem_oracle["threeState"][cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet, ben_pred=oof_b)

    # 6. Mutually exclusive 4-way attribution of all 30 quiet CVEs
    raw_oracle_5 = oracle_quiet
    policy_only_9 = DECODED_12 - raw_oracle_5
    extraction_acl_9 = UNDECODED_VISIBLE_11 - raw_oracle_5
    vantage_absent_7 = VANTAGE_ABSENT_7 - raw_oracle_5
    assert len(raw_oracle_5) == 5
    assert len(policy_only_9) == 9
    assert len(extraction_acl_9) == 9
    assert len(vantage_absent_7) == 7
    assert (raw_oracle_5 | policy_only_9 | extraction_acl_9 | vantage_absent_7) == quiet
    assert len(raw_oracle_5) + len(policy_only_9) + len(extraction_acl_9) + len(vantage_absent_7) == 30

    payload = {
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "loudQuietDissection": loud_quiet_dissection,
        "liveLoadPerComponentTransfer": live_transfer,
        "oracleSingleRawStream": oracle_single,
        "supervisedRaw66Streams": sup_66,
        "supervisedDirectRawTelemetry": sup_raw,
        "supervised3StateRawDrain": sup_3state,
        "semanticReqRespStateOracle": sem_oracle,
        "quiet30MutuallyExclusiveAttribution": {
            "rawOracleSeparable": {"count": len(raw_oracle_5), "scenarios": sorted(raw_oracle_5)},
            "policyBoundOnly": {"count": len(policy_only_9), "scenarios": sorted(policy_only_9)},
            "extractionOrDynamicAclGap": {"count": len(extraction_acl_9), "scenarios": sorted(extraction_acl_9)},
            "vantagePointAbsent": {"count": len(vantage_absent_7), "scenarios": sorted(vantage_absent_7)},
            "total": 30,
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
