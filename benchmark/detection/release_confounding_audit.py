"""Release-version confounding and stratification audit across all 40 Atrium CVEs.

Measures:
  1. Exact release-distance breakdown across all 40 scenarios:
     - 25 consecutive patch/RC releases (x.y.z -> x.y.(z+1) or rc1 -> rc2)
     - 9 consecutive minor releases
     - 6 multi-release or major-version bumps
  2. Target-container pre-trigger benign baseline drift (vulnerable vs. patched)
     compared against same-version run-to-run variance (fix r1 vs. fix r2):
     - Target-container pre-trigger log-line relative diff (dataset-40, 240 runs)
     - Target-container 120s pre-trigger benign memory & CPU diff (dataset-40-phaseB-v2, 80 runs)
  3. Release-distance stratification of all stratified evaluation metrics:
     - Standard telemetry fusion (d5_LMP) and fusion + security engines (d5_LMP_OfficialSec)
     - Quiet-CVE ROC-AUC on consecutive patch releases vs. wider releases
     - Decision-plane policy monitor coverage (12/30 quiet)
     - Hardened mABC and baseline RCA localization lift

Usage (on the test host):
  python3 benchmark/detection/release_confounding_audit.py \
      --repo . \
      --out .runtime/eval/audit/release-confounding-audit.json
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

CONSECUTIVE_PATCH_25 = {
    "anythingllm-chart-caption-xss": ("1.12.0", "1.12.1"),
    "apache-apisix-batch-access-control": ("2.12.0", "2.12.1"),
    "apache-apisix-forward-auth": ("3.9.0", "3.9.1"),
    "autogen-studio-extension-resolution": ("0.4.2.1", "0.4.2.2"),
    "etcd-gateway-self-endpoint": ("3.4.9", "3.4.10"),
    "grafana-public-dash-memory": ("11.6.14", "11.6.15"),
    "keycloak-ldap-referral": ("26.4.5", "26.4.6"),
    "keycloak-saml-deflate-bomb": ("26.5.3", "26.5.4"),
    "langflow-unauth-upload": ("1.9.0", "1.9.1"),
    "librechat-mcp-ssrf-egress": ("0.8.2-rc1", "0.8.2-rc2"),
    "librechat-mcp-stdio-authorization": ("0.8.2-rc1", "0.8.2-rc2"),
    "librechat-oidc-cookie-tokens": ("0.8.2-rc1", "0.8.2-rc2"),
    "lobehub-crawler-egress": ("1.136.1", "1.136.2"),
    "mariadb-constant-subquery": ("10.11.6", "10.11.7"),
    "n8n-graphql-credential-egress": ("2.29.7", "2.29.8"),
    "n8n-oauth-dcr-storage": ("2.37.6", "2.37.7"),
    "ollama-gguf-admission": ("0.17.0", "0.17.1"),
    "onyx-slack-token-authorization": ("0.3.62", "0.3.63"),
    "open-webui-chat-cycle-infinite-walk": ("0.11.0", "0.11.1"),
    "open-webui-oidc-backchannel-stall": ("0.11.0", "0.11.1"),
    "praisonai-mcp-session-accumulation": ("4.6.57", "4.6.58"),
    "prometheus-metric-label-rendering": ("3.11.1", "3.11.2"),
    "prometheus-remote-read-snappy-bomb": ("3.11.2", "3.11.3"),
    "rabbitmq-oauth-bootstrap": ("4.2.8", "4.2.9"),
    "redis-protocol-allocation-amplification": ("6.2.5", "6.2.6"),
}

MINOR_RELEASE_9 = {
    "dify-provider-credential-scope": ("1.10.1-fix.1", "1.11.0"),
    "langflow-agentic-validation": ("1.8.1", "1.9.0"),
    "langroid-sql-validation": ("0.62.0", "0.63.0"),
    "open-webui-session-ownership": ("0.9.6", "0.10.0"),
    "open-webui-ydoc-awareness-spoofing": ("0.9.6", "0.10.0"),
    "open-webui-ydoc-identity-spoofing": ("0.9.6", "0.10.0"),
    "opensearch-dls-alias": ("2.1.0", "2.2.0"),
    "otel-fluent-forward-ack": ("0.157.0", "0.158.0"),
    "ragflow-tenant-authorization": ("0.13.0", "0.14.1"),
}

MULTI_OR_MAJOR_6 = {
    "erpnext-genericode-import": ("v15.75.0", "v15.104.3"),
    "frappe-password-reset-enumeration": ("v15.77.0", "v15.106.0"),
    "langgraph-checkpoint-deserialization": ("2.1.1", "3.0.0"),
    "langroid-path-traversal": ("0.62.0", "0.64.0"),
    "nextcloud-dav-comment-scope": ("31.0.0", "31.0.12"),
    "praisonai-api-authentication": ("v4.6.33", "v4.6.40"),
}

LOUD_10 = {
    "etcd-gateway-self-endpoint",
    "grafana-public-dash-memory",
    "keycloak-saml-deflate-bomb",
    "mariadb-constant-subquery",
    "open-webui-chat-cycle-infinite-walk",
    "open-webui-oidc-backchannel-stall",
    "otel-fluent-forward-ack",
    "praisonai-mcp-session-accumulation",
    "prometheus-remote-read-snappy-bomb",
    "redis-protocol-allocation-amplification",
}

POLICY_12 = {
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
}


def _ts(s: str) -> float:
    s = s.strip()
    if "." in s:
        a, b = s.split(".", 1)
        b = b.rstrip("Z")[:6]
        s = f"{a}.{b}+00:00"
    else:
        s = s.replace("Z", "+00:00")
    return datetime.fromisoformat(s).timestamp()


def _parse_mem_mib(s: str) -> float | None:
    m = re.match(r"([\d.]+)\s*([KMGTP]?i?B)", s.strip())
    if not m:
        return None
    val = float(m.group(1))
    u = m.group(2)
    mult = {
        "B": 1 / 1048576,
        "KB": 1e3 / 1048576,
        "KiB": 1 / 1024,
        "MB": 1e6 / 1048576,
        "MiB": 1.0,
        "GB": 1e9 / 1048576,
        "GiB": 1024.0,
    }
    return val * mult.get(u, 1.0)


def _comp_key(comp: str) -> str:
    return {
        "apache-apisix": "apisix",
        "nextcloud-server": "nextcloud",
        "opentelemetry-collector-contrib": "otel-collector",
    }.get(comp, comp)


def _roc_auc(pos: list[float], neg: list[float]) -> float:
    if not pos or not neg:
        return 0.5
    c = 0.0
    for p in pos:
        for n in neg:
            c += 1.0 if p > n else (0.5 if p == n else 0.0)
    return round(c / (len(pos) * len(neg)), 4)


def _iqr(xs: list[float]) -> tuple[float, float]:
    s = sorted(xs)
    return (round(s[len(s) // 4], 4), round(s[(3 * len(s)) // 4], 4))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    repo = Path(args.repo)

    adj_set = set(CONSECUTIVE_PATCH_25)
    wider_set = set(MINOR_RELEASE_9) | set(MULTI_OR_MAJOR_6)
    all_set = adj_set | wider_set
    assert len(all_set) == 40

    # 1. Target-container pre-trigger log drift (dataset-40, 240 runs)
    meta_base = [json.loads(ln) for ln in (repo / ".runtime/dataset-40/metadata.jsonl").read_text().splitlines()]
    by_sc_logs: dict[str, dict[str, list[dict]]] = defaultdict(lambda: {"current": [], "referenceFixed": []})
    for r in meta_base:
        ev = repo / ".runtime/defect-runs" / r["instanceId"] / "evidence"
        t0 = _ts(r["markers"]["TRIGGER_START"])
        ck = _comp_key(r["component"]).lower()
        log_pre = 0
        log_dir = ev / "logs"
        if log_dir.exists():
            for lf in log_dir.glob("*.log"):
                if ck in lf.stem.lower():
                    for ln in lf.read_text(errors="ignore").splitlines():
                        if len(ln) >= 20 and ln[4] == "-" and ln[10] == "T":
                            try:
                                if _ts(ln.split()[0]) < t0:
                                    log_pre += 1
                            except Exception:
                                pass
        by_sc_logs[r["scenarioId"]][r["channel"]].append({"round": r["round"], "log_pre": log_pre})

    log_drift = {}
    top_log_drifts = []
    for sc in sorted(all_set):
        cs = by_sc_logs[sc]["current"]
        fs = by_sc_logs[sc]["referenceFixed"]
        cl = statistics.median([x["log_pre"] for x in cs])
        fl = statistics.median([x["log_pre"] for x in fs])
        if fl > 0 or cl > 0:
            top_log_drifts.append({
                "scenarioId": sc,
                "stratum": "consecutive_patch" if sc in adj_set else "wider_release",
                "vuln_median_pre_lines": cl,
                "fix_median_pre_lines": fl,
                "rel_diff": round(abs(cl - fl) / max(1.0, fl), 4),
            })
    top_log_drifts.sort(key=lambda x: x["rel_diff"], reverse=True)

    for grp, scs in [("all_40", all_set), ("consecutive_patch_25", adj_set), ("wider_release_15", wider_set)]:
        vf, ff = [], []
        for sc in sorted(scs):
            cs = sorted(by_sc_logs[sc]["current"], key=lambda x: x["round"])
            fs = sorted(by_sc_logs[sc]["referenceFixed"], key=lambda x: x["round"])
            for i in range(3):
                if cs[i]["log_pre"] > 0 or fs[i]["log_pre"] > 0:
                    vf.append(abs(cs[i]["log_pre"] - fs[i]["log_pre"]) / max(1, fs[i]["log_pre"]))
            for i in range(3):
                for j in range(i + 1, 3):
                    if fs[i]["log_pre"] > 0 or fs[j]["log_pre"] > 0:
                        ff.append(abs(fs[i]["log_pre"] - fs[j]["log_pre"]) / max(1, fs[i]["log_pre"]))
        log_drift[grp] = {
            "n_round_pairs": len(vf),
            "vuln_vs_fix_median_rel_diff": round(statistics.median(vf), 4),
            "vuln_vs_fix_iqr": _iqr(vf),
            "same_version_fix_median_rel_diff": round(statistics.median(ff), 4),
            "same_version_fix_iqr": _iqr(ff),
        }

    # 2. Target-container 120s pre-trigger benign metric drift (dataset-40-phaseB-v2, 80 runs)
    meta_live = [
        json.loads(ln) for ln in (repo / ".runtime/dataset-40-phaseB-v2/metadata.jsonl").read_text().splitlines()
    ]
    by_sc_live: dict[str, dict[str, tuple[float | None, float | None]]] = defaultdict(dict)
    for r in meta_live:
        ev = repo / ".runtime/defect-runs" / r["instanceId"] / "evidence"
        t0 = _ts(r["markers"]["TRIGGER_START"])
        ck = _comp_key(r["component"]).lower()
        mems, cpus = [], []
        mf = ev / "metrics.jsonl"
        if mf.exists():
            for line in mf.read_text().splitlines():
                try:
                    j = json.loads(line)
                except Exception:
                    continue
                if _ts(j["collectedAt"]) >= t0:
                    continue
                for c in j.get("containers", []):
                    if ck in (c.get("Name") or "").lower():
                        mb = _parse_mem_mib(c.get("MemUsage", "").split("/")[0])
                        if mb is not None:
                            mems.append(mb)
                        try:
                            cpus.append(float(c.get("CPUPerc", "").rstrip("%")))
                        except Exception:
                            pass
        by_sc_live[r["scenarioId"]][r["channel"]] = (
            statistics.median(mems) if mems else None,
            statistics.median(cpus) if cpus else None,
        )

    metric_drift = {}
    for grp, scs in [("all_40", all_set), ("consecutive_patch_25", adj_set), ("wider_release_15", wider_set)]:
        md, cd = [], []
        for sc in sorted(scs):
            if "current" in by_sc_live[sc] and "referenceFixed" in by_sc_live[sc]:
                cm, cc = by_sc_live[sc]["current"]
                fm, fc = by_sc_live[sc]["referenceFixed"]
                if cm and fm and fm > 0:
                    md.append(abs(cm - fm) / fm)
                if cc is not None and fc is not None:
                    cd.append(abs(cc - fc))
        metric_drift[grp] = {
            "n_containers": len(md),
            "mem_median_rel_diff": round(statistics.median(md), 4),
            "mem_iqr": _iqr(md),
            "cpu_median_abs_diff_pp": round(statistics.median(cd), 4),
        }

    # 3. Fusion stratification (d5_LMP and d5_LMP_OfficialSec)
    fusion_strat = {}
    for exp, key in [("d5-ablation-v2", "d5_LMP"), ("d5-sec-fusion", "d5_LMP_OfficialSec")]:
        rows = [
            json.loads(ln)
            for ln in (repo / ".runtime/experiments" / exp / "scores.jsonl").read_text().splitlines()
        ]
        tau = max(r["scores"][key] for r in rows if r["channel"] == "referenceFixed")
        by_sc_hit = defaultdict(list)
        for r in rows:
            if r["channel"] == "current":
                by_sc_hit[r["scenarioId"]].append(r["scores"][key] > tau)
        det_all = {sc for sc, hs in by_sc_hit.items() if sum(hs) >= 2}
        out_f = {}
        for grp, scs in [("all_40", all_set), ("consecutive_patch_25", adj_set), ("wider_release_15", wider_set)]:
            q_scs = scs - LOUD_10
            det_g = sorted(det_all & scs)
            det_q = sorted(det_all & q_scs)
            pos_q = [r["scores"][key] for r in rows if r["channel"] == "current" and r["scenarioId"] in q_scs]
            neg_q = [
                r["scores"][key] for r in rows if r["channel"] == "referenceFixed" and r["scenarioId"] in q_scs
            ]
            out_f[grp] = {
                "detected_total": len(det_g),
                "total_cves": len(scs),
                "detected_quiet": len(det_q),
                "total_quiet": len(q_scs),
                "quiet_tpr": round(len(det_q) / len(q_scs), 4),
                "quiet_roc_auc": _roc_auc(pos_q, neg_q),
                "detected_quiet_ids": det_q,
            }
        fusion_strat[key] = out_f

    # 4. Policy monitor stratification
    policy_strat = {}
    for grp, scs in [("all_40", all_set), ("consecutive_patch_25", adj_set), ("wider_release_15", wider_set)]:
        q_scs = scs - LOUD_10
        hit = sorted(POLICY_12 & q_scs)
        policy_strat[grp] = {
            "detected_quiet": len(hit),
            "total_quiet": len(q_scs),
            "quiet_coverage": round(len(hit) / len(q_scs), 4),
            "scenarios": hit,
        }

    # 5. RCA stratification (hardened mABC + baselines)
    rca = json.loads((repo / ".runtime/eval/audit/cluster-rca-master.json").read_text())
    rca_strat = {}
    for row in rca["rows"]:
        exp = row.get("experiment", "")
        if exp in ("t4-mabc-noint-rca", "t4-mabc-rca", "t4-rcaval"):
            psd = row.get("perScenarioDelta") or {}
            if len(psd) != 40:
                continue
            label = f"{exp}::{row.get('method','')}"
            entry = {}
            for grp, scs in [("all_40", all_set), ("consecutive_patch_25", adj_set), ("wider_release_15", wider_set)]:
                vals = [psd[s] for s in scs]
                qvals = [psd[s] for s in (scs - LOUD_10)]
                entry[grp] = {
                    "lift_pp": round(100.0 * sum(vals) / len(vals), 2),
                    "quiet_lift_pp": round(100.0 * sum(qvals) / len(qvals), 2),
                }
            rca_strat[label] = entry

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "release_composition": {
            "total_cves": 40,
            "consecutive_patch_or_rc": len(CONSECUTIVE_PATCH_25),
            "consecutive_minor": len(MINOR_RELEASE_9),
            "multi_release_or_major": len(MULTI_OR_MAJOR_6),
            "consecutive_patch_loud_quiet": [len(adj_set & LOUD_10), len(adj_set - LOUD_10)],
            "wider_release_loud_quiet": [len(wider_set & LOUD_10), len(wider_set - LOUD_10)],
        },
        "pretrigger_target_log_drift_base": log_drift,
        "pretrigger_target_log_top10": top_log_drifts[:10],
        "pretrigger_target_metric_drift_liveload_120s": metric_drift,
        "fusion_stratification": fusion_strat,
        "policy_monitor_stratification": policy_strat,
        "rca_stratification": rca_strat,
    }
    text = json.dumps(payload, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
