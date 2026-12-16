"""Step 3: offline replay of every held-out run through the BIT-FROZEN detector.

Read-only: verifies the four frozen files' SHA-256 first (hard-exit on mismatch),
then replays net-bridge.pcap through invmon.wire.read_pcap + invmon.invariants.Monitor
(policy from meta.json policy_spec + roles only) and reads invariants.jsonl runtime
alerts. Phase split: benign = before TRIGGER_START, trigger = [START, END + 5 s].

Usage: python3 score_frozen.py [runs_dir] [out_path]
"""
import hashlib
import json
import sys
import time
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
FROZEN = {
    "tools/detection/invmon/invariants.py": "e9e3deb0782d997bab95f54531153130f4728b1df1e86c6e122a2a93c016d798",
    "tools/detection/invmon/wire.py": "55c4429a59f33261fe776e0cf8a33a0c8a9b0f06e126c636d8a35a1bc5156318",
    "tools/detection/invmon/policy.py": "832483a344cc80a5307870677decebbb39ae72b232898dc86354618c724d2935",
    "tools/defect_lab/invariant_hook.py": "9a4aec225146d8e6ca9368b1ae5774f07d193b3bf31aeff9df819a56ffbf1c6c",
}
GRACE = 5.0

# Honest failure attributions for scenarios the frozen detector does not cover.
MISS_REASONS = {
    "ho-bentoml-pickle-rce":
        "Impact evidence is acceptance of Content-Type application/vnd.bentoml+pickle on a normal API route "
        "(200 vs the fixed version's 415 rejection). No wire invariant treats a media-type-deserialization "
        "acceptance as a violation, and R2-deserializer-types does not instrument BentoML's pickle IO, so the "
        "acceptance looks like ordinary 2xx traffic to both planes.",
    "ho-chainlit-element-fileread":
        "The PUT /project/element path field makes Chainlit copy an arbitrary server-side file, later returned in a "
        "200 GET on a user route. No invariant inspects response bodies of successful reads for out-of-root content "
        "(I6-rejected-no-effect needs a prior 4xx, absent here), and no runtime hook rule matches Chainlit's "
        "persist_file copy (not a validate/tool/sql frame).",
    "ho-langchaincomm-requests-ssrf":
        "",
    "ho-langchain-lfs-traversal":
        "LocalFileStore resolves a store key with ../ outside its root and the canary comes back in a 200 response. "
        "Same wire-plane gap: no invariant evaluates body content of successful reads; the runtime hook has no rule "
        "for langchain.storage key resolution (R2 wraps deserialization loads, not file-store reads).",
    "ho-smolagents-sandbox-escape":
        "The sandbox escape stays inside the interpreter: functools.partial(getattr, warnings) yields an unauthorized "
        "module reference returned in the HTTP response. No network egress, file access, or deserialization crosses a "
        "monitored boundary (I3 sees no undeclared connection; R1-R4 see no guarded syscall), so the escape is only "
        "observable as a semantic property of the executor's result, which the frozen planes do not model.",
    "ho-flowise-attachment-upload":
        "The upload path traversal ends in a multipart 200 with a benign file written under the container's /tmp. "
        "Flowise is Node.js, so the Python PEP 578 hook does not load at all; the wire plane sees a normal-looking "
        "multipart POST/200 and no invariant maps uploaded-path semantics to the egress/object rules.",
    "ho-gradio-component-lfi":
        "The LFI copies the canary into gradio's temp cache via /component_server and serves it on a normal "
        "200 /file= route. No network egress, file write, or deserialization crosses a monitored boundary "
        "(I1-I6 see ordinary 2xx traffic on user routes), and the PEP 578 hook does not instrument gradio's "
        "component method dispatch, so the read is observable only in the response body."
}


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def main():
    runs_dir = Path(sys.argv[1] if len(sys.argv) > 1 else str(REPO / ".runtime" / "heldout-eval" / "runs"))
    out_path = Path(sys.argv[2] if len(sys.argv) > 2 else str(REPO / ".runtime" / "heldout-eval" / "heldout-results.json"))

    # -- frozen check (bit-for-bit) --
    hashes = {}
    for rel, want in FROZEN.items():
        got = hashlib.sha256((REPO / rel).read_bytes()).hexdigest()
        hashes[rel] = {"sha256": got, "ok": got == want}
        if got != want:
            print(f"FROZEN FILE MISMATCH: {rel}: {got} != {want}", file=sys.stderr)
            sys.exit(2)
    print("frozen files verified:", sum(1 for v in hashes.values() if v["ok"]), "/4")

    sys.path.insert(0, str(REPO / "tools" / "detection"))
    from invmon.invariants import Monitor, Policy  # noqa: E402
    from invmon.wire import ip_names, read_pcap  # noqa: E402

    locked = None
    prereg = REPO / ".runtime" / "heldout-eval" / "preregistration.json"
    if prereg.exists():
        locked = {x["scenario_id"] for x in json.loads(prereg.read_text())["scenarios"]}
        print("scoring locked scenarios only:", sorted(locked))
    runs = sorted(p for p in runs_dir.glob("*/*")
                  if (p / "meta.json").exists() and (locked is None or p.parent.name in locked))
    scenarios = {}
    for run_dir in runs:
        meta = json.loads((run_dir / "meta.json").read_text())
        sid = meta["scenario_id"]
        sc = scenarios.setdefault(sid, {
            "product": meta.get("product"), "cve": meta.get("cve"), "cwe": meta.get("cwe"),
            "language_framework": meta.get("language_framework"),
            "version_vuln": meta.get("version_vuln"), "version_fix": meta.get("version_fix"),
            "service_name": meta.get("service_name"), "runs": [],
        })
        rec = {"run_id": meta["run_id"], "channel": meta["channel"], "round": meta["round"],
               "outcome_meta": meta.get("outcome"), "outcome_detail": meta.get("outcome_detail"),
               "benign_requests": meta.get("benign_requests"), "benign_ok": meta.get("benign_ok")}
        try:
            mk = meta.get("markers") or {}
            t0 = ts(mk["TRIGGER_START"]) if mk.get("TRIGGER_START") else None
            t1 = ts(mk["TRIGGER_END"]) if mk.get("TRIGGER_END") else None

            policy_spec = meta.get("policy_spec") or {}
            egress = {}
            for svc, pairs in (policy_spec.get("egress") or {}).items():
                allowed = set()
                for p in (pairs if isinstance(pairs, list) else []):
                    if isinstance(p, (list, tuple)):
                        allowed.add((str(p[0]), int(p[1]) if p[1] is not None else None))
                egress[svc] = allowed
            policy = Policy(
                egress=egress,
                admin_sources=dict(policy_spec.get("admin_sources") or {}),
                clients={"integration"},
                aliases={},
                authn_declared=set(policy_spec.get("authn_declared") or []),
            )
            mon = Monitor(policy)

            pcap = run_dir / "net-bridge.pcap"
            if pcap.exists() and pcap.stat().st_size > 24:
                txns = []
                for _attempt in range(4):
                    txns = read_pcap(pcap)
                    if txns:
                        break
                    time.sleep(2)
                if not txns:
                    print(f"WARN: read_pcap empty after retries: {run_dir}")
                names = dict(ip_names(txns))
                # meta roles are {role_name: ip}; wire names are {ip: name}
                for name, ip in (meta.get("roles") or {}).items():
                    names[ip] = name
                for ip, cname in (meta.get("container_ips") or {}).items():
                    names.setdefault(ip, cname)
                for t in txns:
                    mon.feed(t, names)
            rec["n_wire_txn"] = mon.n_txn

            def phase_of(t):
                if t0 is None or t < t0:
                    return "benign"
                if t1 is None or t <= t1 + GRACE:
                    return "trigger"
                return "after"

            wire_alerts = []
            for a in mon.alerts:
                ph = phase_of(a.t)
                if ph == "after":
                    continue
                wire_alerts.append({"plane": "wire", "invariant": a.invariant, "phase": ph, "t": a.t,
                                    "service": a.service, "detail": a.detail[:200]})

            runtime_alerts = []
            inv_file = run_dir / "invariants.jsonl"
            if inv_file.exists():
                for line in inv_file.read_text().splitlines():
                    if not line.strip():
                        continue
                    try:
                        j = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if j.get("name") == "runtime.invariant.alert":
                        t = (j.get("time_unix_nano") or 0) / 1e9
                        ph = phase_of(t)
                        if ph == "after":
                            continue
                        runtime_alerts.append({"plane": "runtime", "invariant": j.get("invariant"),
                                               "phase": ph, "t": t, "service": j.get("service"),
                                               "detail": (j.get("detail") or "")[:200]})
            rec["runtime_hook_alerts"] = runtime_alerts
            rec["wire_alerts"] = wire_alerts
            rec["n_wire_alerts"] = len(wire_alerts)
            rec["n_runtime_alerts"] = len(runtime_alerts)
            rec["alerts_benign"] = [a for a in wire_alerts + runtime_alerts if a["phase"] == "benign"]
            rec["alerts_trigger"] = [a for a in wire_alerts + runtime_alerts if a["phase"] == "trigger"]
            rec["hit"] = len(rec["alerts_trigger"]) > 0
            rec["invariants_hit"] = sorted({a["invariant"] for a in rec["alerts_trigger"]})
        except Exception as exc:
            rec["error"] = f"{type(exc).__name__}: {exc}"
        sc["runs"].append(rec)

    # -- roll up per scenario --
    out = {"generated_at": datetime.utcnow().isoformat() + "Z",
           "frozen_files": hashes, "scenarios": {}, "summary": {}}
    tot_vuln_hit = tot_vuln = tot_fix_fp = tot_fix = tot_benign_txn = tot_benign_alert = 0
    wire_hits = runtime_hits = 0
    for sid, sc in sorted(scenarios.items()):
        vuln = [r for r in sc["runs"] if r["channel"] == "vuln"]
        fix = [r for r in sc["runs"] if r["channel"] == "fix"]
        vuln_hit = [r for r in vuln if r.get("hit")]
        fix_fp = [r for r in fix if r.get("hit")]
        benign_txn = sum(r.get("n_wire_txn", 0) for r in sc["runs"])
        benign_alerts = sum(len(r.get("alerts_benign", [])) for r in sc["runs"])
        inv_names = sorted({i for r in vuln_hit for i in r.get("invariants_hit", [])})
        miss = ""
        if len(vuln_hit) < len(vuln) and MISS_REASONS.get(sid):
            miss = MISS_REASONS[sid]
        out["scenarios"][sid] = {
            "product": sc["product"], "cve": sc["cve"], "cwe": sc["cwe"],
            "language_framework": sc["language_framework"],
            "version_vuln": sc["version_vuln"], "version_fix": sc["version_fix"],
            "n_vuln_runs": len(vuln), "n_fix_runs": len(fix),
            "vuln_hit_rounds": len(vuln_hit),
            "vuln_invariants_hit": inv_names,
            "planes_hit": sorted({a["plane"] for r in vuln_hit for a in r.get("alerts_trigger", [])}),
            "fix_false_positive_rounds": len(fix_fp),
            "fix_fp_invariants": sorted({i for r in fix_fp for i in r.get("invariants_hit", [])}),
            "benign_wire_txn_total": benign_txn,
            "benign_alerts_total": benign_alerts,
            "differential_verified_rounds": len([r for r in vuln if r.get("outcome_meta") == "exploited"]),
            "vuln_outcomes": [r.get("outcome_meta") for r in vuln],
            "fix_outcomes": [r.get("outcome_meta") for r in fix],
            "per_run": [{k: r.get(k) for k in ("run_id", "channel", "round", "outcome_meta", "hit",
                                               "invariants_hit", "n_wire_txn", "benign_requests", "benign_ok",
                                               "alerts_trigger", "alerts_benign", "outcome_detail",
                                               "error")} for r in sorted(sc["runs"], key=lambda x: (x["channel"], x["round"]))],
        }
        if miss:
            out["scenarios"][sid]["miss_attribution"] = miss
        if vuln_hit:
            if any(r.get("invariants_hit", [])[0].startswith("I") for r in vuln_hit if r.get("invariants_hit")):
                wire_hits += 1
            if any(r.get("invariants_hit", [])[0].startswith("R") for r in vuln_hit if r.get("invariants_hit")):
                runtime_hits += 1
        tot_vuln += len(vuln)
        tot_vuln_hit += len(vuln_hit)
        tot_fix += len(fix)
        tot_fix_fp += len(fix_fp)
        tot_benign_txn += benign_txn
        tot_benign_alert += benign_alerts
    out["summary"] = {
        "n_scenarios": len(out["scenarios"]),
        "vuln_hit_rounds": tot_vuln_hit, "vuln_total_rounds": tot_vuln,
        "vuln_tpr": round(tot_vuln_hit / tot_vuln, 4) if tot_vuln else None,
        "fix_false_positive_rounds": tot_fix_fp, "fix_total_rounds": tot_fix,
        "benign_wire_txn_total": tot_benign_txn,
        "benign_alerts_total": tot_benign_alert,
        "benign_fpr": round(tot_benign_alert / tot_benign_txn, 6) if tot_benign_txn else None,
        "scenarios_hit_by_wire_only": wire_hits,
        "scenarios_hit_by_runtime_only": runtime_hits,
        "scenarios_missed": sorted(s for s, v in out["scenarios"].items() if v["vuln_hit_rounds"] == 0),
    }
    out_path.write_text(json.dumps(out, indent=2))
    print("wrote", out_path)
    for sid, v in out["scenarios"].items():
        print(f"  {sid}: vuln {v['vuln_hit_rounds']}/{v['n_vuln_runs']} hit by {v['planes_hit'] or 'NONE'} "
              f"({v['vuln_invariants_hit']}); fix FP {v['fix_false_positive_rounds']}/{v['n_fix_runs']}; "
              f"benign alerts {v['benign_alerts_total']}")


if __name__ == "__main__":
    main()
