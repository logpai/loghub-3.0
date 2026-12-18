"""Four-arm minimal-patch causal isolation runner and scorer for Loghub-3.0.

Evaluates 4 representative CVEs spanning consecutive-patch releases, a major
version bump, and a wide release jump with 91% pre-trigger log drift:
  1. apache-apisix-batch-access-control  (2.12.0 -> 2.12.1, consecutive patch, Lua/wire I4)
  2. n8n-graphql-credential-egress       (2.29.7 -> 2.29.8, consecutive patch, Node/wire I1)
  3. langgraph-checkpoint-deserialization (2.1.1 -> 3.0.0,  major bump, Python/runtime I8)
  4. ragflow-tenant-authorization        (0.13.0 -> 0.14.1, wider release, Python/unmodeled ACL)

For each CVE, runs 2 fresh matched rounds of 3 live arms through the exact same
Atrium stack, RunCollector, and PoC executor:
  - Arm 1 (vuln):       original vulnerable upstream release
  - Arm 2 (patch_only): identical vulnerable container image + ONLY the upstream
                        security fix hunk (2-24 lines, zero dep/logging changes)
  - Arm 3 (full_fix):   full upstream patched release
Plus Arm 4 (same_version): repeated runs (r1 vs r2) within each arm to quantify
pure runtime noise.

Usage on the test host:
  python3 tools/detection/patch_isolation_eval.py --run --rounds 2 --parallel 4
  python3 tools/detection/patch_isolation_eval.py --score --out /tmp/patch-isolation-eval.json
"""
from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import json
import os
import statistics
import subprocess
import sys
import time
import uuid
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_DIR = ROOT / ".runtime" / "patch-isolation"
META_FILE = WORK_DIR / "runs-meta.jsonl"

SCENARIOS = [
    {
        "scenario_id": "apache-apisix-batch-access-control",
        "component": "apache-apisix",
        "stratum": "consecutive_patch",
        "versions": "2.12.0 -> 2.12.1",
        "env_var": "APACHE_APISIX_IMAGE",
        "patch_image": "localhost:5001/oa/patch-iso-apisix:2.12.0-patchonly",
        "patch_summary": "batch-requests.lua (+2 lines: str_lower(real_ip_hdr))",
        "expected_inv": "I4-admin-source",
    },
    {
        "scenario_id": "n8n-graphql-credential-egress",
        "component": "n8n",
        "stratum": "consecutive_patch",
        "versions": "2.29.7 -> 2.29.8",
        "env_var": "N8N_IMAGE",
        "patch_image": "localhost:5001/oa/patch-iso-n8n:2.29.7-patchonly",
        "patch_summary": "GraphQL.node.js (+24 lines: allowedDomains check)",
        "expected_inv": "I1-credential-scope",
    },
    {
        "scenario_id": "langgraph-checkpoint-deserialization",
        "component": "langgraph",
        "stratum": "major_bump",
        "versions": "2.1.1 -> 3.0.0",
        "env_var": "LANGGRAPH_IMAGE",
        "patch_image": "localhost:5001/oa/patch-iso-langgraph:2.1.1-patchonly",
        "patch_summary": "jsonplus.py (deserialization module allowlist on 2.1.1)",
        "expected_inv": "R2-deserializer-types",
    },
    {
        "scenario_id": "ragflow-tenant-authorization",
        "component": "ragflow",
        "stratum": "wider_release",
        "versions": "0.13.0 -> 0.14.1",
        "env_var": "RAGFLOW_IMAGE",
        "patch_image": "localhost:5001/oa/patch-iso-ragflow:0.13.0-patchonly",
        "patch_summary": "tenant_app.py (+18 lines: current_user.id != tenant_id guard)",
        "expected_inv": None,
    },
]


def _ts(s: str) -> float:
    s = s.strip()
    if "." in s:
        a, b = s.split(".", 1)
        b = b.rstrip("Z")[:6]
        s = f"{a}.{b}+00:00"
    else:
        s = s.replace("Z", "+00:00")
    return datetime.fromisoformat(s).timestamp()


def _check_expectation(observables: dict[str, str], expected_list: list[dict[str, Any]]) -> bool:
    for item in expected_list:
        name = str(item["name"])
        val = observables.get(name)
        cond = str(item.get("condition") or "equals")
        want = str(item.get("value", ""))
        if cond == "equals" and str(val) != want:
            return False
        if cond == "contains" and want not in str(val or ""):
            return False
    return True


def _run_one_arm(spec: dict[str, Any], arm: str, rnd: int) -> dict[str, Any]:
    """Execute one isolated Atrium run for (scenario, arm, round)."""
    os.environ["OA_DEFECT_ALLOW_LIVE"] = "1"
    os.environ["OA_DEFECT_COLLECT"] = "1"
    os.environ["OA_DEFECT_INVARIANTS"] = "1"
    os.environ["OA_INVARIANT_HOOK"] = "1"

    from tools.defect_lab import runner

    manifest_path = ROOT / "security-lab" / "catalog" / f"{spec['scenario_id']}.yaml"
    manifest = runner.load_yaml(manifest_path)
    run_id = str(uuid.uuid4())
    t_start = time.time()

    if arm in ("vuln", "full_fix"):
        channel = "current" if arm == "vuln" else "referenceFixed"
        run_dir, result = runner.run_channel(manifest_path, channel, run_id=run_id)
    elif arm == "patch_only":
        # Resolve exact RepoDigest from local registry (localhost:5001) so both
        # component-images.env and stackctl verify() see the exact pinned digest.
        patch_image = spec["patch_image"]
        rd_out = subprocess.check_output(
            ["docker", "inspect", "--format", "{{index .RepoDigests 0}}", patch_image],
            text=True,
        ).strip()
        patch_digest = rd_out.split("@", 1)[1]

        loader = importlib.machinery.SourceFileLoader("oa_profilectl_mod", str(ROOT / "tools/profilectl"))
        pspec = importlib.util.spec_from_loader("oa_profilectl_mod", loader)
        assert pspec is not None and pspec.loader is not None
        profilectl = importlib.util.module_from_spec(pspec)
        pspec.loader.exec_module(profilectl)

        orig_render = profilectl.render
        target_comp = spec["component"]

        def patched_render(*a: Any, **kw: Any):
            lock_path, rendered = orig_render(*a, **kw)
            comp_rec = rendered["spec"]["components"][target_comp]
            comp_rec["image"] = patch_image
            comp_rec["digest"] = patch_digest
            import yaml as _yaml

            lock_path.write_text(_yaml.safe_dump(rendered, sort_keys=False), encoding="utf-8")
            return lock_path, rendered

        profilectl.render = patched_render

        orig_provision = runner._provision_profile

        def patched_provision(
            rid: str,
            component: str,
            channel: str,
            affected: set[str],
            version_pair: dict[str, str] | None = None,
            scenario_id: str = "",
        ) -> dict[str, str]:
            profile_name = "k8s-lab-vulnerable-single"
            vp = version_pair or {}
            state = profilectl.start_lifecycle(
                profile_name,
                target=component,
                fault_type=None,
                run_id=rid,
                vulnerable_version=str(vp.get("vulnerable")) if vp.get("vulnerable") else None,
                fixed_version=str(vp.get("fixed")) if vp.get("fixed") else None,
                scenario_id=scenario_id,
            )
            pdir = ROOT / ".runtime" / "profiles" / rid
            identity = runner._verify_profile_channel(pdir, component, channel)
            return {
                "mode": "single-target-profile",
                "profile": profile_name,
                "project": str(state["project"]),
                "stackEnv": str(pdir / "stack" / "stack.env"),
                **identity,
            }

        runner._provision_profile = patched_provision
        try:
            run_dir, result = runner.run_channel(manifest_path, "current", run_id=run_id)
        finally:
            runner._provision_profile = orig_provision
    else:
        raise ValueError(f"Unknown arm: {arm}")

    observables = dict(result.get("observables") or {})
    vuln_exp = (manifest["spec"].get("vulnerableExpectation") or {}).get("observables") or []
    fix_exp = (manifest["spec"].get("fixedExpectation") or {}).get("observables") or []
    matches_vuln = _check_expectation(observables, vuln_exp)
    matches_fix = _check_expectation(observables, fix_exp)

    # Load markers from run_dir/markers.jsonl
    markers = {}
    mf = run_dir / "markers.jsonl"
    if mf.exists():
        for ln in mf.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            j = json.loads(ln)
            markers[j["marker"]] = j["timestamp"]

    rec = {
        "scenarioId": spec["scenario_id"],
        "component": spec["component"],
        "stratum": spec["stratum"],
        "versions": spec["versions"],
        "arm": arm,
        "round": rnd,
        "instanceId": run_id,
        "runDir": str(run_dir),
        "elapsed_s": round(time.time() - t_start, 1),
        "runnerStatus": result.get("status"),
        "errorClass": result.get("errorClass"),
        "observables": observables,
        "matches_vuln_expectation": matches_vuln,
        "matches_fix_expectation": matches_fix,
        "outcome": "exploited" if matches_vuln else ("blocked" if matches_fix else "unexpected"),
        "markers": markers,
    }
    return rec


def _run_scenario_worker(args: tuple[dict[str, Any], int]) -> list[dict[str, Any]]:
    spec, rounds = args
    out = []
    for rnd in range(1, rounds + 1):
        for arm in ("patch_only", "vuln", "full_fix"):
            print(f"[START] {spec['scenario_id']} arm={arm} r={rnd}", flush=True)
            try:
                rec = _run_one_arm(spec, arm, rnd)
            except Exception as exc:
                rec = {
                    "scenarioId": spec["scenario_id"],
                    "component": spec["component"],
                    "arm": arm,
                    "round": rnd,
                    "outcome": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            print(
                f"[DONE ] {spec['scenario_id']} arm={arm} r={rnd} -> outcome={rec.get('outcome')} "
                f"({rec.get('elapsed_s')}s) obs={rec.get('observables')}",
                flush=True,
            )
            out.append(rec)
            WORK_DIR.mkdir(parents=True, exist_ok=True)
            with META_FILE.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
    return out


def _comp_key(comp: str) -> str:
    return {
        "apache-apisix": "apisix",
        "nextcloud-server": "nextcloud",
        "opentelemetry-collector-contrib": "otel-collector",
    }.get(comp, comp)


def _score_all(out_path: Path | None) -> dict[str, Any]:
    from tools.detection.d2_single_channel import (
        d2a_score,
        d2b_score,
        d2d_intra_scores,
        d2d_score,
    )
    from tools.detection.d5_pcap_features import features_for_run
    from tools.detection.invmon.invariants import Monitor
    from tools.detection.invmon.policy import build_policy
    from tools.detection.invmon.wire import ip_names, read_pcap

    raw_recs = [json.loads(ln) for ln in META_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    # Deduplicate keeping latest per (scenarioId, arm, round)
    latest: dict[tuple[str, str, int], dict[str, Any]] = {}
    for r in raw_recs:
        latest[(r["scenarioId"], r["arm"], int(r["round"]))] = r
    recs = list(latest.values())

    scored_runs = []

    for r in sorted(recs, key=lambda x: (x["scenarioId"], x["arm"], int(x["round"]))):
        run_dir = Path(r["runDir"])
        ev = run_dir / "evidence"
        mk = r.get("markers") or {}
        rs = str(mk.get("RUN_START") or "")
        t0s = str(mk.get("TRIGGER_START") or "")
        t1s = str(mk.get("TRIGGER_END") or "")
        t0 = _ts(t0s) if t0s else None
        t1 = _ts(t1s) if t1s else None

        # 1. Exact d2 statistical log & metric detectors
        d2 = {}
        if rs and t0s and t1s:
            d2.update(d2a_score(run_dir, rs, t0s, t1s))
            d2.update(d2b_score(run_dir, rs, t0s, t1s))
            d2.update(d2d_score(run_dir, rs, t0s, t1s))
            d2.update(d2d_intra_scores(run_dir, t0s, t1s))

        # 2. Target-container pre-trigger & trigger log line counts
        ck = _comp_key(r["component"]).lower()
        target_pre_lines = 0
        target_trig_lines = 0
        log_dir = ev / "logs"
        if log_dir.exists() and t0 is not None and t1 is not None:
            for lf in log_dir.glob("*.log"):
                if ck in lf.stem.lower():
                    for ln in lf.read_text(errors="ignore").splitlines():
                        if len(ln) >= 20 and ln[4] == "-" and ln[10] == "T":
                            try:
                                lt = _ts(ln.split()[0])
                                if lt < t0:
                                    target_pre_lines += 1
                                elif lt <= t1 + 5.0:
                                    target_trig_lines += 1
                            except Exception:
                                pass

        # 3. Exact d5 pcap trigger-window features
        pf = features_for_run(run_dir)
        pcap_tot = {k: int(pf.get(k, 0)) for k in ("totalBytes", "totalPackets", "tcpFlows", "synFlows")}

        # 4. Decision-plane invariant monitor (wire I1-I6 + runtime PEP 578 invariants.jsonl)
        pol = build_policy(ROOT)
        mon = Monitor(pol)
        pcaps = sorted(ev.glob("pretrigger-net-*.pcap")) + sorted(ev.glob("net-*.pcap"))
        txns = []
        for pc in pcaps:
            if pc.stat().st_size <= 24:
                continue
            tx = read_pcap(pc)
            base_name = pc.name[len("pretrigger-") :] if pc.name.startswith("pretrigger-") else pc.name
            if base_name.startswith("net-lo-"):
                svc = base_name[len("net-lo-") : -len(".pcap")]
                names = {"127.0.0.1": svc, "::1": svc}
                for t in tx:
                    t._lo = svc  # type: ignore[attr-defined]
                txns += [(t, names) for t in tx]
            else:
                names = ip_names(tx)
                txns += [(t, names) for t in tx]
        txns.sort(key=lambda p: p[0].t_req)
        for t, names in txns:
            lo = getattr(t, "_lo", None)
            if lo:
                n2 = dict(names)
                mon.P.clients.add(f"lo:{lo}")
                n2[t.src] = f"lo:{lo}"
                n2[t.dst] = lo
                mon.feed(t, n2)
            else:
                mon.feed(t, names)
        wire_trig = sorted(
            {a.invariant for a in mon.alerts if t0 is not None and t1 is not None and t0 <= a.t <= t1 + 5.0}
        )
        wire_ben = [a.invariant for a in mon.alerts if t0 is not None and a.t < t0]

        rt_trig = []
        rt_ben = []
        for pat in ("invariant-alerts.jsonl", "invariants.jsonl"):
            for jf in sorted(ev.rglob(pat)):
                for ln in jf.read_text(errors="ignore").splitlines():
                    if not ln.strip():
                        continue
                    try:
                        j = json.loads(ln)
                    except Exception:
                        continue
                    if j.get("name") != "runtime.invariant.alert":
                        continue
                    at = float(j.get("time_unix_nano", 0)) / 1e9
                    inv = str(j.get("invariant") or "")
                    if t0 is not None and at < t0:
                        rt_ben.append(inv)
                    elif t0 is not None and t1 is not None and t0 <= at <= t1 + 5.0:
                        rt_trig.append(inv)
        all_inv_trig = sorted(set(wire_trig) | set(rt_trig))

        scored_runs.append({
            "scenarioId": r["scenarioId"],
            "component": r["component"],
            "stratum": r["stratum"],
            "versions": r["versions"],
            "arm": r["arm"],
            "round": r["round"],
            "instanceId": r["instanceId"],
            "outcome": r["outcome"],
            "observables": r["observables"],
            "target_pre_lines": target_pre_lines,
            "target_trig_lines": target_trig_lines,
            "d2a": float(d2.get("d2a", 0.0)),
            "d2b": float(d2.get("d2b", 0.0)),
            "d2d_intra_mem": float(d2.get("d2d_intra_mem", 0.0)),
            "d2d_intra_cpu": float(d2.get("d2d_intra_cpu", 0.0)),
            "baselineTemplates": int(d2.get("baselineTemplates", 0)),
            "pcap": pcap_tot,
            "invmon_trigger": all_inv_trig,
            "invmon_benign_alerts": len(wire_ben) + len(rt_ben),
        })

    # Per-scenario 4-arm summary
    per_scenario = {}
    for spec in SCENARIOS:
        sid = spec["scenario_id"]
        sub = [x for x in scored_runs if x["scenarioId"] == sid]
        arms = {a: [x for x in sub if x["arm"] == a] for a in ("vuln", "patch_only", "full_fix")}

        def _med(xs: list[float]) -> float:
            return round(statistics.median(xs), 2) if xs else 0.0

        def _rel_diff(a_vals: list[float], b_vals: list[float]) -> float:
            ma, mb = statistics.median(a_vals), statistics.median(b_vals)
            return round(abs(ma - mb) / max(1.0, mb), 4)

        def _same_ver_rel(vals: list[float]) -> float:
            if len(vals) < 2:
                return 0.0
            diffs = [abs(vals[i] - vals[j]) / max(1.0, vals[j]) for i in range(len(vals)) for j in range(i + 1, len(vals))]
            return round(statistics.median(diffs), 4)

        arm_summary = {}
        for a, xs in arms.items():
            arm_summary[a] = {
                "n_rounds": len(xs),
                "outcomes": [x["outcome"] for x in xs],
                "target_pre_lines_med": _med([x["target_pre_lines"] for x in xs]),
                "target_trig_lines_med": _med([x["target_trig_lines"] for x in xs]),
                "d2a_med": _med([x["d2a"] for x in xs]),
                "d2b_med": _med([x["d2b"] for x in xs]),
                "d2d_intra_mem_med": _med([x["d2d_intra_mem"] for x in xs]),
                "pcap_bytes_med": _med([x["pcap"]["totalBytes"] for x in xs]),
                "pcap_pkts_med": _med([x["pcap"]["totalPackets"] for x in xs]),
                "pcap_flows_med": _med([x["pcap"]["tcpFlows"] for x in xs]),
                "invmon_hit_rounds": sum(1 for x in xs if len(x["invmon_trigger"]) > 0),
                "invmon_invariants": sorted({i for x in xs for i in x["invmon_trigger"]}),
                "invmon_benign_fp": sum(x["invmon_benign_alerts"] for x in xs),
            }

        pre_v = [x["target_pre_lines"] for x in arms["vuln"]]
        pre_p = [x["target_pre_lines"] for x in arms["patch_only"]]
        pre_f = [x["target_pre_lines"] for x in arms["full_fix"]]

        per_scenario[sid] = {
            "component": spec["component"],
            "stratum": spec["stratum"],
            "versions": spec["versions"],
            "patch_summary": spec["patch_summary"],
            "arms": arm_summary,
            "pre_log_rel_diff": {
                "vuln_vs_patch_only": _rel_diff(pre_v, pre_p),
                "vuln_vs_full_fix": _rel_diff(pre_v, pre_f),
                "patch_only_vs_full_fix": _rel_diff(pre_p, pre_f),
                "same_version_noise_vuln": _same_ver_rel(pre_v),
                "same_version_noise_patch_only": _same_ver_rel(pre_p),
                "same_version_noise_full_fix": _same_ver_rel(pre_f),
            },
        }

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "n_runs": len(scored_runs),
        "per_scenario": per_scenario,
        "runs": scored_runs,
    }
    text = json.dumps(payload, indent=2)
    if out_path:
        out_path.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return payload


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    if args.run:
        WORK_DIR.mkdir(parents=True, exist_ok=True)
        only = set(filter(None, args.only.split(",")))
        targets = [s for s in SCENARIOS if not only or s["scenario_id"] in only]
        with ProcessPoolExecutor(max_workers=min(args.parallel, len(targets))) as ex:
            futs = [ex.submit(_run_scenario_worker, (s, args.rounds)) for s in targets]
            for f in as_completed(futs):
                f.result()
        print("ALL 4-ARM RUNS COMPLETE", flush=True)

    if args.score:
        _score_all(Path(args.out) if args.out else None)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
