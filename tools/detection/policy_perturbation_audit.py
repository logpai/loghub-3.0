"""Same-engine policy perturbation and sensitivity audit for the wire monitor.

Holds the bit-frozen 318-LOC wire predicate engine (invmon.invariants.Monitor)
completely fixed and varies ONLY the input policy P* across controlled regimes:
  1. true_full           Full deployment IaC (stack.yaml + admin CIDRs) + guarded dynamic state
  2. empty_permissive    Unconstrained policy (egress=*, admin=0.0.0.0/0, no authn, no dynamic state)
  3. stripped_allowlists Deny-all allowlists (empty egress, empty admin CIDRs, all-service authn, no dynamic state)
  4. static_only         Static IaC (stack.yaml + admin CIDRs) only; dynamic control-plane state disabled
  5. dynamic_only        Dynamic control-plane state only; static egress/CIDRs/authn stripped
  6. stale_25            Incomplete IaC: randomly drop 25% of declared stack.yaml egress edges (5 seeds)
  7. stale_50            Incomplete IaC: randomly drop 50% of declared stack.yaml egress edges (5 seeds)
  8. wrong_perm          Wrong/mismatched IaC: derangement of egress sets across services (exact 101 edges, 5 seeds) + stripped admin CIDRs
  9. relaxed_iac         Over-permissive IaC (egress=*, admin=0.0.0.0/0), dynamic state intact

Also evaluates the 7 locked unseen AI/MLOps products (42 runs) under true_full,
empty_permissive, static_only, and relaxed_iac, and computes exact one-sided 95%
Clopper-Pearson run-level FPR upper bounds alongside observed zero-FP counts.

Usage (on the test host):
  python3 tools/detection/policy_perturbation_audit.py \
      --repo . \
      --out /tmp/policy-perturbation-ablation.json
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

GRACE = 5.0

WIRE_8 = {
    "apache-apisix-batch-access-control",
    "dify-provider-credential-scope",
    "librechat-mcp-ssrf-egress",
    "librechat-mcp-stdio-authorization",
    "lobehub-crawler-egress",
    "n8n-graphql-credential-egress",
    "nextcloud-dav-comment-scope",
    "onyx-slack-token-authorization",
}

FROZEN_FILES = [
    "tools/detection/invmon/invariants.py",
    "tools/detection/invmon/wire.py",
    "tools/detection/invmon/policy.py",
    "tools/defect_lab/invariant_hook.py",
]


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def cp_ub_zero(n: int, alpha: float = 0.05) -> float:
    """Exact one-sided (1-alpha) Clopper-Pearson upper bound for 0/n events."""
    if n <= 0:
        return 1.0
    return 1.0 - (alpha ** (1.0 / n))


def make_monitor_cls(Monitor):
    class PerturbedMonitor(Monitor):
        def __init__(
            self,
            policy,
            *,
            disable_dynamic: bool = False,
            allow_all_egress: bool = False,
            disable_authn_seen: bool = False,
        ):
            super().__init__(policy)
            self.disable_dynamic = disable_dynamic
            self.allow_all_egress = allow_all_egress
            self.disable_authn_seen = disable_authn_seen

        def _learn(self, t, svc_dst):
            if self.disable_dynamic:
                return
            super()._learn(t, svc_dst)

        def _owner_learn(self, t, svc):
            if self.disable_dynamic:
                return
            super()._owner_learn(t, svc)

        def feed(self, t, names):
            n_before = len(self.alerts)
            if self.disable_dynamic:
                self.rejected_tokens = {}
            super().feed(t, names)
            if self.disable_dynamic:
                self.rejected_tokens = {}
                self.secrets.clear()
                self.registered.clear()
                self.objects.clear()
            if self.disable_authn_seen:
                self.authn_seen.clear()
            if self.allow_all_egress:
                self.alerts = self.alerts[:n_before] + [
                    a for a in self.alerts[n_before:] if a.invariant != "I3-declared-egress"
                ]

    return PerturbedMonitor


def build_policy_specs(Policy, base_pol):
    pols = {}
    pols["true_full"] = (
        copy.deepcopy(base_pol),
        dict(disable_dynamic=False, allow_all_egress=False, disable_authn_seen=False),
    )
    pols["empty_permissive"] = (
        Policy(
            egress={s: set() for s in base_pol.egress},
            admin_sources={s: ["0.0.0.0/0", "::/0"] for s in base_pol.egress},
            clients=set(base_pol.clients),
            aliases=dict(base_pol.aliases),
            authn_declared=set(),
        ),
        dict(disable_dynamic=True, allow_all_egress=True, disable_authn_seen=True),
    )
    pols["stripped_allowlists"] = (
        Policy(
            egress={s: set() for s in base_pol.egress},
            admin_sources={},
            clients=set(base_pol.clients),
            aliases=dict(base_pol.aliases),
            authn_declared=set(base_pol.egress.keys()),
        ),
        dict(disable_dynamic=True, allow_all_egress=False, disable_authn_seen=False),
    )
    pols["static_only"] = (
        copy.deepcopy(base_pol),
        dict(disable_dynamic=True, allow_all_egress=False, disable_authn_seen=True),
    )
    pols["dynamic_only"] = (
        Policy(
            egress={s: set() for s in base_pol.egress},
            admin_sources={},
            clients=set(base_pol.clients),
            aliases=dict(base_pol.aliases),
            authn_declared=set(),
        ),
        dict(disable_dynamic=False, allow_all_egress=False, disable_authn_seen=False),
    )
    pols["relaxed_iac"] = (
        Policy(
            egress=copy.deepcopy(base_pol.egress),
            admin_sources={s: ["0.0.0.0/0", "::/0"] for s in base_pol.egress},
            clients=set(base_pol.clients),
            aliases=dict(base_pol.aliases),
            authn_declared=set(base_pol.authn_declared),
        ),
        dict(disable_dynamic=False, allow_all_egress=True, disable_authn_seen=False),
    )

    all_edges = [
        (s, e)
        for s, es in sorted(base_pol.egress.items())
        for e in sorted(es, key=lambda x: (x[0], -1 if x[1] is None else x[1]))
    ]
    for drop_pct, tag in [(0.25, "stale_25"), (0.50, "stale_50")]:
        for seed in range(5):
            rng = random.Random(100 + seed)
            keep = set(rng.sample(range(len(all_edges)), int(round(len(all_edges) * (1 - drop_pct)))))
            eg = {s: set() for s in base_pol.egress}
            for idx in keep:
                s, e = all_edges[idx]
                eg[s].add(e)
            pols[f"{tag}_s{seed}"] = (
                Policy(
                    egress=eg,
                    admin_sources=copy.deepcopy(base_pol.admin_sources),
                    clients=set(base_pol.clients),
                    aliases=dict(base_pol.aliases),
                    authn_declared=set(base_pol.authn_declared),
                ),
                dict(disable_dynamic=False, allow_all_egress=False, disable_authn_seen=False),
            )

    svcs_with_edges = sorted([s for s, es in base_pol.egress.items() if es])
    for seed in range(5):
        rng = random.Random(200 + seed)
        perm = list(svcs_with_edges)
        while any(a == b for a, b in zip(svcs_with_edges, perm)):
            rng.shuffle(perm)
        eg = {s: set() for s in base_pol.egress}
        for s_orig, s_src in zip(svcs_with_edges, perm):
            eg[s_orig] = set(base_pol.egress[s_src])
        pols[f"wrong_perm_s{seed}"] = (
            Policy(
                egress=eg,
                admin_sources={},
                clients=set(base_pol.clients),
                aliases=dict(base_pol.aliases),
                authn_declared=set(base_pol.authn_declared),
            ),
            dict(disable_dynamic=False, allow_all_egress=False, disable_authn_seen=False),
        )
    return pols


# Worker globals initialized per process
_W_REPO: Path | None = None
_W_POL_SPECS = None
_W_POLICY_CLS = None
_W_MON_CLS = None
_W_READ_PCAP = None
_W_IP_NAMES = None


def _init_worker(repo_str: str):
    global _W_REPO, _W_POL_SPECS, _W_POLICY_CLS, _W_MON_CLS, _W_READ_PCAP, _W_IP_NAMES
    _W_REPO = Path(repo_str)
    sys.path.insert(0, str(_W_REPO / "tools" / "detection"))
    from invmon.invariants import Monitor, Policy
    from invmon.policy import build_policy
    from invmon.wire import ip_names, read_pcap

    _W_POLICY_CLS = Policy
    _W_MON_CLS = make_monitor_cls(Monitor)
    _W_READ_PCAP = read_pcap
    _W_IP_NAMES = ip_names
    _W_POL_SPECS = build_policy_specs(Policy, build_policy(_W_REPO))


def _eval_run(args):
    ds, rec = args
    ev = _W_REPO / ".runtime" / "defect-runs" / rec["instanceId"] / "evidence"
    mk = rec.get("markers") or {}
    t0 = _ts(mk["TRIGGER_START"]) if "TRIGGER_START" in mk else None
    t1 = _ts(mk["TRIGGER_END"]) if "TRIGGER_END" in mk else None
    pcaps = sorted(ev.glob("pretrigger-net-*.pcap")) + sorted(ev.glob("net-*.pcap"))
    txns = []
    for pc in pcaps:
        if pc.stat().st_size <= 24:
            continue
        tx = _W_READ_PCAP(pc)
        base = pc.name[len("pretrigger-") :] if pc.name.startswith("pretrigger-") else pc.name
        if base.startswith("net-lo-"):
            svc = base[len("net-lo-") : -len(".pcap")]
            names = {"127.0.0.1": svc, "::1": svc}
            for t in tx:
                t._lo = svc
            txns += [(t, names) for t in tx]
        else:
            names = _W_IP_NAMES(tx)
            txns += [(t, names) for t in tx]
    txns.sort(key=lambda p: p[0].t_req)
    n_tot = len(txns)
    n_pre = sum(1 for t, _ in txns if t0 is not None and t.t_req < t0)
    out = {}
    for pname, (pol_tpl, kw) in _W_POL_SPECS.items():
        pol = _W_POLICY_CLS(
            egress=pol_tpl.egress,
            admin_sources=pol_tpl.admin_sources,
            clients=set(pol_tpl.clients),
            aliases=pol_tpl.aliases,
            authn_declared=pol_tpl.authn_declared,
        )
        mon = _W_MON_CLS(pol, **kw)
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
        benign_a = sum(1 for a in mon.alerts if t0 is not None and a.t < t0)
        trig_a = sum(1 for a in mon.alerts if t0 is not None and t1 is not None and t0 <= a.t <= t1 + GRACE)
        out[pname] = (benign_a, trig_a)
    return (ds, rec["scenarioId"], rec["channel"], rec.get("round"), n_tot, n_pre, out)


def summarize_dataset(sub, ds_name: str, pname: str):
    by_sc = {}
    blk_runs = blk_fp = blk_alerts = ben_runs_fp = ben_alerts = 0
    for _, sc, ch, _rnd, _ntot, _npre, out in sub:
        ba, ta = out[pname]
        if ba > 0:
            ben_runs_fp += 1
            ben_alerts += ba
        if ds_name == "dataset-chaos":
            blk_runs += 1
            if ta > 0 or ba > 0:
                blk_fp += 1
                blk_alerts += ta + ba
        elif ch == "referenceFixed":
            blk_runs += 1
            if ta > 0:
                blk_fp += 1
                blk_alerts += ta
        elif ch == "current" and sc in WIRE_8:
            by_sc.setdefault(sc, []).append(ta > 0)
    thresh = 2 if ds_name in ("dataset-40", "dataset-40-v2", "dataset-chaos-ref") else 1
    detected = sorted(sc for sc, hs in by_sc.items() if sum(hs) >= thresh)
    strict_0fp = len(detected) if (blk_fp == 0 and ben_runs_fp == 0) else 0
    return {
        "raw_wire_detected": len(detected),
        "raw_wire_scenarios": detected,
        "strict_zero_fp_detected": strict_0fp,
        "neg_runs": blk_runs,
        "neg_fp_runs": blk_fp,
        "neg_fp_rate": round(blk_fp / blk_runs, 4) if blk_runs else 0.0,
        "neg_fp_alerts": blk_alerts,
        "benign_phase_fp_runs": ben_runs_fp,
        "benign_phase_fp_alerts": ben_alerts,
    }


def eval_heldout(repo: Path):
    sys.path.insert(0, str(repo / "tools" / "detection"))
    from invmon.invariants import Monitor, Policy
    from invmon.wire import ip_names, read_pcap

    PerturbedMonitor = make_monitor_cls(Monitor)
    prereg_path = repo / ".runtime" / "heldout-eval" / "preregistration.json"
    prereg = json.loads(prereg_path.read_text())
    locked = {x["scenario_id"] for x in prereg["scenarios"]}
    runs = sorted(
        p
        for p in (repo / ".runtime" / "heldout-eval" / "runs").glob("*/*")
        if (p / "meta.json").exists() and p.parent.name in locked
    )
    modes = {
        "true_full": dict(),
        "empty_permissive": dict(disable_dynamic=True, allow_all_egress=True, disable_authn_seen=True),
        "static_only": dict(disable_dynamic=True, allow_all_egress=False, disable_authn_seen=True),
        "relaxed_iac": dict(disable_dynamic=False, allow_all_egress=True, disable_authn_seen=False),
    }
    stats = {m: {"vuln_sc": {}, "fix_fp": 0, "fix_n": 0, "ben_fp": 0} for m in modes}
    for rd in runs:
        meta = json.loads((rd / "meta.json").read_text())
        sid = meta["scenario_id"]
        ch = meta["channel"]
        svc = meta["service_name"]
        mk = meta.get("markers") or {}
        t0 = _ts(mk["TRIGGER_START"]) if mk.get("TRIGGER_START") else None
        t1 = _ts(mk["TRIGGER_END"]) if mk.get("TRIGGER_END") else None
        txns = read_pcap(rd / "net-bridge.pcap")
        names = ip_names(txns)
        for m, kw in modes.items():
            pol = Policy(egress={svc: set()}, admin_sources={}, clients={"integration"}, aliases={}, authn_declared=set())
            mon = PerturbedMonitor(pol, **kw)
            for t in txns:
                mon.feed(t, names)
            ben_a = sum(1 for a in mon.alerts if t0 is not None and a.t < t0)
            trig_a = sum(1 for a in mon.alerts if t0 is not None and t1 is not None and t0 <= a.t <= t1 + GRACE)
            stats[m]["ben_fp"] += ben_a
            if ch == "fix":
                stats[m]["fix_n"] += 1
                if trig_a > 0:
                    stats[m]["fix_fp"] += 1
            else:
                stats[m]["vuln_sc"].setdefault(sid, []).append(trig_a > 0)
    out = {
        "n_candidates": len(prereg["scenarios"]) + len(prereg.get("rejected", [])),
        "n_locked": len(prereg["scenarios"]),
        "n_rejected_predetect": len(prereg.get("rejected", [])),
        "rejected_predetect": prereg.get("rejected", []),
        "default_policy_spec": {"egress": {"<svc>": []}, "admin_sources": {}, "authn_declared": []},
        "modes": {},
    }
    for m, st in stats.items():
        hits = sorted(s for s, hs in st["vuln_sc"].items() if sum(hs) >= 2)
        out["modes"][m] = {
            "detected_scenarios": len(hits),
            "total_scenarios": len(locked),
            "scenarios": hits,
            "fix_fp_runs": st["fix_fp"],
            "fix_total_runs": st["fix_n"],
            "benign_fp_alerts": st["ben_fp"],
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", default="")
    ap.add_argument("--workers", type=int, default=24)
    args = ap.parse_args()

    repo = Path(args.repo)
    t_start = time.time()

    hashes = {
        rel: hashlib.sha256((repo / rel).read_bytes()).hexdigest()
        for rel in FROZEN_FILES
        if (repo / rel).exists()
    }

    datasets = ["dataset-40", "dataset-40-v2", "dataset-40-phaseB-v2", "dataset-chaos", "dataset-chaos-ref"]
    jobs = []
    for ds in datasets:
        meta_path = repo / ".runtime" / ds / "metadata.jsonl"
        if not meta_path.exists():
            continue
        for line in meta_path.read_text().splitlines():
            r = json.loads(line)
            jobs.append((ds, {k: r.get(k) for k in ("instanceId", "scenarioId", "channel", "round", "markers")}))

    with ProcessPoolExecutor(args.workers, initializer=_init_worker, initargs=(str(repo),)) as ex:
        results = list(ex.map(_eval_run, jobs))

    single_modes = [
        "true_full",
        "empty_permissive",
        "stripped_allowlists",
        "static_only",
        "dynamic_only",
        "relaxed_iac",
    ]
    seeded_groups = ["stale_25", "stale_50", "wrong_perm"]

    ds_summary = {}
    for ds in datasets:
        sub = [r for r in results if r[0] == ds]
        if not sub:
            continue
        entry = {
            "n_runs": len(sub),
            "total_txns": sum(r[4] for r in sub),
            "pretrigger_txns": sum(r[5] for r in sub),
            "modes": {},
        }
        for pname in single_modes:
            entry["modes"][pname] = summarize_dataset(sub, ds, pname)
        for grp in seeded_groups:
            per_seed = [summarize_dataset(sub, ds, f"{grp}_s{s}") for s in range(5)]
            entry["modes"][grp] = {
                "n_seeds": 5,
                "raw_wire_detected_mean": round(sum(x["raw_wire_detected"] for x in per_seed) / 5, 2),
                "strict_zero_fp_detected_mean": round(sum(x["strict_zero_fp_detected"] for x in per_seed) / 5, 2),
                "neg_runs": per_seed[0]["neg_runs"],
                "neg_fp_runs_mean": round(sum(x["neg_fp_runs"] for x in per_seed) / 5, 2),
                "neg_fp_rate_mean": round(sum(x["neg_fp_rate"] for x in per_seed) / 5, 4),
                "neg_fp_rate_min": min(x["neg_fp_rate"] for x in per_seed),
                "neg_fp_rate_max": max(x["neg_fp_rate"] for x in per_seed),
                "neg_fp_alerts_mean": round(sum(x["neg_fp_alerts"] for x in per_seed) / 5, 1),
                "benign_phase_fp_runs_mean": round(sum(x["benign_phase_fp_runs"] for x in per_seed) / 5, 2),
                "benign_phase_fp_alerts_mean": round(sum(x["benign_phase_fp_alerts"] for x in per_seed) / 5, 1),
                "per_seed": per_seed,
            }
        ds_summary[ds] = entry

    heldout = eval_heldout(repo)

    clopper_pearson_95_ub = {
        "atrium_blocked_253": {"zero_of": 253, "ub_95": round(cp_ub_zero(253), 5)},
        "atrium_blocked_plus_fault_469": {"zero_of": 469, "ub_95": round(cp_ub_zero(469), 5)},
        "atrium_live_blocked_64": {"zero_of": 64, "ub_95": round(cp_ub_zero(64), 5)},
        "atrium_base_benign_txns_86019": {"zero_of": 86019, "ub_95": round(cp_ub_zero(86019), 7)},
        "atrium_live_benign_txns_116384": {"zero_of": 116384, "ub_95": round(cp_ub_zero(116384), 7)},
        "atrium_all_benign_txns_202403": {"zero_of": 202403, "ub_95": round(cp_ub_zero(202403), 7)},
        "heldout_blocked_21": {"zero_of": 21, "ub_95": round(cp_ub_zero(21), 5)},
        "heldout_benign_txns_255": {"zero_of": 255, "ub_95": round(cp_ub_zero(255), 5)},
    }

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.time() - t_start, 2),
        "frozen_file_sha256": hashes,
        "atrium_runs_evaluated": len(results),
        "datasets": ds_summary,
        "heldout_unseen_7": heldout,
        "clopper_pearson_95_ub": clopper_pearson_95_ub,
    }
    text = json.dumps(payload, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
