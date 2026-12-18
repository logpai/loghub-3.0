"""Replay the mirrored packet stream of every recorded run through the monitor.

For each run, transactions are fed in arrival order; every alert is stamped
with its phase relative to the run markers:
  benign   before TRIGGER_START (stack provisioning, health, live load)
  trigger  within [TRIGGER_START, TRIGGER_END + 5 s]
  after    later
Usage: python3 -m invmon.replay <repo> <out.jsonl> <dataset> [<dataset> ...] [--workers N]
"""
from __future__ import annotations

import argparse
import json
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from .invariants import Monitor
from .policy import build_policy
from .wire import ip_names, read_pcap

GRACE = 5.0


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def run_one(repo: str, ds: str, rec: dict) -> dict:
    root = Path(repo)
    ev = root / ".runtime" / "defect-runs" / rec["instanceId"] / "evidence"
    mk = rec.get("markers") or {}
    t0 = _ts(mk["TRIGGER_START"]) if "TRIGGER_START" in mk else None
    t1 = _ts(mk["TRIGGER_END"]) if "TRIGGER_END" in mk else None
    rs = _ts(mk["RUN_START"]) if "RUN_START" in mk else None
    policy = build_policy(root)
    mon = Monitor(policy)
    start = time.perf_counter()
    txns = []
    pbytes = 0
    pre_txn = 0
    pre_times: list[float] = []
    pcaps = sorted(ev.glob("pretrigger-net-*.pcap")) + sorted(ev.glob("net-*.pcap"))
    for pc in pcaps:
        pbytes += pc.stat().st_size
        if pc.stat().st_size <= 24:
            continue
        tx = read_pcap(pc)
        base = pc.name[len("pretrigger-"):] if pc.name.startswith("pretrigger-") else pc.name
        if pc.name.startswith("pretrigger-"):
            pre_txn += len(tx)
            pre_times += [t.t_req for t in tx]
        if base.startswith("net-lo-"):
            svc = base[len("net-lo-"):-len(".pcap")]
            names = {"127.0.0.1": svc, "::1": svc}
            for t in tx:
                t._lo = svc  # type: ignore[attr-defined]
            txns += [(t, names) for t in tx]
        else:
            names = ip_names(tx)
            txns += [(t, names) for t in tx]
    parse_s = time.perf_counter() - start
    txns.sort(key=lambda p: p[0].t_req)
    t_eval = time.perf_counter()
    for t, names in txns:
        lo = getattr(t, "_lo", None)
        if lo:
            # loopback of a single container: requests come from inside that container
            names = dict(names)
            mon.P.clients.add(f"lo:{lo}")
            names[t.src] = f"lo:{lo}"
            names[t.dst] = lo
        mon.feed(t, names)
    eval_s = time.perf_counter() - t_eval
    alerts = []
    for a in mon.alerts:
        if t0 is not None and a.t < t0:
            phase = "benign"
        elif t0 is not None and t1 is not None and a.t <= t1 + GRACE:
            phase = "trigger"
        else:
            phase = "after"
        alerts.append({"inv": a.invariant, "t": a.t, "phase": phase, "svc": a.service, "detail": a.detail[:160],
                       "ctx": a.context, "lat_from_trigger": (a.t - t0) if t0 else None})
    return {"dataset": ds, "instanceId": rec["instanceId"], "scenarioId": rec["scenarioId"], "channel": rec["channel"],
            "round": rec.get("round"), "component": rec.get("component"), "n_txn": mon.n_txn, "pcap_bytes": pbytes,
            "parse_s": round(parse_s, 3), "eval_s": round(eval_s, 4),
            "benign_window_s": (t0 - rs) if (t0 and rs) else None,
            "pretrigger_pcaps": sum(1 for p in pcaps if p.name.startswith("pretrigger-")),
            "pretrigger_txn": pre_txn,
            "pretrigger_span_s": (max(pre_times) - min(pre_times)) if len(pre_times) > 1 else 0.0,
            "n_txn_pre_eval": sum(1 for t, _ in txns if t0 is not None and t.t_req < t0),
            "alerts": alerts}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("out")
    ap.add_argument("datasets", nargs="+")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    root = Path(a.repo)
    jobs = []
    only = set(filter(None, a.only.split(",")))
    for ds in a.datasets:
        for line in (root / ".runtime" / ds / "metadata.jsonl").read_text().splitlines():
            r = json.loads(line)
            if only and r["scenarioId"] not in only:
                continue
            jobs.append((ds, {k: r.get(k) for k in ("instanceId", "scenarioId", "channel", "round", "component", "markers")}))
    n = 0
    with ProcessPoolExecutor(a.workers) as ex, open(a.out, "w") as fh:
        futs = [ex.submit(run_one, a.repo, ds, r) for ds, r in jobs]
        for f in as_completed(futs):
            try:
                res = f.result()
            except Exception as exc:  # report and continue
                res = {"error": repr(exc)}
            fh.write(json.dumps(res) + "\n")
            n += 1
            if n % 25 == 0:
                print(f"{n}/{len(jobs)}", flush=True)
    print("done", n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
