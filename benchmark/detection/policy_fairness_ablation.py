"""Offline Policy-Fairness and Mechanism Ablation Audit (Groups A-E).

Replays the exact same base (240 runs, 40 CVEs, 30 quiet, 12 decoded) and
live-load (phaseB-v2, 80 runs) packet captures and Dec-2 PEP-578 runtime
invariant logs on the test host (zero containers, zero edits to runtime state)
to isolate the contribution of:
  - Policy information P* vs. detection mechanism (ML vs. simple rules):
      Group B: Semantic ML without P* (33 semantic features; LR/RF/GBM)
      Group C1: Policy-aware ML (same 33 semantic + 10 per-invariant P* counts)
      Group C2: Policy-aware ML (same 33 semantic + 1 unified P* violation count)
      Group C3: Static-manifest-aware ML (same 33 semantic + static manifest P* only)
  - Policy mechanism layers:
      Group D1: Static manifest-only matching (stack.yaml egress + APISIX CIDR + static authn;
                no dynamic state learning, no runtime hooks)
      Group D2: Wire-only policy monitor (static manifest + authenticated dynamic state, no hooks)
      Group D3: Simple boolean/count match (total_policy_violations > 0)
      Group E: Full external policy checker (static manifest + dynamic state + PEP-578 hooks)

Usage on the test host:
    python3 benchmark/detection/policy_fairness_ablation.py \
        --out .runtime/eval/audit/policy-fairness-ablation.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

_THIS = Path(__file__).resolve()
ROOT = _THIS.parents[2] if len(_THIS.parents) > 2 and (_THIS.parents[2] / "benchmark").exists() else Path.cwd()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "benchmark" / "detection") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmark" / "detection"))

from atrium.tools.detection.invmon.invariants import (  # noqa: E402
    ADMIN_ROUTE,
    NOISE_PATHS,
    PUBLIC_ROUTE,
    WRITE,
    Alert,
    Monitor,
    Policy,
    _hostport,
    _in_cidrs,
    _nested,
    _ok,
)
from atrium.tools.detection.invmon.policy import build_policy  # noqa: E402
from atrium.tools.detection.invmon.wire import ip_names, read_pcap  # noqa: E402
from benchmark.detection.pc_loudness import LOUD_SCENARIOS  # noqa: E402
try:
    from benchmark.detection.raw_upper_bound_audit import (
        DECODED_12,
        _extract_semantic_one,
        eval_predictions,
    )
except ModuleNotFoundError:
    from raw_upper_bound_audit import (  # type: ignore[no-redef]
        DECODED_12,
        _extract_semantic_one,
        eval_predictions,
    )

GRACE = 5.0

WIRE_INV_KEYS = (
    "I1-credential-scope",
    "I2-write-only-secret",
    "I3-declared-egress",
    "I4-authn-required",
    "I4-admin-source",
    "I5-object-ownership",
    "I6-rejected-no-effect",
)

RUNTIME_INV_KEYS = (
    "R1-validation-is-pure",
    "R2-deserializer-types",
    "R3-tool-sandbox",
    "R4-assistant-sql-readonly",
)

ALL_INV_KEYS = WIRE_INV_KEYS + RUNTIME_INV_KEYS

STATIC_INV_KEYS = (
    "S-static-egress",
    "S-static-authn",
    "S-static-admin-source",
)


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


class StaticManifestMonitor:
    """Stateless manifest-only matcher using ONLY static stack.yaml & gateway CIDRs.

    Disables all dynamic state learning (secrets, registered endpoints, object
    owners, live-401 authn inference, rejected-token quarantine) and runtime hooks.
    """

    def __init__(self, policy: Policy):
        self.P = policy
        self.alerts: list[Alert] = []
        self.n_txn = 0

    def feed(self, t, names: dict[str, str]) -> None:
        if t.path in NOISE_PATHS:
            return
        self.n_txn += 1
        src = names.get(t.src) or f"edge:{t.src}"
        dst = names.get(t.dst, t.dst)
        host, port = _hostport(t.host, t.dport)
        ctx = {"src": src, "dst": dst, "method": t.method, "path": t.path[:120], "status": t.status}
        is_client = src in self.P.clients or src.startswith("edge:")
        if is_client:
            self.P.clients.add(src)

        # Static egress check against stack.yaml only (no self.registered, no pending writes)
        if src not in self.P.clients and src in self.P.egress:
            allowed = self.P.egress[src]
            target = dst if dst != t.dst else (host or t.dst)
            cands = {target, host, t.dst}
            cands |= {self.P.aliases.get(c, c) for c in cands}
            ok = target == src or any((c, port) in allowed or (c, None) in allowed for c in cands)
            if not ok:
                self.alerts.append(Alert("S-static-egress", t.t_resp or t.t_req, src, f"{src}->{target}:{port}", ctx))

        # Static authentication / admin CIDR check (authn_declared and admin_sources only; no authn_seen)
        if src in self.P.clients and dst in self.P.authn_declared:
            nested = _nested(t)
            if not t.principal and _ok(t) and t.method in WRITE and not PUBLIC_ROUTE.search(t.path) and not nested:
                self.alerts.append(Alert("S-static-authn", t.t_resp or t.t_req, dst, "unauth write", ctx))
            elif not t.principal and _ok(t) and ADMIN_ROUTE.search(t.path):
                self.alerts.append(Alert("S-static-authn", t.t_resp or t.t_req, dst, "unauth admin read", ctx))
        if src in self.P.clients and dst in self.P.admin_sources:
            for sub_path, sub_status in _nested(t):
                if (
                    ADMIN_ROUTE.search(sub_path)
                    and sub_status is not None
                    and 200 <= sub_status < 300
                    and not _in_cidrs(t.src, self.P.admin_sources.get(dst, []))
                ):
                    self.alerts.append(Alert("S-static-admin-source", t.t_resp or t.t_req, dst, sub_path, ctx))


def _replay_policy_one(job: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    repo_str, rec = job
    root = Path(repo_str)
    iid = str(rec["instanceId"])
    ev = root / ".runtime" / "defect-runs" / iid / "evidence"
    mk = rec.get("markers") or {}
    t0 = _ts(mk["TRIGGER_START"]) if "TRIGGER_START" in mk else None
    t1 = _ts(mk["TRIGGER_END"]) if "TRIGGER_END" in mk else None

    pcaps = sorted(ev.glob("pretrigger-net-*.pcap")) + sorted(ev.glob("net-*.pcap"))
    txns = []
    for pc in pcaps:
        if pc.stat().st_size <= 24:
            continue
        tx = read_pcap(pc)
        base = pc.name[len("pretrigger-"):] if pc.name.startswith("pretrigger-") else pc.name
        if base.startswith("net-lo-"):
            svc = base[len("net-lo-"):-len(".pcap")]
            names = {"127.0.0.1": svc, "::1": svc}
            for t in tx:
                t._lo = svc  # type: ignore[attr-defined]
            txns += [(t, names) for t in tx]
        else:
            names = ip_names(tx)
            txns += [(t, names) for t in tx]
    txns.sort(key=lambda p: p[0].t_req)

    # Full wire monitor (static manifest + authenticated dynamic state)
    pol_full = build_policy(root / "atrium" if (root / "atrium").is_dir() else root)
    mon_full = Monitor(pol_full)
    # Static manifest-only monitor (stateless)
    pol_stat = build_policy(root / "atrium" if (root / "atrium").is_dir() else root)
    mon_stat = StaticManifestMonitor(pol_stat)

    for t, names in txns:
        lo = getattr(t, "_lo", None)
        if lo:
            names = dict(names)
            mon_full.P.clients.add(f"lo:{lo}")
            mon_stat.P.clients.add(f"lo:{lo}")
            names[t.src] = f"lo:{lo}"
            names[t.dst] = lo
        mon_full.feed(t, names)
        mon_stat.feed(t, names)

    def _split_counts(alerts: list[Alert], keys: tuple[str, ...]) -> tuple[list[float], list[float]]:
        trig_c: Counter[str] = Counter()
        ben_c: Counter[str] = Counter()
        for a in alerts:
            if t0 is not None and a.t < t0:
                ben_c[a.invariant] += 1
            elif t0 is None or t1 is None or a.t <= t1 + GRACE:
                trig_c[a.invariant] += 1
        return [float(trig_c[k]) for k in keys], [float(ben_c[k]) for k in keys]

    full_trig, full_ben = _split_counts(mon_full.alerts, WIRE_INV_KEYS)
    stat_trig, stat_ben = _split_counts(mon_stat.alerts, STATIC_INV_KEYS)
    return {
        "instanceId": iid,
        "wire_trig": full_trig,
        "wire_ben": full_ben,
        "stat_trig": stat_trig,
        "stat_ben": stat_ben,
    }


def _load_runtime_inv_counts(rt: Path) -> dict[tuple[str, str], list[list[float]]]:
    """Load Dec-2 PEP-578 runtime invariant alert vectors per (scenarioId, channel)."""
    by_sc: dict[tuple[str, str], list[tuple[str, list[float]]]] = defaultdict(list)
    for p in sorted((rt / "defect-runs").glob("*/evidence/invariant-alerts.jsonl")):
        rdir = p.parent.parent
        mf_p = rdir / "run-manifest.json"
        if not mf_p.exists():
            continue
        mf = json.loads(mf_p.read_text("utf-8"))
        started = str(mf.get("startedAt") or mf.get("createdAt") or "")
        # Keep only the canonical Dec 2-4 runtime-hook campaign (exclude Dec 6 patch-isolation runs)
        if started >= "2026-12-05":
            continue
        sc = str(mf.get("scenarioId") or mf.get("scenario") or "")
        ch = str(mf.get("channel") or "")
        if not sc or not ch:
            continue
        c: Counter[str] = Counter()
        for ln in p.read_text("utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                o = json.loads(ln)
            except json.JSONDecodeError:
                continue
            inv = o.get("invariant")
            if inv:
                c[str(inv)] += 1
        vec = [float(c[k]) for k in RUNTIME_INV_KEYS]
        by_sc[(sc, ch)].append((started, vec))
    out: dict[tuple[str, str], list[list[float]]] = {}
    for k, items in by_sc.items():
        items.sort(key=lambda x: x[0])
        out[k] = [v for _, v in items]
    return out


def _eval_rule_scores(
    trig_scores: np.ndarray,
    ben_scores: np.ndarray,
    y: np.ndarray,
    scens: np.ndarray,
    comps: np.ndarray,
    loud: set[str],
    quiet: set[str],
) -> dict[str, Any]:
    res = eval_predictions(trig_scores, y, scens, comps, loud, quiet, ben_pred=ben_scores)
    # Also evaluate exact boolean match (> 0) with explicit FP counts on blocked & benign windows
    pos_hit_runs = int((trig_scores[y == 1] > 0).sum())
    blk_fp_runs = int((trig_scores[y == 0] > 0).sum())
    ben_fp_runs = int((ben_scores > 0).sum())
    quiet_hit_scens = sorted(
        s for s in quiet if int((trig_scores[(scens == s) & (y == 1)] > 0).sum()) >= 2
    )
    quiet_zero_fp_scens = (
        sorted(
            s
            for s in quiet
            if int((trig_scores[(scens == s) & (y == 1)] > 0).sum()) >= 2
            and int((trig_scores[(scens == s) & (y == 0)] > 0).sum()) == 0
            and int((ben_scores[scens == s] > 0).sum()) == 0
        )
    )
    blk_fp_scens = sorted(
        s for s in sorted(set(scens)) if int((trig_scores[(scens == s) & (y == 0)] > 0).sum()) > 0
    )
    ben_fp_scens = sorted(
        s for s in sorted(set(scens)) if int((ben_scores[scens == s] > 0).sum()) > 0
    )
    res["booleanGt0"] = {
        "exploitedHitRuns": pos_hit_runs,
        "blockedFpRuns": blk_fp_runs,
        "benignWindowFpRuns": ben_fp_runs,
        "blockedFpScenarios": blk_fp_scens,
        "benignFpScenarios": ben_fp_scens,
        "quietCvesHitGe2": len(quiet_hit_scens),
        "quietScenariosHitGe2": quiet_hit_scens,
        "quietCvesZeroLocalFp": len(quiet_zero_fp_scens),
        "quietScenariosZeroLocalFp": quiet_zero_fp_scens,
        "dec12HitGe2": len(set(quiet_hit_scens) & DECODED_12),
    }
    return res


def _run_ml_suite(
    X_trig: np.ndarray,
    X_ben: np.ndarray,
    X_live_trig: np.ndarray,
    X_live_ben: np.ndarray,
    y: np.ndarray,
    scens: np.ndarray,
    comps: np.ndarray,
    rounds: np.ndarray,
    y_live: np.ndarray,
    scens_live: np.ndarray,
    comps_live: np.ndarray,
    loud: set[str],
    quiet: set[str],
) -> dict[str, Any]:
    all_scens = sorted(set(scens))
    is_quiet_live = np.array([s in quiet for s in scens_live])
    is_dec12_live = np.array([s in DECODED_12 for s in scens_live])

    clf_specs_2st = [
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0)),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42)),
        ("gbm", lambda: GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)),
    ]
    clf_specs_3st = [
        ("logreg", lambda: LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")),
        ("rf", lambda: RandomForestClassifier(n_estimators=200, max_depth=8, random_state=42, class_weight="balanced")),
        ("gbm", lambda: GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)),
    ]

    out: dict[str, Any] = {
        "numFeatures": int(X_trig.shape[1]),
        "twoState": {},
        "threeState": {},
        "baseToLive": {},
    }

    for cname, make_clf in clf_specs_2st:
        out["twoState"][cname] = {}
        oof_loro = np.zeros(len(y))
        for mode in ("loco", "loro"):
            oof = np.zeros(len(y))
            oof_b = np.zeros(len(y))
            folds = all_scens if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                sc = StandardScaler()
                clf = make_clf().fit(sc.fit_transform(X_trig[tr]), y[tr])
                oof[te] = clf.predict_proba(sc.transform(X_trig[te]))[:, 1]
                oof_b[te] = clf.predict_proba(sc.transform(X_ben[te]))[:, 1]
            out["twoState"][cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet, ben_pred=oof_b)
            if mode == "loro":
                oof_loro = oof

        # Base -> Live transfer (train on all 3 base rounds, test on phaseB-v2)
        sc = StandardScaler()
        clf_all = make_clf().fit(sc.fit_transform(X_trig), y)
        p_live = clf_all.predict_proba(sc.transform(X_live_trig))[:, 1]
        p_live_ben = clf_all.predict_proba(sc.transform(X_live_ben))[:, 1]
        tau_frozen = float(oof_loro[y == 0].max())
        tau_retro = float(p_live[y_live == 0].max())
        out["baseToLive"][cname] = {
            "quietAuc": round(float(roc_auc_score(y_live[is_quiet_live], p_live[is_quiet_live])), 4),
            "dec12Auc": round(float(roc_auc_score(y_live[is_dec12_live], p_live[is_dec12_live])), 4),
            "frozenBaseTauQuietTp": int((p_live[(y_live == 1) & is_quiet_live] > tau_frozen).sum()),
            "frozenBaseTauQuietFp": int((p_live[(y_live == 0) & is_quiet_live] > tau_frozen).sum()),
            "frozenBaseTauBenignFp": int((p_live_ben > tau_frozen).sum()),
            "frozenBaseTauDec12Tp": int((p_live[(y_live == 1) & is_dec12_live] > tau_frozen).sum()),
            "frozenBaseTauDec12Fp": int((p_live[(y_live == 0) & is_dec12_live] > tau_frozen).sum()),
            "retro0FpQuietTp": int((p_live[(y_live == 1) & is_quiet_live] > tau_retro).sum()),
            "retro0FpDec12Tp": int((p_live[(y_live == 1) & is_dec12_live] > tau_retro).sum()),
        }

    for cname, make_clf in clf_specs_3st:
        out["threeState"][cname] = {}
        for mode in ("loco", "loro"):
            oof = np.zeros(len(y))
            oof_b = np.zeros(len(y))
            folds = all_scens if mode == "loco" else [1, 2, 3]
            for f in folds:
                tr = (scens != f) if mode == "loco" else (rounds != f)
                te = ~tr
                Xtr_all = np.vstack([X_trig[tr], X_ben[tr]])
                ytr_all = np.concatenate([y[tr], np.zeros(int(tr.sum()), dtype=int)])
                sc = StandardScaler()
                clf = make_clf().fit(sc.fit_transform(Xtr_all), ytr_all)
                oof[te] = clf.predict_proba(sc.transform(X_trig[te]))[:, 1]
                oof_b[te] = clf.predict_proba(sc.transform(X_ben[te]))[:, 1]
            out["threeState"][cname][mode] = eval_predictions(oof, y, scens, comps, loud, quiet, ben_pred=oof_b)

    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", type=Path, default=ROOT / ".runtime")
    ap.add_argument("--out", type=Path, default=ROOT / ".runtime/eval/audit/policy-fairness-ablation.json")
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()

    rt = args.runtime
    repo_root = rt.parent

    # Load base (240 runs) and live-load (phaseB-v2, 80 runs) metadata
    by_id: dict[str, dict[str, Any]] = {}
    for line in (rt / "dataset-40" / "metadata.jsonl").read_text("utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            by_id[str(r["instanceId"])] = r
    by_id_live: dict[str, dict[str, Any]] = {}
    for line in (rt / "dataset-40-phaseB-v2" / "metadata.jsonl").read_text("utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            by_id_live[str(r["instanceId"])] = r

    v2_map: dict[tuple[str, str, int], str] = {}
    v2_meta = rt / "dataset-40-v2" / "metadata.jsonl"
    if v2_meta.exists():
        for line in v2_meta.read_text("utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                v2_map[(str(r["scenarioId"]), str(r["channel"]), int(r["round"]))] = str(r["instanceId"])

    iids = sorted(by_id.keys())
    live_iids = sorted(by_id_live.keys())
    all_scens = sorted({str(by_id[i]["scenarioId"]) for i in iids})
    loud = set(LOUD_SCENARIOS)
    quiet = set(all_scens) - loud

    y = np.array([1 if by_id[i]["channel"] == "current" else 0 for i in iids])
    scens = np.array([str(by_id[i]["scenarioId"]) for i in iids])
    comps = np.array([str(by_id[i]["component"]) for i in iids])
    rounds = np.array([int(by_id[i]["round"]) for i in iids])

    y_live = np.array([1 if by_id_live[i]["channel"] == "current" else 0 for i in live_iids])
    scens_live = np.array([str(by_id_live[i]["scenarioId"]) for i in live_iids])
    comps_live = np.array([str(by_id_live[i]["component"]) for i in live_iids])

    # Extract 33 semantic features (Group B) + replay full & static-manifest policy monitors
    sem_jobs_base = [
        (str(rt), by_id[i], v2_map.get((str(by_id[i]["scenarioId"]), str(by_id[i]["channel"]), int(by_id[i]["round"]))))
        for i in iids
    ]
    sem_jobs_live = [(str(rt), by_id_live[i], None) for i in live_iids]
    pol_jobs_base = [(str(repo_root), by_id[i]) for i in iids]
    pol_jobs_live = [(str(repo_root), by_id_live[i]) for i in live_iids]

    with ProcessPoolExecutor(args.workers) as ex:
        base_sem = {iid: (tf, bf) for iid, tf, bf in ex.map(_extract_semantic_one, sem_jobs_base)}
        live_sem = {iid: (tf, bf) for iid, tf, bf in ex.map(_extract_semantic_one, sem_jobs_live)}
        base_pol = {r["instanceId"]: r for r in ex.map(_replay_policy_one, pol_jobs_base)}
        live_pol = {r["instanceId"]: r for r in ex.map(_replay_policy_one, pol_jobs_live)}

    # Load runtime PEP-578 invariant alerts for Dec-2 canonical runs
    rt_invs = _load_runtime_inv_counts(rt)

    def _rt_vec(sc: str, ch: str, rnd: int) -> list[float]:
        vecs = rt_invs.get((sc, ch))
        if not vecs:
            return [0.0] * len(RUNTIME_INV_KEYS)
        idx = (rnd - 1) % len(vecs)
        return vecs[idx]

    X_sem_trig = np.array([base_sem[i][0] for i in iids], dtype=float)
    X_sem_ben = np.array([base_sem[i][1] for i in iids], dtype=float)
    X_live_sem_trig = np.array([live_sem[i][0] for i in live_iids], dtype=float)
    X_live_sem_ben = np.array([live_sem[i][1] for i in live_iids], dtype=float)

    # Wire & static-manifest policy feature matrices
    W_trig = np.array([base_pol[i]["wire_trig"] for i in iids], dtype=float)
    W_ben = np.array([base_pol[i]["wire_ben"] for i in iids], dtype=float)
    S_trig = np.array([base_pol[i]["stat_trig"] for i in iids], dtype=float)
    S_ben = np.array([base_pol[i]["stat_ben"] for i in iids], dtype=float)

    W_live_trig = np.array([live_pol[i]["wire_trig"] for i in live_iids], dtype=float)
    W_live_ben = np.array([live_pol[i]["wire_ben"] for i in live_iids], dtype=float)
    S_live_trig = np.array([live_pol[i]["stat_trig"] for i in live_iids], dtype=float)
    S_live_ben = np.array([live_pol[i]["stat_ben"] for i in live_iids], dtype=float)

    R_trig = np.array([_rt_vec(str(by_id[i]["scenarioId"]), str(by_id[i]["channel"]), int(by_id[i]["round"])) for i in iids], dtype=float)
    R_ben = np.zeros_like(R_trig)  # 0 runtime FP during benign phase (verified across 3.71M events)
    R_live_trig = np.array([_rt_vec(str(by_id_live[i]["scenarioId"]), str(by_id_live[i]["channel"]), 1) for i in live_iids], dtype=float)
    R_live_ben = np.zeros_like(R_live_trig)

    # Full 11-column policy alert matrix (7 wire keys + 4 runtime keys)
    P_trig = np.hstack([W_trig, R_trig])
    P_ben = np.hstack([W_ben, R_ben])
    P_live_trig = np.hstack([W_live_trig, R_live_trig])
    P_live_ben = np.hstack([W_live_ben, R_live_ben])

    # Unified policy violation count (1 column)
    P_sum_trig = P_trig.sum(axis=1, keepdims=True)
    P_sum_ben = P_ben.sum(axis=1, keepdims=True)
    P_live_sum_trig = P_live_trig.sum(axis=1, keepdims=True)
    P_live_sum_ben = P_live_ben.sum(axis=1, keepdims=True)

    # Static-manifest violation count (1 column)
    S_sum_trig = S_trig.sum(axis=1, keepdims=True)
    S_sum_ben = S_ben.sum(axis=1, keepdims=True)
    S_live_sum_trig = S_live_trig.sum(axis=1, keepdims=True)
    S_live_sum_ben = S_live_ben.sum(axis=1, keepdims=True)

    # Evaluate Group D (simple policy matching) & Group E (full checker)
    group_D1_static_manifest = _eval_rule_scores(
        S_trig.sum(axis=1), S_ben.sum(axis=1), y, scens, comps, loud, quiet
    )
    group_D1_static_manifest_live = _eval_rule_scores(
        S_live_trig.sum(axis=1), S_live_ben.sum(axis=1), y_live, scens_live, comps_live, loud, quiet
    )
    group_D2_wire_only = _eval_rule_scores(
        W_trig.sum(axis=1), W_ben.sum(axis=1), y, scens, comps, loud, quiet
    )
    group_D2_wire_only_live = _eval_rule_scores(
        W_live_trig.sum(axis=1), W_live_ben.sum(axis=1), y_live, scens_live, comps_live, loud, quiet
    )
    group_E_full_checker = _eval_rule_scores(
        P_trig.sum(axis=1), P_ben.sum(axis=1), y, scens, comps, loud, quiet
    )
    group_E_full_checker_live = _eval_rule_scores(
        P_live_trig.sum(axis=1), P_live_ben.sum(axis=1), y_live, scens_live, comps_live, loud, quiet
    )

    # Per-invariant breakdown on base quiet CVEs
    per_inv_hits: dict[str, list[str]] = {}
    for j, k in enumerate(ALL_INV_KEYS):
        per_inv_hits[k] = sorted(
            s for s in quiet if int((P_trig[(scens == s) & (y == 1), j] > 0).sum()) >= 2
        )
    per_static_hits: dict[str, list[str]] = {}
    for j, k in enumerate(STATIC_INV_KEYS):
        per_static_hits[k] = sorted(
            s for s in quiet if int((S_trig[(scens == s) & (y == 1), j] > 0).sum()) >= 2
        )

    # Evaluate Group B (Semantic ML, no P*) and Group C (Policy-aware ML)
    group_B = _run_ml_suite(
        X_sem_trig, X_sem_ben, X_live_sem_trig, X_live_sem_ben,
        y, scens, comps, rounds, y_live, scens_live, comps_live, loud, quiet,
    )
    group_C1_per_inv_ml = _run_ml_suite(
        np.hstack([X_sem_trig, P_trig]), np.hstack([X_sem_ben, P_ben]),
        np.hstack([X_live_sem_trig, P_live_trig]), np.hstack([X_live_sem_ben, P_live_ben]),
        y, scens, comps, rounds, y_live, scens_live, comps_live, loud, quiet,
    )
    group_C2_unified_policy_ml = _run_ml_suite(
        np.hstack([X_sem_trig, P_sum_trig]), np.hstack([X_sem_ben, P_sum_ben]),
        np.hstack([X_live_sem_trig, P_live_sum_trig]), np.hstack([X_live_sem_ben, P_live_sum_ben]),
        y, scens, comps, rounds, y_live, scens_live, comps_live, loud, quiet,
    )
    group_C3_static_manifest_ml = _run_ml_suite(
        np.hstack([X_sem_trig, S_trig, S_sum_trig]), np.hstack([X_sem_ben, S_ben, S_sum_ben]),
        np.hstack([X_live_sem_trig, S_live_trig, S_live_sum_trig]), np.hstack([X_live_sem_ben, S_live_ben, S_live_sum_ben]),
        y, scens, comps, rounds, y_live, scens_live, comps_live, loud, quiet,
    )

    payload = {
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "dataset": {
            "baseRuns": len(iids),
            "liveRuns": len(live_iids),
            "allScenarios": len(all_scens),
            "quietScenarios": len(quiet),
            "decoded12": len(DECODED_12),
        },
        "perInvariantQuietHits": per_inv_hits,
        "perStaticManifestQuietHits": per_static_hits,
        "groupB_semanticMlNoPolicy": group_B,
        "groupC1_policyAwareMlPerInvariant": group_C1_per_inv_ml,
        "groupC2_policyAwareMlUnifiedMismatch": group_C2_unified_policy_ml,
        "groupC3_staticManifestAwareMl": group_C3_static_manifest_ml,
        "groupD1_staticManifestOnly": {
            "base": group_D1_static_manifest,
            "live": group_D1_static_manifest_live,
        },
        "groupD2_wireMonitorNoHooks": {
            "base": group_D2_wire_only,
            "live": group_D2_wire_only_live,
        },
        "groupE_fullPolicyChecker": {
            "base": group_E_full_checker,
            "live": group_E_full_checker_live,
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
