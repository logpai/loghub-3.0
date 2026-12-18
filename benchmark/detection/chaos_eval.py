"""Chaos positive-control evaluation (injected-fault track, auxiliary result).

Evaluates the *same* detectors and RCA methods on two corpora collected with an
identical configuration (60 s warm-up before the trigger, the same 1 Hz benign
workload against the target service):

- the **chaos corpus**: every (scenario, condition) has one FAULT run (standard
  container-level fault injected into the target service on the reference-fixed
  channel) and one paired SHAM run (identical shape, nothing injected). The
  packer encodes the evaluation role in ``channel``: ``current`` = FAULT
  (positive), ``referenceFixed`` = SHAM (negative); ``trueChannel`` is
  ``referenceFixed`` for both;
- the **matched-collection reference corpus**: real security defects of the
  same scenarios, vulnerable/fixed compares (``current`` = vulnerable positive,
  ``referenceFixed`` = fixed negative).

Every 0-FP threshold comes from the negatives of the same corpus and view.

Answers the pre-registered questions (.runtime/eval/chaos-control/PREREGISTRATION.md):

- C1 detection positive control: Hit@0-FP of the constructive fusion
  ``fused_v2`` (and every member method) per fault condition and pooled over the
  five base conditions, contrasted with the same methods on the reference
  corpus (scenario-clustered CIs + exact paired sign-flip test);
- C2 RCA positive control: AC@1 / sham bias / lift per condition
  (``cluster_stats.evaluate_rca_clustered``), contrasted with the reference;
- C3 dose-response over cpu and delay intensity levels;
- C4 window-length confound: standard vs. duration-matched windows;
- C5 evidence time profile (onset / persistence), metrics and workload reported
  separately, warm-segment baselines only.

``fused_v2`` normalization rule (per corpus and view). For each member method
m, t_m = max score over the negatives that have an m score. A window's
normalized score is score / t_m when t_m > 0; when t_m <= 0 it is 0 for
score <= t_m and 1 + (score - t_m) / s_m otherwise, where s_m is the smallest
positive excess (score - t_m) of that member in the corpus (so it is always
well defined and every member hit maps strictly above 1). ``fused_v2`` = max
over members of the normalized score (a missing member counts as 0). With the
0-FP threshold taken as the max fused score over the negatives, a positive is a
hit iff at least one member exceeds its own 0-FP threshold: ``fused_v2`` is the
constructive OR of the members' zero-false-positive detectors, and its
continuous value serves AUC / PR-AUC.

Outputs ``chaos-control.json`` + ``chaos-control.md`` and optionally the figure
``fig_chaos_control.{pdf,png}``.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from itertools import product
from pathlib import Path
from typing import Any
import argparse
import json
import random
import re
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.cluster_stats import evaluate_rca_clustered  # noqa: E402
from benchmark.detection.d4_rca import resolve_target  # noqa: E402
from benchmark.detection.derive_metrics import _auc, average_precision, threshold_at_fpr  # noqa: E402
from benchmark.detection.eval_hardening import _read_jsonl  # noqa: E402

# (index, condition, fault, level) — the packer's condition index map.
CONDITIONS: tuple[tuple[int, str, str, str], ...] = (
    (1, "cpu-base", "cpu", "base"),
    (2, "mem-base", "mem", "base"),
    (3, "delay-base", "delay", "base"),
    (4, "pause-base", "pause", "base"),
    (5, "restart-base", "restart", "base"),
    (6, "cpu-low", "cpu", "low"),
    (7, "cpu-high", "cpu", "high"),
    (8, "delay-low", "delay", "low"),
    (9, "delay-high", "delay", "high"),
)
COND_NAME: dict[int, str] = {idx: name for idx, name, _f, _l in CONDITIONS}
BASE_CONDITIONS: frozenset[int] = frozenset({1, 2, 3, 4, 5})
DOSE_LADDERS: dict[str, tuple[int, int, int]] = {"cpu": (6, 1, 7), "delay": (8, 3, 9)}

FUSED = "fused_v2"
FUSION_MEMBERS: tuple[str, ...] = ("d5_L", "d5_M", "d5_P", "m_robust", "p_latency", "p_stall")
# Pre-registration Addendum A: per-service calibrated m_robust and the fusion that uses it.
PERCAL = "m_percal"
FUSED_V3 = "fused_v3"
FUSION_MEMBERS_V3: tuple[str, ...] = ("d5_L", "d5_M", "d5_P", PERCAL, "p_latency", "p_stall")
DETECT_SPECS: tuple[tuple[str, str], ...] = (
    ("chaos-d2-stat", "d2a"),
    ("chaos-d2-stat", "d2b"),
    ("chaos-d2-stat", "d2d_intra_mem"),
    ("chaos-d2-stat", "floor"),
    ("chaos-d5-ablation", "d5_L"),
    ("chaos-d5-ablation", "d5_M"),
    ("chaos-d5-ablation", "d5_P"),
    ("chaos-d5-ablation", "d5_LMP"),
    ("chaos-warm-detect", "m_robust"),
    ("chaos-warm-detect", "p_latency"),
    ("chaos-warm-detect", "p_stall"),
    ("chaos-sec-owasp-crs-official", "crs4_pl1_inbound"),
    ("chaos-sec-owasp-crs-official", "crs4_pl2_total"),
)
RCA_SPECS: tuple[tuple[str, str], ...] = (
    ("chaos-d4-rca", "d4_errkey"),
    ("chaos-d4-rca", "d4_vol"),
    ("chaos-d4-rca", "d4_novel"),
    ("chaos-d4-rca", "d4_graph"),
    ("chaos-rcaval", "baro"),
    ("chaos-rcaval", "mmbaro"),
    ("chaos-chronos-rca", "t4_chronos"),
    ("chaos-mabc-noint-rca", "t4_mabc"),
)
CHAOS_D4 = "chaos-d4-rca"
FIG_DETECT_METHODS: tuple[str, ...] = (FUSED_V3, FUSED, "d5_LMP", "d2d_intra_mem", "crs4_pl1_inbound")
FIG_RCA_METHODS: tuple[str, ...] = ("baro", "t4_chronos", "d4_graph", "t4_mabc")
METHOD_LABEL: dict[str, str] = {
    FUSED_V3: "fused_v3 (per-service calibrated)",
    FUSED: "fused_v2 (L,M,P + warm-baseline)",
    "d5_LMP": "D5 {L,M,P}",
    "d5_M": "D5 {M}",
    "d2d_intra_mem": "D2d intra-win mem",
    "crs4_pl1_inbound": "OWASP CRS v4.31 PL1",
    "baro": "BARO",
    "t4_chronos": "Chronos",
    "d4_graph": "d4_graph (MicroRCA)",
    "t4_mabc": "mABC (no-think + no-int)",
}

CPU_STD_FLOOR = 1.0  # CPU percentage points
MEM_STD_FLOOR_MIB = 8.0
LATENCY_FLOOR_MS = 200.0
BOOTSTRAP_ROUNDS = 2000
MAX_EXACT_PERM_SCENARIOS = 20


def ref_exp_id(chaos_exp_id: str) -> str:
    """Chaos experiment id -> matched-collection reference experiment id."""
    return "ref-" + chaos_exp_id.removeprefix("chaos-")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def _pp(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:+.1f}pp"


def _num(v: float | None, fmt: str = ".3f") -> str:
    return "n/a" if v is None else format(v, fmt)


def _ci_s(ci: list[float] | None) -> str:
    return f" [{_pct(ci[0])}, {_pct(ci[1])}]" if ci else ""


def _numeric_score(row: dict[str, Any], method: str) -> float | None:
    value = (row.get("scores") or {}).get(method)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _chaos(row: dict[str, Any]) -> dict[str, Any]:
    value = row.get("chaos")
    return value if isinstance(value, dict) else {}


def _cond_index(row: dict[str, Any]) -> int:
    ch = _chaos(row)
    raw = ch.get("conditionIndex", row.get("round"))
    if raw is None:
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


# ------------------------------------------------------------------ corpus


def load_chaos_corpus(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read a chaos metadata view; drop FAULT rows whose fault was not applied."""
    rows = _read_jsonl(path)
    kept: list[dict[str, Any]] = []
    per_cond: dict[str, dict[str, int]] = {
        name: {"faultRuns": 0, "faultApplied": 0, "faultExcluded": 0, "shamRuns": 0}
        for _i, name, _f, _l in CONDITIONS
    }
    for row in rows:
        name = COND_NAME.get(_cond_index(row), f"cond-{_cond_index(row)}")
        stats = per_cond.setdefault(
            name, {"faultRuns": 0, "faultApplied": 0, "faultExcluded": 0, "shamRuns": 0}
        )
        if row.get("channel") == "current":
            stats["faultRuns"] += 1
            if bool(_chaos(row).get("applied")):
                stats["faultApplied"] += 1
                kept.append(row)
            else:
                stats["faultExcluded"] += 1
        elif row.get("channel") == "referenceFixed":
            stats["shamRuns"] += 1
            kept.append(row)
    audit = {
        "rows": len(rows),
        "kept": len(kept),
        "scenarios": sorted({str(r.get("scenarioId")) for r in rows}),
        "perCondition": per_cond,
        "excludedFaultRuns": sum(s["faultExcluded"] for s in per_cond.values()),
    }
    return kept, audit


def load_reference_corpus(
    path: Path, scenario_set: set[str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Matched-collection real-defect corpus restricted to the chaos scenarios."""
    rows = [r for r in _read_jsonl(path) if str(r.get("scenarioId")) in scenario_set]
    rows = [r for r in rows if r.get("channel") in ("current", "referenceFixed")]
    audit = {
        "rows": len(rows),
        "vulnerable": sum(1 for r in rows if r.get("channel") == "current"),
        "fixed": sum(1 for r in rows if r.get("channel") == "referenceFixed"),
        "scenarios": sorted({str(r.get("scenarioId")) for r in rows}),
        "rounds": sorted({int(r.get("round") or 0) for r in rows}),
    }
    return rows, audit


def _scores_by_iid(path: Path) -> dict[str, dict[str, Any]]:
    return {str(r.get("instanceId")): r for r in _read_jsonl(path) if r.get("instanceId")}


# ------------------------------------------------------------------ fusion


def fuse_scores(
    meta_rows: list[dict[str, Any]],
    member_scores: dict[str, dict[str, dict[str, Any]]],
    members: tuple[str, ...] = FUSION_MEMBERS,
    name: str = FUSED,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Constructive ``fused_v2`` per window (see module docstring for the rule).

    ``member_scores`` maps method -> instanceId -> score row. Returns score rows
    keyed by instanceId (``{"scores": {"fused_v2": x}}``) plus per-member
    normalization diagnostics."""
    neg_iids = {str(r.get("instanceId")) for r in meta_rows if r.get("channel") == "referenceFixed"}
    all_iids = [str(r.get("instanceId")) for r in meta_rows]
    norm: dict[str, dict[str, float]] = {}
    diag: dict[str, Any] = {}
    for m in members:
        rows = member_scores.get(m) or {}
        values = {iid: _numeric_score(rows[iid], m) for iid in all_iids if iid in rows}
        present = {iid: v for iid, v in values.items() if v is not None}
        negs = [v for iid, v in present.items() if iid in neg_iids]
        if not present or not negs:
            diag[m] = {"used": False, "windows": len(present), "negatives": len(negs)}
            continue
        t = max(negs)
        scaled: dict[str, float] = {}
        if t > 0:
            for iid, v in present.items():
                scaled[iid] = v / t
            rule, scale = "score/t", t
        else:
            excess = [v - t for v in present.values() if v > t]
            s = min(excess) if excess else 1.0
            for iid, v in present.items():
                scaled[iid] = 0.0 if v <= t else 1.0 + (v - t) / s
            rule, scale = "1+(score-t)/s", s
        norm[m] = scaled
        diag[m] = {
            "used": True, "windows": len(present), "negatives": len(negs),
            "threshold0fp": t, "rule": rule, "scale": scale,
        }
    fused: dict[str, dict[str, Any]] = {}
    for iid in all_iids:
        value = max((norm[m].get(iid, 0.0) for m in norm), default=0.0)
        fused[iid] = {"instanceId": iid, "scores": {name: value}}
    return fused, {"members": list(members), "perMember": diag}


def percal_scores(
    meta_rows: list[dict[str, Any]], warm_rows: dict[str, dict[str, Any]]
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Addendum A ``m_percal``: per-service 0-FP calibration of the m_robust per-service z.

    t_s = max z_s over the corpus's negative windows containing service s (services never
    seen in a negative fall back to the global m_robust 0-FP threshold). Window score =
    max_s z_s / t_s; with t_s == 0 a positive z maps to 1 + z. Hit iff score > 1."""
    neg_iids = {str(r.get("instanceId")) for r in meta_rows if r.get("channel") == "referenceFixed"}

    def per_service(iid: str) -> dict[str, float] | None:
        row = warm_rows.get(iid)
        if row is None:
            return None
        diag = ((row.get("diagnostics") or {}).get("m_robust") or {})
        raw = diag.get("perService")
        if not isinstance(raw, dict):
            return None
        return {str(k): float(v) for k, v in raw.items() if isinstance(v, (int, float))}

    thresholds: dict[str, float] = {}
    global_negs: list[float] = []
    for iid in neg_iids:
        z = per_service(iid)
        if z is None:
            continue
        for svc, value in z.items():
            thresholds[svc] = max(thresholds.get(svc, 0.0), value)
        global_negs.append(max(z.values(), default=0.0))
    fallback = max(global_negs, default=0.0)
    out: dict[str, dict[str, Any]] = {}
    for row in meta_rows:
        iid = str(row.get("instanceId"))
        z = per_service(iid)
        if z is None:
            continue
        best = 0.0
        for svc, value in z.items():
            t = thresholds.get(svc, fallback)
            scaled = value / t if t > 0 else (1.0 + value if value > 0 else 0.0)
            best = max(best, scaled)
        out[iid] = {"instanceId": iid, "scores": {PERCAL: best}}
    return out, {
        "services": len(thresholds),
        "negatives": len(global_negs),
        "fallbackThreshold": fallback,
        "serviceThresholds": dict(sorted(thresholds.items())),
    }


def with_addendum_a(
    rows: list[dict[str, Any]], members: dict[str, dict[str, dict[str, Any]]]
) -> tuple[dict[str, dict[str, dict[str, Any]]], dict[str, dict[str, Any]], dict[str, Any]]:
    """Members extended with m_percal, the fused_v3 rows, and diagnostics."""
    extended = dict(members)
    percal_diag: dict[str, Any] = {"used": False}
    if "m_robust" in members:
        percal_rows, percal_diag = percal_scores(rows, members["m_robust"])
        extended[PERCAL] = percal_rows
    fused3, diag3 = fuse_scores(rows, extended, FUSION_MEMBERS_V3, name=FUSED_V3)
    return extended, fused3, {"percal": percal_diag, "fusion": diag3}


# --------------------------------------------------------------- detection


def _cluster_bootstrap_hit(
    pos_by_scen: dict[str, list[float]], threshold: float, seed: int
) -> list[float] | None:
    scenarios = sorted(s for s, v in pos_by_scen.items() if v)
    if not scenarios:
        return None
    rng = random.Random(seed)
    stats_: list[float] = []
    for _ in range(BOOTSTRAP_ROUNDS):
        sample = [rng.choice(scenarios) for _ in scenarios]
        values = [x for s in sample for x in pos_by_scen[s]]
        stats_.append(sum(1 for x in values if x > threshold) / len(values))
    stats_.sort()
    lo = stats_[int(0.025 * (len(stats_) - 1))]
    hi = stats_[int(0.975 * (len(stats_) - 1))]
    return [lo, hi]


def _per_scenario_hit(pos_by_scen: dict[str, list[float]], threshold: float) -> dict[str, float]:
    return {
        s: sum(1 for x in v if x > threshold) / len(v) for s, v in sorted(pos_by_scen.items()) if v
    }


def evaluate_detection(
    meta_rows: list[dict[str, Any]],
    scores: dict[str, dict[str, Any]],
    method: str,
    seed: int,
) -> dict[str, Any] | None:
    """Chaos corpus: pooled-sham 0-FP threshold; hit per condition and pooled base-5."""
    sham: list[float] = []
    pos: dict[int, list[tuple[str, float]]] = defaultdict(list)
    missing = 0
    for row in meta_rows:
        srow = scores.get(str(row.get("instanceId")))
        value = None if srow is None else _numeric_score(srow, method)
        if value is None:
            missing += 1
            continue
        if row.get("channel") == "referenceFixed":
            sham.append(value)
        elif row.get("channel") == "current":
            pos[_cond_index(row)].append((str(row.get("scenarioId")), value))
    if not sham or not pos:
        return None
    t0 = threshold_at_fpr(sham, 0.0)
    per_cond: dict[str, dict[str, Any]] = {}
    for idx, name, _f, _l in CONDITIONS:
        values = [v for _s, v in pos.get(idx, [])]
        if not values:
            continue
        per_cond[name] = {
            "n": len(values),
            "hit0fp": sum(1 for v in values if v > t0) / len(values),
            "auc": _auc(values, sham),
        }
    base = [(s, v) for idx in sorted(BASE_CONDITIONS) for s, v in pos.get(idx, [])]
    pooled: dict[str, Any] | None = None
    if base:
        base_vals = [v for _s, v in base]
        by_scen: dict[str, list[float]] = defaultdict(list)
        for s, v in base:
            by_scen[s].append(v)
        pooled = {
            "n": len(base_vals),
            "hit0fp": sum(1 for v in base_vals if v > t0) / len(base_vals),
            "hit0fpClusterCI95": _cluster_bootstrap_hit(by_scen, t0, seed),
            "perScenarioHit0fp": _per_scenario_hit(by_scen, t0),
            "auc": _auc(base_vals, sham),
            "prAuc": average_precision(base_vals, sham),
        }
    return {
        "threshold0fp": t0,
        "shamN": len(sham),
        "missingScores": missing,
        "perCondition": per_cond,
        "pooledBase": pooled,
    }


def evaluate_reference_detection(
    ref_rows: list[dict[str, Any]],
    scores: dict[str, dict[str, Any]],
    method: str,
    seed: int,
) -> dict[str, Any] | None:
    """Reference corpus: 0-FP threshold from its own fixed windows."""
    pos_by_scen: dict[str, list[float]] = defaultdict(list)
    neg: list[float] = []
    for row in ref_rows:
        srow = scores.get(str(row.get("instanceId")))
        value = None if srow is None else _numeric_score(srow, method)
        if value is None:
            continue
        if row.get("channel") == "current":
            pos_by_scen[str(row.get("scenarioId"))].append(value)
        elif row.get("channel") == "referenceFixed":
            neg.append(value)
    pos = [v for vals in pos_by_scen.values() for v in vals]
    if not pos or not neg:
        return None
    t0 = threshold_at_fpr(neg, 0.0)
    return {
        "n": len(pos),
        "controlsN": len(neg),
        "threshold0fp": t0,
        "hit0fp": sum(1 for v in pos if v > t0) / len(pos),
        "hit0fpClusterCI95": _cluster_bootstrap_hit(pos_by_scen, t0, seed),
        "perScenarioHit0fp": _per_scenario_hit(pos_by_scen, t0),
        "auc": _auc(pos, neg),
        "prAuc": average_precision(pos, neg),
    }


def paired_sign_flip(chaos_by_scen: dict[str, float], ref_by_scen: dict[str, float]) -> dict[str, Any]:
    """Scenario-clustered paired permutation test (two-sided, exact sign flips).

    d_s = chaos hit rate - reference hit rate per scenario present in both;
    p = share of the 2^n sign assignments whose |mean d| >= the observed |mean d|."""
    scen = sorted(set(chaos_by_scen) & set(ref_by_scen))
    diffs = [chaos_by_scen[s] - ref_by_scen[s] for s in scen]
    n = len(diffs)
    if n == 0:
        return {"scenarios": 0, "meanDiff": None, "p": None, "exact": True}
    observed = abs(sum(diffs) / n)
    eps = 1e-12
    if n <= MAX_EXACT_PERM_SCENARIOS:
        hits = 0
        total = 0
        for signs in product((1.0, -1.0), repeat=n):
            total += 1
            if abs(sum(s * d for s, d in zip(signs, diffs)) / n) >= observed - eps:
                hits += 1
        return {"scenarios": n, "meanDiff": sum(diffs) / n, "p": hits / total, "exact": True}
    rng = random.Random(20261201)
    rounds = 20000
    hits = sum(
        1
        for _ in range(rounds)
        if abs(sum(rng.choice((1.0, -1.0)) * d for d in diffs) / n) >= observed - eps
    )
    return {"scenarios": n, "meanDiff": sum(diffs) / n, "p": (hits + 1) / (rounds + 1), "exact": False}


def contrast_table(
    detection: dict[str, dict[str, Any]],
    detection_ref: dict[str, dict[str, Any] | None],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for method, res in detection.items():
        pooled = res.get("pooledBase") or {}
        ref = detection_ref.get(method)
        test = None
        if pooled.get("perScenarioHit0fp") and ref is not None:
            test = paired_sign_flip(pooled["perScenarioHit0fp"], ref["perScenarioHit0fp"])
        out[method] = {
            "chaosHit0fp": pooled.get("hit0fp"),
            "chaosCI95": pooled.get("hit0fpClusterCI95"),
            "refHit0fp": None if ref is None else ref.get("hit0fp"),
            "refCI95": None if ref is None else ref.get("hit0fpClusterCI95"),
            "pairedSignFlip": test,
        }
    return out


# --------------------------------------------------------------------- RCA


def resolve_targets(
    meta_rows: list[dict[str, Any]],
    d4_scores_path: Path,
    runs_root: Path | None,
) -> dict[str, set[str]]:
    """Per-instance ground-truth target sets from a corpus's own d4-rca diagnostics.

    Mirrors ``eval_hardening.load_reference_targets`` (which hardcodes the
    ``d4-rca`` experiment id) for an arbitrary d4 experiment, falling back to
    the injected service (chaos rows) plus ``resolve_target`` over the run's logs."""
    targets: dict[str, set[str]] = {}
    for row in _read_jsonl(d4_scores_path):
        tgt = {str(s) for s in ((row.get("diagnostics") or {}).get("target") or [])}
        if tgt:
            targets[str(row["instanceId"])] = tgt
    for row in meta_rows:
        iid = str(row.get("instanceId"))
        if iid in targets:
            continue
        resolved: set[str] = set()
        svc = str(_chaos(row).get("targetService") or "")
        if svc:
            resolved.add(svc)
        comp = str(row.get("component") or "")
        if runs_root is not None:
            logs_dir = runs_root / iid / "evidence" / "logs"
            if logs_dir.is_dir():
                resolved |= resolve_target({p.stem for p in logs_dir.glob("*.log")}, comp)
        if resolved:
            targets[iid] = resolved
    return targets


def _merge_rows(
    meta_rows: list[dict[str, Any]],
    scores: dict[str, dict[str, Any]],
    conditions: frozenset[int] | None,
    *,
    chaos_rounds: bool,
) -> list[dict[str, Any]]:
    """Score rows with channel / scenario / round / component taken from the metadata,
    so the evaluation-role encoding always wins over whatever the score rows carry."""
    out: list[dict[str, Any]] = []
    for row in meta_rows:
        if conditions is not None and _cond_index(row) not in conditions:
            continue
        srow = scores.get(str(row.get("instanceId")))
        if srow is None:
            continue
        merged = dict(srow)
        merged["channel"] = row.get("channel")
        merged["scenarioId"] = row.get("scenarioId")
        merged["round"] = _cond_index(row) if chaos_rounds else int(row.get("round") or 0)
        if not merged.get("component"):
            merged["component"] = row.get("component")
        out.append(merged)
    return out


def _rca_summary(res: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "vulnN", "fixedN", "scenariosN", "ac1", "fixedBias", "lift",
        "liftClusterCI95", "clusterPermP", "coverageRate",
    )
    return {k: res.get(k) for k in keys}


def evaluate_rca(
    meta_rows: list[dict[str, Any]],
    scores: dict[str, dict[str, Any]],
    method: str,
    targets: dict[str, set[str]],
) -> dict[str, Any] | None:
    per_cond: dict[str, dict[str, Any]] = {}
    for idx, name, _f, _l in CONDITIONS:
        rows = _merge_rows(meta_rows, scores, frozenset({idx}), chaos_rounds=True)
        if not any(r.get("channel") == "current" for r in rows):
            continue
        if not any(r.get("channel") == "referenceFixed" for r in rows):
            continue
        per_cond[name] = _rca_summary(evaluate_rca_clustered(rows, method, targets))
    if not per_cond:
        return None
    base_rows = _merge_rows(meta_rows, scores, BASE_CONDITIONS, chaos_rounds=True)
    pooled = _rca_summary(evaluate_rca_clustered(base_rows, method, targets)) if base_rows else None
    return {"perCondition": per_cond, "pooledBase": pooled}


def evaluate_reference_rca(
    ref_rows: list[dict[str, Any]],
    scores: dict[str, dict[str, Any]],
    method: str,
    targets: dict[str, set[str]],
) -> dict[str, Any] | None:
    rows = _merge_rows(ref_rows, scores, None, chaos_rounds=False)
    if not any(r.get("channel") == "current" for r in rows):
        return None
    if not any(r.get("channel") == "referenceFixed" for r in rows):
        return None
    return _rca_summary(evaluate_rca_clustered(rows, method, targets))


# ----------------------------------------------------------- dose / views


def dose_response(
    detection: dict[str, dict[str, Any]], rca: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    series: list[tuple[str, dict[str, Any] | None, str]] = [
        (FUSED_V3, detection.get(FUSED_V3), "hit0fp"),
        (FUSED, detection.get(FUSED), "hit0fp"),
        (PERCAL, detection.get(PERCAL), "hit0fp"),
        ("d5_LMP", detection.get("d5_LMP"), "hit0fp"),
        ("d5_M", detection.get("d5_M"), "hit0fp"),
        ("baro", rca.get("baro"), "ac1"),
    ]
    for fault, ladder in DOSE_LADDERS.items():
        out[fault] = {}
        for method, res, key in series:
            if res is None:
                out[fault][method] = None
                continue
            values: list[float | None] = []
            for idx in ladder:
                cell = res["perCondition"].get(COND_NAME[idx])
                values.append(None if cell is None else cell.get(key))
            monotone: bool | None = None
            if all(v is not None for v in values):
                vals = [float(v) for v in values if v is not None]
                monotone = vals[0] <= vals[1] <= vals[2]
            out[fault][method] = {
                "levels": ["low", "base", "high"],
                "values": values,
                "monotoneNonDecreasing": monotone,
            }
    return out


def view_comparison(
    std: dict[str, dict[str, Any]], matched: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for method, s_res in std.items():
        m_res = matched.get(method)
        s_hit = (s_res.get("pooledBase") or {}).get("hit0fp")
        m_hit = None if m_res is None else (m_res.get("pooledBase") or {}).get("hit0fp")
        ratio = None
        if s_hit is not None and m_hit is not None and s_hit > 0:
            ratio = m_hit / s_hit
        out[method] = {"stdHit0fp": s_hit, "matchedHit0fp": m_hit, "matchedOverStd": ratio}
    return out


# ------------------------------------------------------------ time profile

_UNIT_MIB = {
    "b": 1 / (1024 * 1024), "kib": 1 / 1024, "mib": 1.0, "gib": 1024.0, "tib": 1024.0 ** 2,
    "kb": 1000 / (1024 * 1024), "mb": 1e6 / (1024 * 1024), "gb": 1e9 / (1024 * 1024),
}
_MEM_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*([A-Za-z]+)")


def parse_mem_mib(raw: Any) -> float | None:
    match = _MEM_RE.match(str(raw or "").split("/")[0])
    if not match:
        return None
    factor = _UNIT_MIB.get(match.group(2).lower())
    return None if factor is None else float(match.group(1)) * factor


def parse_cpu_pct(raw: Any) -> float | None:
    try:
        return float(str(raw or "").strip().rstrip("%"))
    except ValueError:
        return None


def _container_matches(name: str, container: str, service: str) -> bool:
    if container and name == container:
        return True
    return bool(service) and (name == service or name.endswith(f"-{service}-1"))


def _target_samples(
    run_dir: Path, container: str, service: str
) -> list[tuple[datetime, float | None, float | None]]:
    path = run_dir / "evidence" / "metrics.jsonl"
    samples: list[tuple[datetime, float | None, float | None]] = []
    for rec in _read_jsonl(path):
        ts = _iso(rec.get("collectedAt"))
        if ts is None:
            continue
        for c in rec.get("containers") or []:
            if _container_matches(str(c.get("Name") or ""), container, service):
                samples.append((ts, parse_cpu_pct(c.get("CPUPerc")), parse_mem_mib(c.get("MemUsage"))))
                break
    samples.sort(key=lambda s: s[0])
    return samples


def _threshold(values: list[float], floor: float) -> float | None:
    if not values:
        return None
    mean = statistics.fmean(values)
    std = statistics.pstdev(values) if len(values) > 1 else 0.0
    return mean + 3.0 * max(std, floor)


def _p99(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.99 * (len(ordered) - 1) + 0.5))]


def warm_start(run_dir: Path) -> datetime | None:
    """Start of the warm baseline segment (``evidence/benign-window.json`` benignStart)."""
    path = run_dir / "evidence" / "benign-window.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return _iso(payload.get("benignStart")) if isinstance(payload, dict) else None


def _source_profile(
    events: list[tuple[datetime, bool]], win_start: datetime, baseline_n: int, available: bool
) -> dict[str, Any]:
    abnormal_ts = sorted(ts for ts, ab in events if ab)
    return {
        "available": available,
        "baselineN": baseline_n,
        "windowN": len(events),
        "onsetSeconds": (abnormal_ts[0] - win_start).total_seconds() if abnormal_ts else None,
        "persistence": (sum(1 for _t, ab in events if ab) / len(events)) if events else None,
    }


def time_profile(
    run_dir: Path,
    baseline_start: datetime | None,
    baseline_end: datetime,
    win_start: datetime,
    win_end: datetime,
    container: str,
    service: str,
) -> dict[str, Any]:
    """Onset seconds + persistence of target-level abnormality inside a window.

    Baselines come from the warm segment [baseline_start, baseline_end) only; with
    no warm segment a source is reported unavailable. Metrics and workload are
    profiled separately (never mixed)."""
    samples = _target_samples(run_dir, container, service)
    base = (
        [s for s in samples if baseline_start <= s[0] < baseline_end]
        if baseline_start is not None
        else []
    )
    cpu_thr = _threshold([s[1] for s in base if s[1] is not None], CPU_STD_FLOOR)
    mem_thr = _threshold([s[2] for s in base if s[2] is not None], MEM_STD_FLOOR_MIB)
    metric_events: list[tuple[datetime, bool]] = []
    metrics_ok = cpu_thr is not None or mem_thr is not None
    if metrics_ok:
        for ts, cpu, mem in samples:
            if not (win_start <= ts <= win_end):
                continue
            abnormal = (cpu is not None and cpu_thr is not None and cpu > cpu_thr) or (
                mem is not None and mem_thr is not None and mem > mem_thr
            )
            metric_events.append((ts, abnormal))

    reqs: list[tuple[datetime, bool, float]] = []
    for rec in _read_jsonl(run_dir / "evidence" / "chaos-workload.jsonl"):
        rts = _iso(rec.get("t"))
        if rts is None:
            continue
        try:
            ms = float(rec.get("ms") or 0.0)
        except (TypeError, ValueError):
            ms = 0.0
        reqs.append((rts, bool(rec.get("ok")), ms))
    base_reqs = (
        [(ts, ok, ms) for ts, ok, ms in reqs if baseline_start <= ts < baseline_end]
        if baseline_start is not None
        else []
    )
    base_ms = [ms for _ts, ok, ms in base_reqs if ok]
    workload_events: list[tuple[datetime, bool]] = []
    workload_ok = bool(base_reqs)
    if workload_ok:
        lat_thr = max(3.0 * _p99(base_ms), LATENCY_FLOOR_MS) if base_ms else LATENCY_FLOOR_MS
        for ts, ok, ms in reqs:
            if win_start <= ts <= win_end:
                workload_events.append((ts, (not ok) or ms > lat_thr))
    return {
        "metrics": _source_profile(metric_events, win_start, len(base), metrics_ok),
        "workload": _source_profile(workload_events, win_start, len(base_reqs), workload_ok),
    }


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def _aggregate_source(profiles: list[dict[str, Any]], source: str) -> dict[str, Any]:
    usable = [p[source] for p in profiles if p[source]["available"]]
    onsets = [float(p["onsetSeconds"]) for p in usable if p.get("onsetSeconds") is not None]
    pers = [float(p["persistence"]) for p in usable if p.get("persistence") is not None]
    return {
        "runs": len(profiles),
        "usableRuns": len(usable),
        "detectedFraction": (len(onsets) / len(usable)) if usable else None,
        "medianOnsetSeconds": _median(onsets),
        "medianPersistence": _median(pers),
    }


def _aggregate_profiles(profiles: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "runs": len(profiles),
        "metrics": _aggregate_source(profiles, "metrics"),
        "workload": _aggregate_source(profiles, "workload"),
    }


def chaos_time_profiles(meta_rows: list[dict[str, Any]], runs_root: Path) -> dict[str, Any]:
    by_cond: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in meta_rows:
        if row.get("channel") != "current":
            continue
        ch = _chaos(row)
        trig_start = _iso((row.get("markers") or {}).get("TRIGGER_START"))
        f_start, f_end = _iso(ch.get("faultStart")), _iso(ch.get("faultEnd"))
        if trig_start is None or f_start is None or f_end is None:
            continue
        run_dir = runs_root / str(row.get("instanceId"))
        by_cond[COND_NAME.get(_cond_index(row), "other")].append(
            time_profile(
                run_dir, warm_start(run_dir), trig_start, f_start, f_end,
                str(ch.get("targetContainer") or ""), str(ch.get("targetService") or ""),
            )
        )
    return {name: _aggregate_profiles(by_cond[name]) for name in COND_NAME.values() if name in by_cond}


def reference_time_profiles(
    ref_rows: list[dict[str, Any]], runs_root: Path, target_service_by_scen: dict[str, str]
) -> dict[str, Any]:
    profiles: list[dict[str, Any]] = []
    for row in ref_rows:
        scen = str(row.get("scenarioId"))
        if row.get("channel") != "current" or scen not in target_service_by_scen:
            continue
        markers = row.get("markers") or {}
        ts, te = _iso(markers.get("TRIGGER_START")), _iso(markers.get("TRIGGER_END"))
        if ts is None or te is None:
            continue
        run_dir = runs_root / str(row.get("instanceId"))
        profiles.append(
            time_profile(run_dir, warm_start(run_dir), ts, ts, te, "", target_service_by_scen[scen])
        )
    return _aggregate_profiles(profiles)


# ------------------------------------------------------------ prereg verdicts


def _cell(res: dict[str, Any] | None, cond: str, key: str) -> float | None:
    if res is None:
        return None
    cell = res["perCondition"].get(cond)
    value = None if cell is None else cell.get(key)
    return None if value is None else float(value)


def _pooled(res: dict[str, Any] | None, key: str) -> float | None:
    if res is None or res.get("pooledBase") is None:
        return None
    value = res["pooledBase"].get(key)
    return None if value is None else float(value)


def prereg_verdicts(
    detection: dict[str, dict[str, Any]],
    rca: dict[str, dict[str, Any]],
    dose: dict[str, Any],
    views: dict[str, Any],
) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    hit = _pooled(detection.get(FUSED), "hit0fp")
    if hit is None:
        out["C1"] = {"verdict": "INCONCLUSIVE", "why": f"{FUSED} pooled base-5 unavailable"}
    elif hit >= 0.60:
        out["C1"] = {"verdict": "PASS", "why": f"{FUSED} pooled hit@0FP {hit:.3f} >= 0.60"}
    elif hit < 0.30:
        out["C1"] = {
            "verdict": "HARNESS-CHECK",
            "why": f"{FUSED} pooled hit@0FP {hit:.3f} < 0.30: audit windows/harness first",
        }
    else:
        out["C1"] = {"verdict": "FAIL", "why": f"{FUSED} pooled hit@0FP {hit:.3f} in [0.30, 0.60)"}

    metric_ok: list[str] = []
    metric_known = False
    for m in ("baro", "t4_chronos"):
        cells = [(_cell(rca.get(m), c, "ac1"), _cell(rca.get(m), c, "lift")) for c in ("cpu-base", "mem-base")]
        if all(a is not None and lift is not None for a, lift in cells):
            metric_known = True
            if all(a is not None and a >= 0.60 and lift is not None and lift > 0 for a, lift in cells):
                metric_ok.append(m)
    lifts = {m: _pooled(rca.get(m), "lift") for m in ("d4_graph", "t4_mabc")}
    if not metric_known or any(v is None for v in lifts.values()):
        out["C2"] = {"verdict": "INCONCLUSIVE", "why": f"missing RCA cells (metricOk={metric_ok}, lifts={lifts})"}
    elif metric_ok and all(v is not None and v > 0 for v in lifts.values()):
        out["C2"] = {"verdict": "PASS", "why": f"metric RCA ok via {metric_ok}; pooled lifts {lifts}"}
    else:
        out["C2"] = {"verdict": "FAIL", "why": f"metricOk={metric_ok}; pooled lifts {lifts}"}

    flags: list[bool | None] = []
    for fault in ("cpu", "delay"):
        cell = (dose.get(fault) or {}).get(FUSED)
        flags.append(None if cell is None else cell.get("monotoneNonDecreasing"))
    if any(f is None for f in flags):
        out["C3"] = {"verdict": "INCONCLUSIVE", "why": f"{FUSED} ladder incomplete (cpu, delay) = {flags}"}
    elif all(flags):
        out["C3"] = {"verdict": "PASS", "why": f"{FUSED} monotone non-decreasing for cpu and delay"}
    else:
        out["C3"] = {"verdict": "FAIL", "why": f"{FUSED} monotone flags (cpu, delay) = {flags}"}

    ratio = (views.get(FUSED) or {}).get("matchedOverStd")
    if ratio is None:
        out["C4"] = {"verdict": "INCONCLUSIVE", "why": f"matched/std ratio for {FUSED} unavailable"}
    elif ratio >= 0.5:
        out["C4"] = {"verdict": "PASS", "why": f"{FUSED} matched/std = {ratio:.3f} >= 0.5"}
    else:
        out["C4"] = {"verdict": "FAIL", "why": f"{FUSED} matched/std = {ratio:.3f} < 0.5"}
    out["C5"] = {"verdict": "DESCRIPTIVE", "why": "time profile reported without a pass threshold"}
    return out


def addendum_a_verdicts(
    detection: dict[str, dict[str, Any]], dose: dict[str, Any], views: dict[str, Any]
) -> dict[str, dict[str, str]]:
    """Pre-registration Addendum A: C1/C3/C4 on fused_v3 (unchanged thresholds) + CPU check."""
    out: dict[str, dict[str, str]] = {}
    hit = _pooled(detection.get(FUSED_V3), "hit0fp")
    if hit is None:
        out["A-C1"] = {"verdict": "INCONCLUSIVE", "why": f"{FUSED_V3} pooled base-5 unavailable"}
    elif hit >= 0.60:
        out["A-C1"] = {"verdict": "PASS", "why": f"{FUSED_V3} pooled hit@0FP {hit:.3f} >= 0.60"}
    elif hit < 0.30:
        out["A-C1"] = {"verdict": "HARNESS-CHECK", "why": f"{FUSED_V3} pooled hit@0FP {hit:.3f} < 0.30"}
    else:
        out["A-C1"] = {"verdict": "FAIL", "why": f"{FUSED_V3} pooled hit@0FP {hit:.3f} in [0.30, 0.60)"}
    flags = [((dose.get(f) or {}).get(FUSED_V3) or {}).get("monotoneNonDecreasing") for f in ("cpu", "delay")]
    if any(f is None for f in flags):
        out["A-C3"] = {"verdict": "INCONCLUSIVE", "why": f"{FUSED_V3} ladder incomplete {flags}"}
    elif all(flags):
        out["A-C3"] = {"verdict": "PASS", "why": f"{FUSED_V3} monotone non-decreasing for cpu and delay"}
    else:
        out["A-C3"] = {"verdict": "FAIL", "why": f"{FUSED_V3} monotone flags (cpu, delay) = {flags}"}
    ratio = (views.get(FUSED_V3) or {}).get("matchedOverStd")
    if ratio is None:
        out["A-C4"] = {"verdict": "INCONCLUSIVE", "why": f"matched/std for {FUSED_V3} unavailable"}
    elif ratio >= 0.5:
        out["A-C4"] = {"verdict": "PASS", "why": f"{FUSED_V3} matched/std = {ratio:.3f} >= 0.5"}
    else:
        out["A-C4"] = {"verdict": "FAIL", "why": f"{FUSED_V3} matched/std = {ratio:.3f} < 0.5"}
    per = (detection.get(PERCAL) or {}).get("perCondition") or {}
    cells = [per.get(c) for c in ("cpu-low", "cpu-base", "cpu-high")]
    if any(c is None for c in cells):
        out["A-CPU"] = {"verdict": "INCONCLUSIVE", "why": f"{PERCAL} cpu cells missing"}
    else:
        n = sum(int(c["n"]) for c in cells if c is not None)
        hits = sum(float(c["hit0fp"]) * int(c["n"]) for c in cells if c is not None)
        rate = hits / n if n else 0.0
        verdict = "RESOLVED" if rate >= 0.60 else "NOT RESOLVED"
        out["A-CPU"] = {"verdict": verdict, "why": f"{PERCAL} pooled cpu-low/base/high hit@0FP {rate:.3f} (rule >= 0.60)"}
    return out


# --------------------------------------------------------------- driver


def _member_scores(
    exp_root: Path, view: str | None, id_map: dict[str, str], skipped: list[str]
) -> dict[str, dict[str, dict[str, Any]]]:
    """method -> instanceId -> score row for every detection spec of one corpus/view."""
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for exp_id, method in DETECT_SPECS:
        eid = id_map.get(exp_id, exp_id)
        path = (exp_root / view / eid if view else exp_root / eid) / "scores.jsonl"
        if not path.exists():
            skipped.append(f"{view + '/' if view else ''}{eid}")
            continue
        out[method] = _scores_by_iid(path)
    return out


def _chaos_detection(
    rows: list[dict[str, Any]], members: dict[str, dict[str, dict[str, Any]]], seed: int
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    detection: dict[str, dict[str, Any]] = {}
    fused_rows, fusion_diag = fuse_scores(rows, members)
    res_f = evaluate_detection(rows, fused_rows, FUSED, seed)
    if res_f is not None:
        detection[FUSED] = res_f
    for _exp_id, method in DETECT_SPECS:
        if method in members:
            res = evaluate_detection(rows, members[method], method, seed)
            if res is not None:
                detection[method] = res
    extended, fused3, diag_a = with_addendum_a(rows, members)
    res3 = evaluate_detection(rows, fused3, FUSED_V3, seed)
    if res3 is not None:
        detection[FUSED_V3] = res3
    if PERCAL in extended:
        res_p = evaluate_detection(rows, extended[PERCAL], PERCAL, seed)
        if res_p is not None:
            detection[PERCAL] = res_p
    return detection, {**fusion_diag, "addendumA": diag_a}


def run_eval(
    chaos_meta: Path,
    chaos_meta_matched: Path | None,
    chaos_exp_root: Path,
    ref_meta: Path,
    ref_exp_root: Path,
    runs_root: Path,
    out_dir: Path,
    figures_dir: Path | None = None,
    seed: int = 20261201,
) -> dict[str, Any]:
    std_rows, audit = load_chaos_corpus(chaos_meta)
    matched_rows: list[dict[str, Any]] = []
    if chaos_meta_matched is not None and chaos_meta_matched.exists():
        matched_rows, _ = load_chaos_corpus(chaos_meta_matched)
    scenario_set = {str(r.get("scenarioId")) for r in std_rows}
    ref_rows, ref_audit = load_reference_corpus(ref_meta, scenario_set)
    skipped: list[str] = []
    ref_map = {exp_id: ref_exp_id(exp_id) for exp_id, _m in (*DETECT_SPECS, *RCA_SPECS)}

    std_members = _member_scores(chaos_exp_root, "std", {}, skipped)
    detection, fusion_std = _chaos_detection(std_rows, std_members, seed)
    detection_matched: dict[str, dict[str, Any]] = {}
    fusion_matched: dict[str, Any] = {}
    if matched_rows:
        m_members = _member_scores(chaos_exp_root, "matched", {}, skipped)
        detection_matched, fusion_matched = _chaos_detection(matched_rows, m_members, seed)

    ref_members = _member_scores(ref_exp_root, None, ref_map, skipped)
    ref_fused, fusion_ref = fuse_scores(ref_rows, ref_members)
    detection_ref: dict[str, dict[str, Any] | None] = {
        FUSED: evaluate_reference_detection(ref_rows, ref_fused, FUSED, seed)
    }
    for _exp_id, method in DETECT_SPECS:
        detection_ref[method] = (
            evaluate_reference_detection(ref_rows, ref_members[method], method, seed)
            if method in ref_members
            else None
        )
    ref_extended, ref_fused3, ref_diag_a = with_addendum_a(ref_rows, ref_members)
    fusion_ref = {**fusion_ref, "addendumA": ref_diag_a}
    detection_ref[FUSED_V3] = evaluate_reference_detection(ref_rows, ref_fused3, FUSED_V3, seed)
    detection_ref[PERCAL] = (
        evaluate_reference_detection(ref_rows, ref_extended[PERCAL], PERCAL, seed)
        if PERCAL in ref_extended
        else None
    )

    targets = resolve_targets(std_rows, chaos_exp_root / "std" / CHAOS_D4 / "scores.jsonl", runs_root)
    ref_targets = resolve_targets(ref_rows, ref_exp_root / ref_exp_id(CHAOS_D4) / "scores.jsonl", runs_root)
    rca: dict[str, dict[str, Any]] = {}
    rca_ref: dict[str, dict[str, Any] | None] = {}
    for exp_id, method in RCA_SPECS:
        sp = chaos_exp_root / "std" / exp_id / "scores.jsonl"
        if sp.exists():
            res_r = evaluate_rca(std_rows, _scores_by_iid(sp), method, targets)
            if res_r is not None:
                rca[method] = res_r
        else:
            skipped.append(f"std/{exp_id}")
        rp = ref_exp_root / ref_map[exp_id] / "scores.jsonl"
        if rp.exists():
            rca_ref[method] = evaluate_reference_rca(ref_rows, _scores_by_iid(rp), method, ref_targets)
        else:
            skipped.append(ref_map[exp_id])
            rca_ref[method] = None

    dose = dose_response(detection, rca)
    views = view_comparison(detection, detection_matched)
    target_by_scen = {
        str(r.get("scenarioId")): str(_chaos(r).get("targetService") or "")
        for r in std_rows
        if _chaos(r).get("targetService")
    }
    profiles = {
        "chaos": chaos_time_profiles(std_rows, runs_root),
        "realDefects": reference_time_profiles(ref_rows, runs_root, target_by_scen),
    }
    verdicts = prereg_verdicts(detection, rca, dose, views)
    verdicts_a = addendum_a_verdicts(detection, dose, views)
    summary: dict[str, Any] = {
        "generatedAt": _now(),
        "audit": audit,
        "referenceAudit": ref_audit,
        "skippedExperiments": sorted(set(skipped)),
        "fusion": {"std": fusion_std, "matched": fusion_matched, "reference": fusion_ref},
        "detection": detection,
        "detectionMatched": detection_matched,
        "detectionRealDefects": detection_ref,
        "contrast": contrast_table(detection, detection_ref),
        "rca": rca,
        "rcaRealDefects": rca_ref,
        "doseResponse": dose,
        "windowViews": views,
        "timeProfile": profiles,
        "prereg": verdicts,
        "preregAddendumA": verdicts_a,
        "bootstrapSeed": seed,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "chaos-control.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "chaos-control.md").write_text(render_markdown(summary), encoding="utf-8")
    if figures_dir is not None:
        render_figure(summary, figures_dir)
    return summary


def _detect_order(s: dict[str, Any]) -> list[str]:
    order = [FUSED_V3, FUSED] + [m for _e, m in DETECT_SPECS] + [PERCAL]
    return [m for m in order if m in s["detection"]]


def render_markdown(s: dict[str, Any]) -> str:
    audit = s["audit"]
    ref_audit = s["referenceAudit"]
    md = [
        "# Chaos Positive Control: Injected Faults vs. Real Security Defects (Same Scenarios)",
        "",
        f"Generated {s['generatedAt']}. Scenarios: {len(audit['scenarios'])} "
        f"(`{', '.join(audit['scenarios'])}`). Both corpora share one collection configuration "
        "(60 s warm-up, same 1 Hz benign workload). Chaos: FAULT = positive, paired SHAM = "
        "negative. Reference (matched-collection real security defects): vulnerable = positive, "
        f"fixed = negative; {ref_audit['vulnerable']} vulnerable / {ref_audit['fixed']} fixed "
        f"windows over rounds {ref_audit['rounds']}. Every 0-FP threshold comes from the "
        f"negatives of the same corpus and view. `{FUSED}` = constructive OR of the members' "
        f"0-FP detectors over `{', '.join(FUSION_MEMBERS)}`.",
        "",
        "## Pre-registered verdicts",
        "",
        "| check | verdict | basis |",
        "|---|---|---|",
    ]
    for key in ("C1", "C2", "C3", "C4", "C5"):
        v = s["prereg"].get(key, {})
        md.append(f"| {key} | **{v.get('verdict', 'n/a')}** | {v.get('why', '')} |")
    if s.get("preregAddendumA"):
        md += [
            "",
            f"## Pre-registration Addendum A verdicts (`{PERCAL}`, `{FUSED_V3}`; thresholds unchanged)",
            "",
            "| check | verdict | basis |",
            "|---|---|---|",
        ]
        for key in ("A-C1", "A-C3", "A-C4", "A-CPU"):
            v = s["preregAddendumA"].get(key, {})
            md.append(f"| {key} | **{v.get('verdict', 'n/a')}** | {v.get('why', '')} |")

    md += [
        "",
        "## Headline contrast: injected faults vs. real security defects (Hit@0-FP)",
        "",
        "| method | chaos pooled base-5 [cluster CI] | real defects [cluster CI] | "
        "mean per-scenario diff | paired sign-flip p (scenarios) |",
        "|---|---|---|---|---|",
    ]
    for method in _detect_order(s):
        c = s["contrast"].get(method) or {}
        test = c.get("pairedSignFlip") or {}
        p = test.get("p")
        p_s = "n/a" if p is None else f"{float(p):.4f} ({test.get('scenarios')})"
        md.append(
            f"| {method} | {_pct(c.get('chaosHit0fp'))}{_ci_s(c.get('chaosCI95'))} | "
            f"{_pct(c.get('refHit0fp'))}{_ci_s(c.get('refCI95'))} | {_pp(test.get('meanDiff'))} | {p_s} |"
        )

    md += [
        "",
        "## Corpus audit",
        "",
        "| condition | fault runs | applied | excluded (not applied) | sham runs |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, st in audit["perCondition"].items():
        md.append(
            f"| {name} | {st['faultRuns']} | {st['faultApplied']} | {st['faultExcluded']} | {st['shamRuns']} |"
        )
    if s["skippedExperiments"]:
        md += ["", f"Skipped (missing) experiment dirs: `{', '.join(s['skippedExperiments'])}`."]

    cond_names = [name for _i, name, _f, _l in CONDITIONS]
    md += [
        "",
        "## C1 Detection Hit@0-FP per condition (pooled-sham threshold)",
        "",
        "| method | pooled base-5 hit@0FP | AUC | real defects hit@0FP / AUC | "
        + " | ".join(cond_names)
        + " |",
        "|---|---|---|---|" + "---|" * len(cond_names),
    ]
    for method in _detect_order(s):
        res = s["detection"][method]
        pooled = res.get("pooledBase") or {}
        ref = s["detectionRealDefects"].get(method)
        ref_s = "n/a" if ref is None else f"{_pct(ref['hit0fp'])} / {ref['auc']:.3f}"
        cells = [_pct((res["perCondition"].get(c) or {}).get("hit0fp")) for c in cond_names]
        md.append(
            f"| {method} | {_pct(pooled.get('hit0fp'))} | {_num(pooled.get('auc'))} | {ref_s} | "
            + " | ".join(cells)
            + " |"
        )
    md += [
        "",
        "## C2 RCA AC@1 / sham bias (lift)",
        "",
        "| method | pooled base-5 AC@1 / bias (lift, perm p) | real defects AC@1 / bias (lift) | "
        + " | ".join(cond_names)
        + " |",
        "|---|---|---|" + "---|" * len(cond_names),
    ]
    for method, res in s["rca"].items():
        p = res.get("pooledBase") or {}
        ref = s["rcaRealDefects"].get(method)
        ref_s = (
            "n/a" if ref is None else f"{_pct(ref['ac1'])} / {_pct(ref['fixedBias'])} ({_pp(ref['lift'])})"
        )
        cells = []
        for c in cond_names:
            cell = res["perCondition"].get(c)
            cells.append("n/a" if cell is None else f"{_pct(cell['ac1'])}/{_pct(cell['fixedBias'])}")
        perm = p.get("clusterPermP")
        perm_s = "n/a" if perm is None else f"{float(perm):.4f}"
        md.append(
            f"| {method} | {_pct(p.get('ac1'))} / {_pct(p.get('fixedBias'))} "
            f"({_pp(p.get('lift'))}, p={perm_s}) | {ref_s} | " + " | ".join(cells) + " |"
        )
    md += ["", "## C3 Dose-response (low → base → high)", "", "| fault | method | values | monotone |",
           "|---|---|---|---|"]
    for fault, methods in s["doseResponse"].items():
        for method, cell in methods.items():
            if cell is None:
                md.append(f"| {fault} | {method} | n/a | n/a |")
                continue
            vals = " → ".join(_pct(v) for v in cell["values"])
            md.append(f"| {fault} | {method} | {vals} | {cell['monotoneNonDecreasing']} |")
    md += ["", "## C4 Standard vs. duration-matched windows (pooled base-5 hit@0FP)", "",
           "| method | standard | matched | matched/standard |", "|---|---|---|---|"]
    for method in _detect_order(s):
        cell = s["windowViews"].get(method)
        if cell is None:
            continue
        md.append(
            f"| {method} | {_pct(cell['stdHit0fp'])} | {_pct(cell['matchedHit0fp'])} | "
            f"{_num(cell['matchedOverStd'])} |"
        )
    md += [
        "",
        "## C5 Evidence time profile (target service; warm-segment baselines)",
        "",
        "Metrics = target-container docker-stats CPU/memory; workload = the 1 Hz benign "
        "requests against the target. Reported separately; detected fraction is over runs "
        "with a usable baseline for that source.",
        "",
        "| window set | runs | metrics detected / onset (s) / persistence | "
        "workload detected / onset (s) / persistence |",
        "|---|---:|---|---|",
    ]

    def _src(agg: dict[str, Any]) -> str:
        return (
            f"{_pct(agg['detectedFraction'])} ({agg['usableRuns']}) / "
            f"{_num(agg['medianOnsetSeconds'], '.1f')} / {_pct(agg['medianPersistence'])}"
        )

    for name, agg in s["timeProfile"]["chaos"].items():
        md.append(f"| {name} | {agg['runs']} | {_src(agg['metrics'])} | {_src(agg['workload'])} |")
    ref = s["timeProfile"]["realDefects"]
    md.append(
        f"| real security defects (vulnerable windows) | {ref['runs']} | {_src(ref['metrics'])} | "
        f"{_src(ref['workload'])} |"
    )
    return "\n".join(md) + "\n"


# ------------------------------------------------------------------ figure

# Reference categorical slots 1-5 in fixed order (validated adjacent pairs, light mode);
# slots 3-5 sit below 3:1 on the surface, so the markdown tables are the required table view.
SERIES_COLORS: tuple[str, ...] = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4")
SURFACE = "#fcfcfb"
TEXT_PRIMARY = "#0b0b0b"
TEXT_SECONDARY = "#52514e"
GRID = "#e4e3df"


def _figure_panel_values(
    s: dict[str, Any], kind: str, methods: tuple[str, ...]
) -> tuple[list[str], dict[str, list[float | None]]]:
    cond_names = [name for _i, name, _f, _l in CONDITIONS]
    labels = cond_names + ["real defects"]
    values: dict[str, list[float | None]] = {}
    for m in methods:
        row: list[float | None] = []
        if kind == "detect":
            res = s["detection"].get(m)
            ref = s["detectionRealDefects"].get(m)
            for c in cond_names:
                row.append(None if res is None else (res["perCondition"].get(c) or {}).get("hit0fp"))
            row.append(None if ref is None else ref.get("hit0fp"))
        else:
            res = s["rca"].get(m)
            ref = s["rcaRealDefects"].get(m)
            for c in cond_names:
                row.append(None if res is None else (res["perCondition"].get(c) or {}).get("lift"))
            row.append(None if ref is None else ref.get("lift"))
        values[m] = row
    return labels, values


def render_figure(s: dict[str, Any], figures_dir: Path) -> list[Path]:
    import matplotlib  # type: ignore[import-not-found]

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt  # type: ignore[import-not-found]

    figures_dir.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(2, 1, figsize=(11.0, 7.4), facecolor=SURFACE)
    panels = (
        ("detect", FIG_DETECT_METHODS, "(a) Detection Hit@0-FP", "Hit@0-FP"),
        ("rca", FIG_RCA_METHODS, "(b) RCA lift (AC@1 − sham bias)", "Lift (pp)"),
    )
    for ax, (kind, methods, title, ylabel) in zip(axes, panels):
        labels, values = _figure_panel_values(s, kind, methods)
        n_groups, n_series = len(labels), len(methods)
        width = 0.8 / n_series
        ax.set_facecolor(SURFACE)
        for k, m in enumerate(methods):
            xs = [g - 0.4 + width * (k + 0.5) for g in range(n_groups)]
            ys = [0.0 if v is None else float(v) * 100.0 for v in values[m]]
            bars = ax.bar(
                xs, ys, width=width, color=SERIES_COLORS[k], edgecolor=SURFACE, linewidth=1.5,
                label=METHOD_LABEL.get(m, m), zorder=3,
            )
            # texture marks the real-defect reference group (identity is never color-alone)
            bars[-1].set_hatch("////")
            for g, v in enumerate(values[m]):
                if v is None:
                    ax.text(xs[g], 0.5, "–", ha="center", va="bottom", fontsize=7, color=TEXT_SECONDARY)
        ax.axvline(n_groups - 1.5, color=TEXT_SECONDARY, linewidth=0.8, linestyle=(0, (2, 2)), zorder=2)
        ax.axhline(0.0, color=TEXT_SECONDARY, linewidth=0.8, zorder=2)
        ax.set_xticks(range(n_groups))
        ax.set_xticklabels(labels, fontsize=8, color=TEXT_PRIMARY, rotation=20, ha="right")
        ax.set_ylabel(ylabel, fontsize=9, color=TEXT_PRIMARY)
        ax.set_title(title, fontsize=10, color=TEXT_PRIMARY, loc="left", pad=22)
        ax.tick_params(axis="y", labelsize=8, colors=TEXT_SECONDARY)
        ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0)
        for spine in ("top", "right"):
            ax.spines[spine].set_visible(False)
        for spine in ("left", "bottom"):
            ax.spines[spine].set_color(GRID)
        if kind == "detect":
            ax.set_ylim(0, 105)
        # legend above the plot area so it never overlaps the bars
        ax.legend(
            fontsize=8, frameon=False, ncol=n_series, loc="lower left", bbox_to_anchor=(0.0, 1.0),
            borderaxespad=0.2, labelcolor=TEXT_PRIMARY,
        )
    fig.text(
        0.01, 0.005,
        "Injected faults vs. paired sham runs (same scenarios, same collection); hatched group = "
        "same method on the matched-collection real security defects of those scenarios.",
        fontsize=7.5, color=TEXT_SECONDARY,
    )
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    out = [figures_dir / "fig_chaos_control.pdf", figures_dir / "fig_chaos_control.png"]
    fig.savefig(out[0], facecolor=SURFACE)
    fig.savefig(out[1], dpi=300, facecolor=SURFACE)
    plt.close(fig)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--chaos-metadata", required=True)
    parser.add_argument("--chaos-metadata-matched", default=None)
    parser.add_argument("--chaos-exp-root", required=True)
    parser.add_argument("--ref-metadata", required=True)
    parser.add_argument("--ref-exp-root", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--figures-dir", default=None)
    parser.add_argument("--bootstrap-seed", type=int, default=20261201)
    args = parser.parse_args(argv)
    summary = run_eval(
        Path(args.chaos_metadata),
        Path(args.chaos_metadata_matched) if args.chaos_metadata_matched else None,
        Path(args.chaos_exp_root),
        Path(args.ref_metadata),
        Path(args.ref_exp_root),
        Path(args.runs_root),
        Path(args.out_dir),
        Path(args.figures_dir) if args.figures_dir else None,
        args.bootstrap_seed,
    )
    for key, v in summary["prereg"].items():
        print(f"{key}: {v['verdict']} - {v['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
