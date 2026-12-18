"""Derived-metrics engine for benchmark specification experiment directories.

Reads ONLY scores.jsonl + config.json + labels.json from an experiment
directory — never the corpus. This is the enforced proof of the benchmark specification
reproducibility rule: every derived metric below is recomputable offline,
so no detector ever needs re-running to produce new metrics.

Metric set per method (higher score = more anomalous):
- thresholds derived from control scores only, at the config FPR grid
  (default 0 / 1% / 5%): threshold(f) = max control for f=0, else the
  upper (1-f)-quantile of the sorted controls;
- hit@FPR over vulnerable windows + per-scenario detection (>= 2/3
  rounds) + per-round rates + seeded bootstrap CI over scenarios;
- ROC-AUC + seeded bootstrap CI;
- PR-AUC / average precision (grouped-ties, pile formula);
- best-F1 operating point — DIAGNOSTIC ONLY (its threshold sees case
  scores), flagged as such and never a headline number;
- per-scenario AUC, per-CWE and per-category aggregation via labels.json;
- pairwise McNemar tests between methods at their own zero-FP thresholds,
  Holm-corrected across the family.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import random

DEFAULT_FPR_GRID = (0.0, 0.01, 0.05)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def threshold_at_fpr(controls: list[float], fpr: float) -> float:
    """Largest tolerated control score at a given false-positive rate."""
    ordered = sorted(controls)
    if fpr <= 0.0:
        return ordered[-1]
    index = min(int((1.0 - fpr) * len(ordered)), len(ordered) - 1)
    return ordered[index]


def average_precision(case_scores: list[float], control_scores: list[float]) -> float:
    """Grouped-ties average precision (pile formula): labels are 1 for the
    vulnerable windows and 0 for the fixed controls; ties are cut as one
    group, so a tie group admits all its positives at the group precision."""
    total_pos = len(case_scores)
    if total_pos == 0 or len(control_scores) == 0:
        return 0.5
    counts: dict[float, list[int]] = defaultdict(lambda: [0, 0])  # score -> [cases, controls]
    for score in case_scores:
        counts[score][0] += 1
    for score in control_scores:
        counts[score][1] += 1
    seen_positives = 0
    seen_total = 0
    ap = 0.0
    for score in sorted(counts, reverse=True):
        cases, controls = counts[score]
        previous_recall = seen_positives / total_pos
        seen_positives += cases
        seen_total += cases + controls
        recall = seen_positives / total_pos
        precision = seen_positives / seen_total
        ap += (recall - previous_recall) * precision
    return ap


def mcnemar_exact(n01: int, n10: int) -> float:
    """Exact two-sided McNemar p-value on discordant counts (binomial n/2)."""
    total = n01 + n10
    if total == 0:
        return 1.0
    tail = sum(math.comb(total, k) for k in range(0, min(n01, n10) + 1))
    return min(1.0, 2.0 * tail / 2.0**total)


def holm_adjust(pvalues: dict[str, float]) -> dict[str, float]:
    """Holm step-down adjustment; returns adjusted p-values, monotone."""
    ordered = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(ordered)
    adjusted: dict[str, float] = {}
    running_max = 0.0
    for rank, (key, p) in enumerate(ordered):
        running_max = max(running_max, (m - rank) * p)
        adjusted[key] = min(1.0, running_max)
    return adjusted


def _numeric_scores(rows: list[dict[str, Any]], method: str, channel: str) -> list[float]:
    """Scores for one channel; non-numeric keys (schema violations or
    diagnostic fields) are skipped, never crashed on."""
    values: list[float] = []
    for row in rows:
        if row.get("channel") != channel:
            continue
        raw = (row.get("scores") or {}).get(method)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            values.append(float(raw))
    return values


def _per_scenario_hits(rows: list[dict[str, Any]], method: str, threshold: float) -> dict[str, list[int]]:
    hits: dict[str, list[int]] = defaultdict(list)
    for row in rows:
        if row["channel"] == "current":
            hits[row["scenarioId"]].append(1 if float(row["scores"][method]) > threshold else 0)
    return dict(hits)


def _bootstrap_hit_ci(per_scenario: dict[str, list[int]], rounds: int, seed: int) -> list[float]:
    rng = random.Random(seed)
    scenarios = sorted(per_scenario)
    rates: list[float] = []
    for _ in range(rounds):
        windows = [w for s in scenarios for w in per_scenario[scenarios[rng.randrange(len(scenarios))]]]
        if windows:
            rates.append(sum(windows) / len(windows))
    rates.sort()
    if not rates:
        return [0.0, 0.0]
    return [rates[int(0.025 * len(rates))], rates[min(int(0.975 * len(rates)), len(rates) - 1)]]


def _auc(vuln: list[float], fixed: list[float]) -> float:
    """Mann-Whitney AUC with average ranks for ties (same as the harness)."""
    paired = [(s, 1) for s in vuln] + [(s, 0) for s in fixed]
    paired.sort(key=lambda item: item[0])
    n_v, n_f = len(vuln), len(fixed)
    if n_v == 0 or n_f == 0:
        return 0.5
    rank_sum = 0.0
    i = 0
    while i < len(paired):
        j = i
        while j + 1 < len(paired) and paired[j + 1][0] == paired[i][0]:
            j += 1
        avg_rank = (i + j) / 2 + 1
        for k in range(i, j + 1):
            if paired[k][1] == 1:
                rank_sum += avg_rank
        i = j + 1
    return (rank_sum - n_v * (n_v + 1) / 2) / (n_v * n_f)


def _bootstrap_auc_ci(rows: list[dict[str, Any]], method: str, rounds: int, seed: int) -> list[float]:
    by_scenario: dict[str, dict[str, list[float]]] = defaultdict(lambda: {"current": [], "referenceFixed": []})
    for row in rows:
        raw = (row.get("scores") or {}).get(method)
        if not (isinstance(raw, (int, float)) and not isinstance(raw, bool)):
            continue
        by_scenario[row["scenarioId"]][row["channel"]].append(float(raw))
    scenarios = sorted(by_scenario)
    rng = random.Random(seed + 1)
    aucs: list[float] = []
    for _ in range(rounds):
        vuln: list[float] = []
        fixed: list[float] = []
        for _s in scenarios:
            pick = by_scenario[scenarios[rng.randrange(len(scenarios))]]
            vuln.extend(pick["current"])
            fixed.extend(pick["referenceFixed"])
        if vuln and fixed:
            aucs.append(_auc(vuln, fixed))
    aucs.sort()
    if not aucs:
        return [0.5, 0.5]
    return [aucs[int(0.025 * len(aucs))], aucs[min(int(0.975 * len(aucs)), len(aucs) - 1)]]


def evaluate_method(rows: list[dict[str, Any]], method: str, config: dict[str, Any]) -> dict[str, Any]:
    grid = [float(f) for f in config.get("fprGrid") or DEFAULT_FPR_GRID]
    rounds_n = int(config.get("bootstrapRounds") or 2000)
    seed = int(config.get("bootstrapSeed") or 20261119)
    cases = _numeric_scores(rows, method, "current")
    controls = _numeric_scores(rows, method, "referenceFixed")
    result: dict[str, Any] = {"method": method, "instances": len(cases)}
    thresholds: dict[str, float] = {}
    hits_per_fpr: dict[str, float] = {}
    per_scenario_main: dict[str, list[int]] = {}
    for fpr in grid:
        key = f"fpr{fpr:.2f}"
        threshold = threshold_at_fpr(controls, fpr)
        thresholds[key] = threshold
        per_scenario = _per_scenario_hits(rows, method, threshold)
        hits = [w for windows in per_scenario.values() for w in windows]
        hits_per_fpr[key] = sum(hits) / len(hits) if hits else 0.0
        if fpr == 0.0:
            per_scenario_main = per_scenario
    result["thresholds"] = thresholds
    result["hit"] = hits_per_fpr
    result["hitCI95"] = dict(
        zip(
            [f"fpr{f:.2f}" for f in grid],
            [_bootstrap_hit_ci(_per_scenario_hits(rows, method, thresholds[f"fpr{f:.2f}"]), rounds_n, seed) for f in grid],
        )
    )
    detected = {s: sum(v) * 2 >= len(v) for s, v in per_scenario_main.items()}
    result["scenariosDetected"] = sum(1 for v in detected.values() if v)
    result["scenariosTotal"] = len(detected)
    result["perScenarioDetected"] = {s: bool(v) for s, v in detected.items()}
    result["perRoundHit"] = {
        f"r{r}": (
            sum(1 for row in rows if row["channel"] == "current" and int(row["round"]) == r and float(row["scores"][method]) > thresholds["fpr0.00"])
            / max(1, sum(1 for row in rows if row["channel"] == "current" and int(row["round"]) == r))
        )
        for r in sorted({int(row["round"]) for row in rows})
    }
    result["auc"] = _auc(cases, controls)
    result["aucCI95"] = _bootstrap_auc_ci(rows, method, rounds_n, seed)
    result["prAuc"] = average_precision(cases, controls)
    result["bestF1Diagnostic"] = best_f1(cases, controls)
    return result


def best_f1(cases: list[float], controls: list[float]) -> dict[str, Any]:
    """Diagnostic sweep: the best-F1 cut over the pooled score ranking.
    The threshold here sees case scores — diagnostic only (benchmark specification)."""
    total_pos = len(cases)
    if total_pos == 0 or not controls:
        return {"f1": 0.0, "precision": 0.0, "recall": 0.0, "diagnosticOnly": True}
    thresholds = sorted(set(cases), reverse=True)
    best = {"f1": -1.0, "precision": 0.0, "recall": 0.0, "diagnosticOnly": True}
    for threshold in thresholds:
        tp = sum(1 for s in cases if s >= threshold)
        fp = sum(1 for s in controls if s >= threshold)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / total_pos
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        if f1 > best["f1"]:
            best = {"f1": f1, "precision": precision, "recall": recall, "threshold": threshold, "diagnosticOnly": True}
    return best


def pairwise_mcnemar(rows: list[dict[str, Any]], methods: list[str], config: dict[str, Any]) -> list[dict[str, Any]]:
    """Paired tests at each method's own zero-FP threshold, Holm-corrected."""
    ordered = sorted(rows, key=lambda row: str(row["instanceId"]))
    thresholds = {
        method: threshold_at_fpr(_numeric_scores(ordered, method, "referenceFixed"), 0.0)
        for method in methods
    }
    hits = {
        method: [
            float(row["scores"][method]) > thresholds[method]
            for row in ordered
            if row["channel"] == "current"
            and isinstance((row.get("scores") or {}).get(method), (int, float))
            and not isinstance((row.get("scores") or {}).get(method), bool)
        ]
        for method in methods
    }
    pairs: dict[str, float] = {}
    details: list[dict[str, Any]] = []
    for i, a in enumerate(methods):
        for b in methods[i + 1 :]:
            n01 = sum(1 for x, y in zip(hits[a], hits[b]) if x and not y)
            n10 = sum(1 for x, y in zip(hits[a], hits[b]) if y and not x)
            pairs[f"{a}>{b}"] = mcnemar_exact(n01, n10)
            details.append({"pair": f"{a} vs {b}", "n01": n01, "n10": n10, "pRaw": pairs[f"{a}>{b}"]})
    adjusted = holm_adjust(pairs)
    for detail in details:
        a, b = detail["pair"].split(" vs ")
        detail["pHolm"] = adjusted[f"{a}>{b}"]
    return details


def label_aggregations(per_method: dict[str, dict[str, Any]], labels: dict[str, Any]) -> dict[str, Any]:
    """Per-CWE and per-category scenario aggregation at the zero-FP cut."""
    out: dict[str, Any] = {}
    for dimension in ("cwe", "category"):
        groups: dict[str, set[str]] = defaultdict(set)
        for scenario, entry in labels.items():
            values = entry.get(dimension) or []
            if isinstance(values, str):
                values = [values]
            for value in values:
                groups[str(value)].add(scenario)
        per_method_agg: dict[str, Any] = {}
        for method, result in per_method.items():
            detected = result.get("perScenarioDetected") or {}
            per_method_agg[method] = {
                group: {
                    "detected": sum(1 for s in scenarios if detected.get(s)),
                    "total": len(scenarios),
                }
                for group, scenarios in sorted(groups.items())
            }
        out[dimension] = per_method_agg
    return out


# ------------------------------------------------------- D4 ranking family
#
# The "d4-rca" family stores scores[method] = {service: score} per window
# (the LLM pick as a 1.0/0.0 service vector); AC@k is recomputed offline
# from scores + config + labels alone. Metric definitions verbatim from
# RCAEval §4.2: AC@k = mean over fault cases of |top-k ∩ target| /
# min(k, |target|); Avg@5 = mean(AC@1..AC@5). Ties break deterministically
# by (-score, service name). Pick-only methods (the LLM emits one forced
# choice) have no defined top-k beyond k = 1 and report None there.


def d4_window_ac(row: dict[str, Any], method: str, k: int, pick_only: bool) -> float | None:
    if pick_only and k > 1:
        return None
    target = set((row.get("diagnostics") or {}).get("target") or [])
    scores = (row.get("scores") or {}).get(method) or {}
    if not target and scores:
        # T4-bridge fallback (benchmark specification: recomputable from scores + labels):
        # resolve the row's component against the scored services themselves
        # (the candidate universe is exactly the vector's keys)
        # derive_metrics is a standalone script (no package imports by
        # design) — bootstrap the repo root for this one lazy import
        import sys as _sys  # noqa: PLC0415
        from pathlib import Path as _Path  # noqa: PLC0415

        _root = str(_Path(__file__).resolve().parents[2])
        if _root not in _sys.path:
            _sys.path.insert(0, _root)
        from benchmark.detection.d4_rca import resolve_target  # noqa: PLC0415 - single source of the alias truth

        component = str(row.get("component") or "")
        if component:
            target = resolve_target(sorted(scores), component)
    ranked = sorted(scores, key=lambda s: (-float(scores[s]), s))[:k]
    if not target:
        return 0.0  # unresolved-target windows stay in the denominator
    hits = sum(1 for service in ranked if service in target)
    return hits / min(k, len(target))


def d4_ac_at_k(rows: list[dict[str, Any]], method: str, k: int, pick_only: bool) -> float | None:
    defined: list[float] = []
    for row in rows:
        value = d4_window_ac(row, method, k, pick_only)
        if value is not None:
            defined.append(value)
    return sum(defined) / len(defined) if defined else None


def _bootstrap_ac_ci(per_scenario: dict[str, list[float]], config: dict[str, Any]) -> list[float]:
    rounds = int(config.get("bootstrapRounds") or 2000)
    seed = int(config.get("bootstrapSeed") or 20261119)
    rng = random.Random(seed + 2)
    scenarios = sorted(per_scenario)
    means: list[float] = []
    for _ in range(rounds):
        windows = [
            value
            for _s in scenarios
            for value in per_scenario[scenarios[rng.randrange(len(scenarios))]]
        ]
        if windows:
            means.append(sum(windows) / len(windows))
    means.sort()
    if not means:
        return [0.0, 0.0]
    return [means[int(0.025 * len(means))], means[min(int(0.975 * len(means)), len(means) - 1)]]


def d4_pairwise_mcnemar(
    vuln_rows: list[dict[str, Any]], methods: list[str], pick_only: set[str]
) -> list[dict[str, Any]]:
    """Paired AC@1 hit tests between methods on the same windows, Holm-corrected."""
    ordered = sorted(vuln_rows, key=lambda row: str(row["instanceId"]))
    hits = {
        method: [
            1 if (d4_window_ac(row, method, 1, method in pick_only) or 0.0) >= 1.0 else 0
            for row in ordered
        ]
        for method in methods
    }
    pairs: dict[str, float] = {}
    details: list[dict[str, Any]] = []
    for i, a in enumerate(methods):
        for b in methods[i + 1 :]:
            n01 = sum(1 for x, y in zip(hits[a], hits[b]) if x and not y)
            n10 = sum(1 for x, y in zip(hits[a], hits[b]) if y and not x)
            pairs[f"{a}>{b}"] = mcnemar_exact(n01, n10)
            details.append({"pair": f"{a} vs {b}", "n01": n01, "n10": n10, "pRaw": pairs[f"{a}>{b}"]})
    adjusted = holm_adjust(pairs)
    for detail in details:
        a, b = detail["pair"].split(" vs ")
        detail["pHolm"] = adjusted[f"{a}>{b}"]
    return details


def d4_label_aggregations(per_method: dict[str, dict[str, Any]], labels: dict[str, Any]) -> dict[str, Any]:
    """Per-CWE and per-category scenario aggregation of the located flag."""
    out: dict[str, Any] = {}
    for dimension in ("cwe", "category"):
        groups: dict[str, set[str]] = defaultdict(set)
        for scenario, entry in labels.items():
            values = entry.get(dimension) or []
            if isinstance(values, str):
                values = [values]
            for value in values:
                groups[str(value)].add(scenario)
        per_method_agg: dict[str, Any] = {}
        for method, result in per_method.items():
            located = result.get("perScenarioLocated") or {}
            per_method_agg[method] = {
                group: {
                    "located": sum(1 for s in scenarios if located.get(s)),
                    "total": len(scenarios),
                }
                for group, scenarios in sorted(groups.items())
            }
        out[dimension] = per_method_agg
    return out


def derive_d4(
    exp_dir: Path,
    config: dict[str, Any],
    labels: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Offline metrics for the D4 ranking family (benchmark specification), scores-only."""
    methods = [str(m) for m in config.get("methods") or []]
    pick_only = {str(m) for m in config.get("pickOnlyMethods") or ()}
    ks = (1, 2, 3, 4, 5)
    vuln = [row for row in rows if row.get("channel") == "current"]
    fixed = [row for row in rows if row.get("channel") == "referenceFixed"]
    per_method: dict[str, Any] = {}
    for method in methods:
        is_pick = method in pick_only
        entry: dict[str, Any] = {"method": method, "vulnerableWindows": len(vuln)}
        for k in ks:
            entry[f"ac@{k}"] = d4_ac_at_k(vuln, method, k, is_pick)
        defined: list[float] = []
        for k in ks:
            value = entry[f"ac@{k}"]
            if value is not None:
                defined.append(value)
        entry["avg@5"] = sum(defined) / len(defined) if defined else None
        per_scenario: dict[str, list[float]] = {}
        for row in vuln:
            value = d4_window_ac(row, method, 1, is_pick)
            per_scenario.setdefault(str(row["scenarioId"]), []).append(value if value is not None else 0.0)
        entry["perScenarioAc1"] = {s: sum(v) / len(v) for s, v in per_scenario.items()}
        entry["perScenarioLocated"] = {s: sum(v) * 2 >= len(v) for s, v in per_scenario.items()}
        entry["scenariosLocated"] = sum(1 for v in entry["perScenarioLocated"].values() if v)
        entry["scenariosTotal"] = len(per_scenario)
        entry["ac1CI95"] = _bootstrap_ac_ci(per_scenario, config)
        if fixed:
            fvals = [d4_window_ac(row, method, 1, is_pick) or 0.0 for row in fixed]
            entry["fixedAc1Diagnostic"] = sum(fvals) / len(fvals)
        per_method[method] = entry
    pairwise = d4_pairwise_mcnemar(vuln, methods, pick_only)
    unresolved = sum(1 for row in rows if not (row.get("diagnostics") or {}).get("target"))
    full = {
        "generatedAt": _now(),
        "expId": exp_dir.name,
        "family": "d4-rca",
        "protocol": {
            "metric": "RCAEval AC@k = |top-k ∩ target| / min(k, |target|); Avg@5 = mean(AC@1..AC@5)",
            "headlineWindows": "vulnerable; fixed-window AC@1 is a localization-bias diagnostic",
            "tieBreak": "(-score, service name)",
            "unresolvedTargetWindows": unresolved,
            "bootstrapRounds": config.get("bootstrapRounds"),
            "bootstrapSeed": config.get("bootstrapSeed"),
            "note": "pairwise McNemar on AC@1 hits, Holm-corrected; scores-only recompute",
        },
        "methods": per_method,
        "pairwise": pairwise,
        "aggregations": d4_label_aggregations(per_method, labels),
    }
    lines = [
        "# D4 derived metrics (benchmark specification scores-only recompute, RCAEval AC@k)",
        "",
        f"Generated {_now()} from {exp_dir.name}/scores.jsonl ({len(rows)} windows, "
        f"{len(vuln)} vulnerable); AC@k per RCAEval §4.2; fixed-window AC@1 = localization-bias diagnostic.",
        "",
        "| method | AC@1 | 95% CI | AC@3 | Avg@5 | fixed AC@1 (bias) | scenarios located |",
        "|---|---|---|---|---|---|---|",
    ]
    for method in methods:
        result = per_method[method]
        ac1, ac3, avg5 = result["ac@1"], result["ac@3"], result["avg@5"]
        ci = result["ac1CI95"]
        bias = result.get("fixedAc1Diagnostic")
        lines.append(
            f"| {method} | {'n/a' if ac1 is None else f'{ac1:.1%}'} | {ci[0]:.1%}–{ci[1]:.1%} "
            f"| {'n/a' if ac3 is None else f'{ac3:.1%}'} | {'n/a' if avg5 is None else f'{avg5:.1%}'} "
            f"| {'n/a' if bias is None else f'{bias:.1%}'} "
            f"| {result['scenariosLocated']}/{result['scenariosTotal']} |"
        )
    lines.append("")
    (exp_dir / "metrics" / "full.json").write_text(json.dumps(full, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (exp_dir / "metrics" / "headline.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return full


# ---------------------------------------------------- D3 classification family
#
# scores[method] = {class: score} per window; argmax (alphabetical tie-break)
# is the prediction; empty dicts are no-prediction. Truth = the row's
# diagnostics.primaryCwe (the atom carries its own label, so the recompute
# needs nothing else).


def d3_prediction(row: dict[str, Any], method: str) -> str:
    scores: dict[str, Any] = (row.get("scores") or {}).get(method) or {}
    if not scores:
        return ""
    return str(sorted(scores, key=lambda c: (-float(scores[c]), c))[0])


def macro_f1(truth: list[str], predicted: list[str]) -> dict[str, Any]:
    """Macro-F1 over classes present in the pooled truth (a class never
    predicted scores F1 = 0 and still counts, per the scarce-label protocol);
    returns the macro value, per-class F1/support, and the confusion matrix
    over the pooled class set."""
    class_set = sorted(set(truth))
    index = {c: i for i, c in enumerate(class_set)}
    matrix = [[0] * len(class_set) for _ in class_set]
    for true_label, pred in zip(truth, predicted):
        if pred and pred in index and true_label in index:
            matrix[index[true_label]][index[pred]] += 1
    per_class: dict[str, dict[str, Any]] = {}
    f1s: list[float] = []
    for c in class_set:
        i = index[c]
        tp = matrix[i][i]
        fp = sum(matrix[j][i] for j in range(len(class_set))) - tp
        fn = sum(matrix[i]) - tp
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[c] = {
            "f1": f1,
            "precision": precision,
            "recall": recall,
            "support": sum(matrix[i]),
        }
        f1s.append(f1)
    return {
        "macroF1": sum(f1s) / len(f1s) if f1s else 0.0,
        "perClass": per_class,
        "confusion": {c: {p: n for p, n in zip(class_set, row) if n} for c, row in zip(class_set, matrix)},
        "classes": class_set,
    }


def derive_d3(
    exp_dir: Path,
    config: dict[str, Any],
    labels: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    methods = [str(m) for m in config.get("methods") or []]
    ordered = sorted(rows, key=lambda r: str(r["instanceId"]))
    truth = [str(row.get("diagnostics", {}).get("primaryCwe") or "") for row in ordered]
    zero_support = sum(1 for row in ordered if row.get("diagnostics", {}).get("foldZeroTrainSupport"))
    per_method: dict[str, Any] = {}
    correct_by_method: dict[str, list[int]] = {}
    for method in methods:
        predicted = [d3_prediction(row, method) for row in ordered]
        correct = [1 if p == t and p else 0 for p, t in zip(predicted, truth)]
        correct_by_method[method] = correct
        entry = macro_f1(truth, predicted)
        entry.update(
            {
                "method": method,
                "windows": len(ordered),
                "accuracy": sum(correct) / len(correct) if correct else 0.0,
                "noPrediction": sum(1 for p in predicted if not p),
                "windowsCorrect": sum(correct),
                "perScenarioCorrect": {
                    scenario: {
                        "correct": sum(
                            1 for row, hit in zip(ordered, correct) if row["scenarioId"] == scenario and hit
                        ),
                        "windows": sum(1 for row in ordered if row["scenarioId"] == scenario),
                    }
                    for scenario in sorted({row["scenarioId"] for row in ordered})
                },
            }
        )
        per_method[method] = entry
    pairwise = d3_pairwise_mcnemar(methods, correct_by_method)
    scenario_labels = {
        scenario: entry
        for scenario, entry in labels.items()
        if isinstance(entry, dict)
    }
    multi_label = sum(1 for entry in scenario_labels.values() if len(entry.get("cwe") or []) > 1)
    full: dict[str, Any] = {
        "generatedAt": _now(),
        "expId": exp_dir.name,
        "family": "d3-classify",
        "protocol": {
            "metric": "macro-F1 over pooled LOSO predictions; classes present in truth only; never-predicted classes count F1=0",
            "losoFolds": len({row["scenarioId"] for row in ordered}),
            "windows": len(ordered),
            "windowsWithZeroTrainSupport": zero_support,
            "multiLabelScenarios": multi_label,
            "tieBreak": "(-score, class name)",
            "note": "scores-only recompute; pairwise McNemar on per-window correct/incorrect, Holm-corrected",
        },
        "methods": per_method,
        "pairwise": pairwise,
    }
    lines = [
        "# D3 derived metrics (benchmark specification scores-only recompute, primary-CWE LOSO)",
        "",
        f"Generated {_now()} from {exp_dir.name}/scores.jsonl ({len(ordered)} windows, "
        f"{full['protocol']['losoFolds']} LOSO folds, {len(set(truth))} classes in truth, "
        f"{zero_support} windows whose tested class has zero training support); macro-F1 primary.",
        "",
        "| method | macro-F1 | accuracy | windows correct | no-prediction | classes>0 F1 |",
        "|---|---|---|---|---|---|",
    ]
    for method in methods:
        entry = per_method[method]
        positive = sum(1 for c in entry["classes"] if entry["perClass"][c]["f1"] > 0)
        lines.append(
            f"| {method} | {entry['macroF1']:.3f} | {entry['accuracy']:.1%} "
            f"| {entry['windowsCorrect']}/{entry['windows']} | {entry['noPrediction']} | {positive}/{len(entry['classes'])} |"
        )
    lines.append("")
    (exp_dir / "metrics" / "full.json").write_text(json.dumps(full, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (exp_dir / "metrics" / "headline.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return full


def d3_pairwise_mcnemar(
    methods: list[str], correct_by_method: dict[str, list[int]]
) -> list[dict[str, Any]]:
    pairs: dict[str, float] = {}
    details: list[dict[str, Any]] = []
    for i, a in enumerate(methods):
        for b in methods[i + 1 :]:
            hits_a = correct_by_method.get(a) or []
            hits_b = correct_by_method.get(b) or []
            n01 = sum(1 for x, y in zip(hits_a, hits_b) if x and not y)
            n10 = sum(1 for x, y in zip(hits_a, hits_b) if y and not x)
            pairs[f"{a}>{b}"] = mcnemar_exact(n01, n10)
            details.append({"pair": f"{a} vs {b}", "n01": n01, "n10": n10, "pRaw": pairs[f"{a}>{b}"]})
    adjusted = holm_adjust(pairs)
    for detail in details:
        a, b = detail["pair"].split(" vs ")
        detail["pHolm"] = adjusted[f"{a}>{b}"]
    return details


def derive(exp_dir: Path) -> dict[str, Any]:
    config = json.loads((exp_dir / "config.json").read_text(encoding="utf-8"))
    labels = json.loads((exp_dir / "labels.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (exp_dir / "scores.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    if str(config.get("family")) == "d4-rca":
        return derive_d4(exp_dir, config, labels, rows)
    if str(config.get("family")) == "d3-classify":
        return derive_d3(exp_dir, config, labels, rows)
    methods = [m for m in config.get("methods") or [] if m != "floor"]
    extra = sorted(
        {
            m
            for row in rows
            for m, v in row.get("scores", {}).items()
            if m not in methods and m != "floor" and isinstance(v, (int, float)) and not isinstance(v, bool)
        }
    )
    methods = methods + extra
    # only methods with both cases and controls are evaluable; config may
    # declare methods a given experiment never scored
    methods = [
        m for m in methods
        if _numeric_scores(rows, m, "current") and _numeric_scores(rows, m, "referenceFixed")
    ]

    per_method = {method: evaluate_method(rows, method, config) for method in methods}
    floor_present = any("floor" in row.get("scores", {}) for row in rows)
    if floor_present:
        per_method["floor"] = evaluate_method(rows, "floor", config)
    pairwise = pairwise_mcnemar(rows, methods, config)
    full = {
        "generatedAt": _now(),
        "expId": exp_dir.name,
        "protocol": {
            "fprGrid": config.get("fprGrid") or list(DEFAULT_FPR_GRID),
            "bootstrapRounds": config.get("bootstrapRounds"),
            "bootstrapSeed": config.get("bootstrapSeed"),
            "note": "thresholds from control scores only; bestF1 is diagnostic-only; pairwise McNemar Holm-corrected",
        },
        "methods": per_method,
        "pairwise": pairwise,
        "aggregations": label_aggregations(per_method, labels),
    }
    lines = [
        "# Derived metrics (benchmark specification scores-only recompute)",
        "",
        f"Generated {_now()} from {exp_dir.name}/scores.jsonl ({len(rows)} windows); "
        "thresholds from control data only; bestF1 diagnostic-only.",
        "",
        "| method | hit@0FP | 95% CI | hit@1%FP | hit@5%FP | AUC | PR-AUC | scenarios |",
        "|---|---|---|---|---|---|---|---|",
    ]
    order = list(methods) + (["floor"] if floor_present else [])
    for method in order:
        result = per_method[method]
        ci = result["hitCI95"]["fpr0.00"]
        lines.append(
            f"| {method} | {result['hit']['fpr0.00']:.1%} | {ci[0]:.1%}–{ci[1]:.1%} "
            f"| {result['hit']['fpr0.01']:.1%} | {result['hit']['fpr0.05']:.1%} "
            f"| {result['auc']:.3f} | {result['prAuc']:.3f} "
            f"| {result['scenariosDetected']}/{result['scenariosTotal']} |"
        )
    lines.append("")
    (exp_dir / "metrics" / "full.json").write_text(json.dumps(full, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (exp_dir / "metrics" / "headline.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return full


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="derive_metrics")
    parser.add_argument("--exp", required=True, help="benchmark specification experiment directory")
    args = parser.parse_args(argv)
    full = derive(Path(args.exp))
    print(json.dumps({"expId": full["expId"], "methods": list(full["methods"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
