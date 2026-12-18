"""D2: single-channel unsupervised window detection (benchmark specification T2 headline).

For every run, the baseline segment is [RUN_START, TRIGGER_START) of its own
run (post-provision, so provisioning never enters any window) and the scored
window is [TRIGGER_START, TRIGGER_END]. No other run's data is touched — that
is the whole point of the T2 protocol; fixed-channel windows only ever appear
as clean controls for false-positive control, never as a comparison source.

Methods (benchmark specification):

- D2a  novel-template burst: trigger-window templates absent from the
       self-baseline template set, infra plumbing excluded (D1 policy);
- D2b  per-template frequency shift: exact Poisson tail per baseline template
       scaled by window-duration ratio, BH-corrected; score = templates with
       q < 0.05;
- D2c  host-scope variant of D2a over the pack-time host slices;
- D2d  metrics z-score: per-container memory/CPU in the trigger window vs
       the baseline segment's mean/std — structurally vacuous on the current
       corpus (the per-run stats collector only starts ~2s before the trigger
       because compose logs backfill but stats cannot), kept for the protocol;
       its working variants are d2d_intra_mem/cpu (growth inside the window,
       no baseline) and d2d_host (z-score over the resident collector's
       docker-stats slices, which DO cover the pre-trigger segment);
- floor: raw trigger-window line count (unnumbered reference line);
- oracle: the T1 dual-channel template diff (D1 policy) reported per scenario
       — what a method could see if it were allowed to compare channels.

Frozen evaluation (benchmark specification): headline = hit-rate @ zero false positives over
all fixed clean windows; also AUC and hit-rate @ FPR=5%; thresholds come from
control scores only; per-scenario detection = >= 2/3 rounds hit; bootstrap
CI over scenarios (seeded).

Runs on the lab host where the corpus lives:

    python3 benchmark/detection/d2_single_channel.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --host-slices .runtime/dataset-40/host-slices \
        --out .runtime/dataset-40/d2
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import random
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    builtin_template,
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

BOOTSTRAP_ROUNDS = 2000
BOOTSTRAP_SEED = 20261119
METHODS = ("d2a", "d2b", "d2c", "d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host", "floor")
STATS_NUM_RE = re.compile(r"^([\d.]+)\s*(B|KiB|MiB|GiB|TiB)$")
UNIT_TO_MIB = {"B": 1 / 1024 / 1024, "KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0, "TiB": 1024 * 1024.0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# ----------------------------------------------------------------- features


def segment_lines(run_dir: Path, start: str, end: str, exclude: bool = True) -> list[tuple[str, str]]:
    """(service, line) pairs with docker timestamp in [start, end]."""
    start_at = _iso(start)
    end_at = _iso(end)
    pairs: list[tuple[str, str]] = []
    logs_dir = run_dir / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        if exclude and service in DEFAULT_EXCLUDED_SERVICES:
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start_at <= stamp <= end_at):
                continue
            pairs.append((service, raw))
    return pairs


def d2a_score(
    run_dir: Path,
    run_start: str,
    trigger_start: str,
    trigger_end: str,
    baseline_end: str | None = None,
) -> dict[str, Any]:
    baseline_end = baseline_end or trigger_start
    baseline_pairs = segment_lines(run_dir, run_start, baseline_end)
    baseline = {extract_template(line) for _, line in baseline_pairs}
    trigger_counter: Counter[str] = Counter()
    trigger_lines = 0
    for _, line in segment_lines(run_dir, trigger_start, trigger_end):
        trigger_counter[extract_template(line)] += 1
        trigger_lines += 1
    novel = {t: c for t, c in trigger_counter.items() if t not in baseline}
    if not baseline:
        return {  # an empty baseline cannot establish novelty — score 0, flagged
            "d2a": 0.0,
            "floor": float(trigger_lines),
            "baselineTemplates": 0,
            "baselineLines": len(baseline_pairs),
            "novelLines": 0,
            "novelTop": [],
            "noBaseline": True,
        }
    return {
        "d2a": float(len(novel)),
        "floor": float(trigger_lines),
        "baselineTemplates": len(baseline),
        "baselineLines": len(baseline_pairs),
        "novelLines": sum(novel.values()),
        "novelTop": sorted(novel.items(), key=lambda kv: -kv[1])[:5],
    }


def _poisson_tail_p(k: int, lam: float) -> float:
    """Exact P(X >= k) for X ~ Poisson(lam) by upward summation from k."""
    if lam <= 0:
        return 0.0 if k > 0 else 1.0
    term = math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1))  # P(X = k)
    total = term
    j = k
    while term > 1e-16 and j < k + 100000:
        j += 1
        term *= lam / j
        total += term
    return min(1.0, total)


def d2b_score(
    run_dir: Path,
    run_start: str,
    trigger_start: str,
    trigger_end: str,
    baseline_end: str | None = None,
) -> dict[str, Any]:
    start_at, trig_at, end_at = _iso(run_start), _iso(trigger_start), _iso(trigger_end)
    baseline_end_at = _iso(baseline_end) if baseline_end else trig_at
    baseline_dur = max((baseline_end_at - start_at).total_seconds(), 1.0)
    trigger_dur = max((end_at - trig_at).total_seconds(), 1.0)
    ratio = baseline_dur / trigger_dur
    baseline_counter: Counter[str] = Counter()
    for _, line in segment_lines(run_dir, run_start, baseline_end_at.isoformat()):
        baseline_counter[extract_template(line)] += 1
    trigger_counter: Counter[str] = Counter()
    for _, line in segment_lines(run_dir, trigger_start, trigger_end):
        trigger_counter[extract_template(line)] += 1
    pvals: list[float] = []
    for template, base_count in baseline_counter.items():
        lam = base_count / ratio  # expected count in the shorter trigger window
        observed = trigger_counter.get(template, 0)
        if observed <= lam:
            continue  # only upward shifts are anomalies
        pvals.append(_poisson_tail_p(observed, lam))
    score = 0.0
    if pvals:
        m = len(pvals)
        ordered = sorted(pvals)
        adjusted: list[float] = []
        running = 1.0
        for i in range(m - 1, -1, -1):
            running = min(running, ordered[i] * m / (i + 1))
            adjusted.append(running)
        # adjusted is in reverse rank order; q for sorted position i is the tail
        score = float(sum(1 for i in range(m) if adjusted[m - 1 - i] <= 0.05))
    return {"d2b": score, "shiftedTemplatesConsidered": len(pvals)}


def _parse_mib(field: str) -> float | None:
    match = STATS_NUM_RE.match(field.strip())
    if not match:
        return None
    return float(match.group(1)) * UNIT_TO_MIB[match.group(2)]


def d2d_score(run_dir: Path, run_start: str, trigger_start: str, trigger_end: str) -> dict[str, Any]:
    path = run_dir / "evidence" / "metrics.jsonl"
    if not path.exists():
        return {"d2d": 0.0, "metricsSamples": 0}
    start_at, trig_at, end_at = _iso(run_start), _iso(trigger_start), _iso(trigger_end)
    # The collector's forced end-of-window stats sample records its timestamp
    # AFTER the docker-stats call returns, i.e. slightly past TRIGGER_END;
    # extend the scored window by a fixed grace so that sample counts (still
    # post-provision marker-based, no leakage).
    metrics_end = end_at + timedelta(seconds=15)
    baseline: dict[str, list[float]] = {}
    trigger: dict[str, list[tuple[float, float]]] = {}
    samples = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        collected = _iso(str(payload.get("collectedAt") or ""))
        for container in payload.get("containers", []):
            name = str(container.get("Name") or "")
            if name in DEFAULT_EXCLUDED_SERVICES:
                continue
            used = _parse_mib(str(container.get("MemUsage", "").split("/")[0].strip()))
            cpu_text = str(container.get("CPUPerc", "")).replace("%", "").strip()
            try:
                cpu = float(cpu_text)
            except ValueError:
                cpu = 0.0
            if used is None:
                continue
            samples += 1
            if start_at <= collected < trig_at:
                baseline.setdefault(name, []).append(used)
            elif trig_at <= collected <= metrics_end:
                trigger.setdefault(name, []).append((used, cpu))
    best_z = 0.0
    for name, points in trigger.items():
        history = baseline.get(name, [])
        if len(history) < 2:
            continue
        mean = sum(history) / len(history)
        var = sum((x - mean) ** 2 for x in history) / (len(history) - 1)
        std = math.sqrt(var)
        std_eff = max(std, 0.05 * abs(mean), 1.0)  # variance floor, see d2d_host
        for used, _cpu in points:
            best_z = max(best_z, (used - mean) / std_eff)
    return {"d2d": float(best_z), "metricsSamples": samples}


def _host_template(line: str) -> str:
    """Template a host-collect envelope by its record content: journald lines
    template the MESSAGE (the volatile envelope fields would otherwise mask
    the signal), everything else templates the record dump."""
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return builtin_template(line)
    record = payload.get("record")
    if isinstance(record, dict) and isinstance(record.get("MESSAGE"), str):
        return builtin_template(record["MESSAGE"])
    return builtin_template(json.dumps(record, sort_keys=True))


def d2d_intra_scores(run_dir: Path, trigger_start: str, trigger_end: str) -> dict[str, Any]:
    """Intra-window growth: per-container memory/CPU change across the scored
    window, no baseline needed. The per-run stats collector only starts once
    provisioning completes (~2s before the trigger — compose logs backfill,
    stats cannot), so a pre-trigger per-run baseline does not exist in this
    corpus; growth inside the window still separates ramping defects."""
    path = run_dir / "evidence" / "metrics.jsonl"
    if not path.exists():
        return {"d2d_intra_mem": 0.0, "d2d_intra_cpu": 0.0}
    trig_at, end_at = _iso(trigger_start), _iso(trigger_end)
    end_grace = end_at + timedelta(seconds=15)
    series: dict[str, list[tuple[float, float]]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        collected = _iso(str(payload.get("collectedAt") or ""))
        if not (trig_at <= collected <= end_grace):
            continue
        for container in payload.get("containers", []):
            name = str(container.get("Name") or "")
            if name in DEFAULT_EXCLUDED_SERVICES:
                continue
            used = _parse_mib(str(container.get("MemUsage", "").split("/")[0].strip()))
            cpu_text = str(container.get("CPUPerc", "")).replace("%", "").strip()
            try:
                cpu = float(cpu_text)
            except ValueError:
                cpu = 0.0
            if used is not None:
                series.setdefault(name, []).append((used, cpu))
    best_mem = 0.0
    best_cpu = 0.0
    for points in series.values():
        if len(points) < 2:
            continue
        mems = [p[0] for p in points]
        cpus = [p[1] for p in points]
        best_mem = max(best_mem, max(mems) - min(mems))
        best_cpu = max(best_cpu, max(cpus) - min(cpus))
    return {"d2d_intra_mem": float(best_mem), "d2d_intra_cpu": float(best_cpu)}


def d2d_host_score(slice_dir: Path, run_start: str, trigger_start: str, trigger_end: str, instance_id: str) -> dict[str, Any]:
    """Project-scoped metrics z-score over the resident collector's
    docker-stats envelopes sliced per run: the resident cadence covers the
    whole run, so a real pre-trigger baseline exists (unlike per-run stats).
    Containers are filtered to this run's compose project — the host records
    every container on the machine, and neighbor-stack noise would otherwise
    set the false-positive bar for unrelated scenarios."""
    stats_path = slice_dir / "docker-stats.jsonl"
    if not stats_path.exists():
        return {"d2d_host": 0.0, "hostStatsBaseline": 0, "hostStatsTrigger": 0}
    project_prefix = f"oa-experiment-{instance_id}"
    trig_at, end_at = _iso(trigger_start), _iso(trigger_end)
    # RUN_START precedes provisioning, so a full-segment baseline is ~90%
    # provisioning ramp (containers climbing from 0 to steady state); use the
    # last 45s before the trigger as a post-ramp approximation until the
    # collection layer gains an explicit settle marker.
    ramp_start = trig_at - timedelta(seconds=45)
    end_grace = end_at + timedelta(seconds=15)
    baseline: dict[str, list[float]] = {}
    trigger: dict[str, list[float]] = {}
    for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        collected = _iso(str(payload.get("collectedAt") or ""))
        record = payload.get("record") or {}
        for container in record.get("containers", []):
            name = str(container.get("Name") or "")
            if project_prefix not in name:
                continue
            used = _parse_mib(str(container.get("MemUsage", "").split("/")[0].strip()))
            if used is None:
                continue
            if ramp_start <= collected < trig_at:
                baseline.setdefault(name, []).append(used)
            elif trig_at <= collected <= end_grace:
                trigger.setdefault(name, []).append(used)
    best_z = 0.0
    for name, points in trigger.items():
        history = baseline.get(name, [])
        if len(history) < 2:
            continue
        mean = sum(history) / len(history)
        var = sum((x - mean) ** 2 for x in history) / (len(history) - 1)
        std = math.sqrt(var)
        # robustified z with a variance floor: GiB-scale containers report
        # float-stable values whose sample std can be ~1e-12, producing
        # astronomically large pseudo-z from pure rounding noise
        std_eff = max(std, 0.05 * abs(mean), 1.0)
        for used in points:
            best_z = max(best_z, (used - mean) / std_eff)
    return {
        "d2d_host": float(best_z),
        "hostStatsBaseline": sum(len(v) for v in baseline.values()),
        "hostStatsTrigger": sum(len(v) for v in trigger.values()),
    }
def d2c_score(slice_dir: Path, run_start: str, trigger_start: str, trigger_end: str) -> dict[str, Any]:
    if not slice_dir.is_dir():
        return {"d2c": 0.0, "hostBaselineTemplates": 0, "hostTriggerLines": 0}
    start_at, trig_at, end_at = _iso(run_start), _iso(trigger_start), _iso(trigger_end)
    baseline_by_source: dict[str, set[str]] = {}
    trigger_by_source: dict[str, Counter[str]] = {}
    for path in sorted(slice_dir.glob("*.jsonl")):
        source = path.stem
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                collected = _iso(str(json.loads(line).get("collectedAt") or ""))
            except (json.JSONDecodeError, ValueError):
                continue
            if collected < trig_at:
                if start_at <= collected:
                    baseline_by_source.setdefault(source, set()).add(_host_template(line))
            elif collected <= end_at:
                trigger_by_source.setdefault(source, Counter())[_host_template(line)] += 1
    # novelty is judged per source: a trigger line from a source with no
    # baseline of its own cannot be judged novel
    novel: dict[str, int] = {}
    trigger_lines = 0
    baseline_total = 0
    for source, counter in trigger_by_source.items():
        known = baseline_by_source.get(source, set())
        trigger_lines += sum(counter.values())
        baseline_total += len(known)
        if not known:
            continue
        for template, count in counter.items():
            if template not in known:
                novel[template] = novel.get(template, 0) + count
    return {
        "d2c": float(len(novel)),
        "hostBaselineTemplates": baseline_total,
        "hostTriggerLines": trigger_lines,
        "hostNovelLines": sum(novel.values()),
    }


# ------------------------------------------------------------------- corpus


def load_instances(metadata_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in metadata_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def instance_scores(instance: dict[str, Any], runs_root: Path, host_slices: Path) -> dict[str, Any]:
    markers = instance["markers"]
    run_dir = runs_root / str(instance["instanceId"])
    run_start = str(markers.get("RUN_START") or "")
    trigger_start = str(markers.get("TRIGGER_START") or "")
    trigger_end = str(markers.get("TRIGGER_END") or "")
    if not (run_start and trigger_start and trigger_end):
        return {"instanceId": str(instance["instanceId"]), "skipped": "missing markers"}
    scores: dict[str, Any] = {"instanceId": str(instance["instanceId"])}
    scores.update(d2a_score(run_dir, run_start, trigger_start, trigger_end))
    scores.update(d2b_score(run_dir, run_start, trigger_start, trigger_end))
    scores.update(d2d_score(run_dir, run_start, trigger_start, trigger_end))
    scores.update(d2d_intra_scores(run_dir, trigger_start, trigger_end))
    scores.update(d2c_score(host_slices / str(instance["instanceId"]), run_start, trigger_start, trigger_end))
    scores.update(d2d_host_score(host_slices / str(instance["instanceId"]), run_start, trigger_start, trigger_end, str(instance["instanceId"])))
    scores["skipped"] = ""
    return scores


def _auc(vuln: list[float], fixed: list[float]) -> float:
    """Mann-Whitney AUC with average ranks for ties (no sklearn)."""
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


def evaluate(results: list[dict[str, Any]], method: str) -> dict[str, Any]:
    vuln = [float(r["scores"][method]) for r in results if r["channel"] == "current"]
    fixed = [float(r["scores"][method]) for r in results if r["channel"] == "referenceFixed"]
    if not vuln or not fixed:
        return {"method": method, "instances": len(vuln), "hitZeroFP": None, "hitFPR5": None, "auc": None}
    threshold0 = max(fixed)
    thr5 = sorted(fixed)[min(int(0.95 * len(fixed)), len(fixed) - 1)]
    hits = [s > threshold0 for s in vuln]
    per_scenario: dict[str, list[int]] = {}
    for r in results:
        if r["channel"] == "current":
            per_scenario.setdefault(str(r["scenarioId"]), []).append(1 if float(r["scores"][method]) > threshold0 else 0)
    detected = {s: (sum(v) * 2 >= len(v)) for s, v in per_scenario.items()}
    # bootstrap CI over scenarios (seeded; resample scenarios, recompute hit-rate)
    rng = random.Random(BOOTSTRAP_SEED)
    scenario_ids = sorted(per_scenario)
    rates: list[float] = []
    for _ in range(BOOTSTRAP_ROUNDS):
        sample = [scenario_ids[rng.randrange(len(scenario_ids))] for _ in scenario_ids]
        windows = [w for s in sample for w in per_scenario[s]]
        if windows:
            rates.append(sum(windows) / len(windows))
    rates.sort()
    ci_low = rates[int(0.025 * len(rates))] if rates else 0.0
    ci_high = rates[min(int(0.975 * len(rates)), len(rates) - 1)] if rates else 0.0
    return {
        "method": method,
        "thresholdZeroFP": threshold0,
        "hitZeroFP": sum(hits) / len(vuln),
        "hitFPR5": sum(1 for s in vuln if s > thr5) / len(vuln),
        "auc": _auc(vuln, fixed),
        "scenariosDetected": sum(1 for v in detected.values() if v),
        "scenariosTotal": len(detected),
        "hitCI95": [ci_low, ci_high],
        "perScenarioRounds": per_scenario,
    }


def t1_oracle(results: list[dict[str, Any]], runs_root: Path) -> dict[str, Any]:
    """D1's dual-channel template diff over the same windows: the oracle row."""
    by_key: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    for r in results:
        by_key.setdefault((str(r["scenarioId"]), int(r["round"])), {})[str(r["channel"])] = r
    per_scenario: dict[str, list[int]] = {}
    for (scenario_id, _round), pair in sorted(by_key.items()):
        vuln, fixed = pair.get("current"), pair.get("referenceFixed")
        if vuln is None or fixed is None:
            continue
        vuln_templates = {
            extract_template(line)
            for service, line in segment_lines(
                runs_root / str(vuln["instanceId"]),
                str(vuln["markers"]["TRIGGER_START"]),
                str(vuln["markers"]["TRIGGER_END"]),
            )
        }
        fixed_templates = {
            extract_template(line)
            for service, line in segment_lines(
                runs_root / str(fixed["instanceId"]),
                str(fixed["markers"]["TRIGGER_START"]),
                str(fixed["markers"]["TRIGGER_END"]),
            )
        }
        hit = 1 if any(t not in fixed_templates for t in vuln_templates) else 0
        per_scenario.setdefault(scenario_id, []).append(hit)
    detected = {s: (sum(v) * 2 >= len(v)) for s, v in per_scenario.items()}
    return {
        "method": "t1_oracle",
        "scenariosDetected": sum(1 for v in detected.values() if v),
        "scenariosTotal": len(detected),
        "perScenarioRounds": per_scenario,
    }


def build_labels(instances: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-scenario ground-truth snapshot (benchmark specification): lets derive_metrics
    aggregate per-CWE/per-category without any corpus access."""
    labels: dict[str, Any] = {}
    for instance in instances:
        scenario = str(instance["scenarioId"])
        entry = labels.setdefault(
            scenario,
            {
                "component": str(instance.get("component") or ""),
                "category": str(instance.get("category") or ""),
                "cwe": sorted({c for c in (instance.get("cwe") or [])}),
                "vulnerableVersion": str(instance.get("vulnerableVersion") or ""),
                "fixedVersion": str(instance.get("fixedVersion") or ""),
            },
        )
        entry["cwe"] = sorted(set(entry["cwe"]) | {c for c in (instance.get("cwe") or [])})
    return labels


def run(metadata_path: Path, runs_root: Path, host_slices: Path, out_dir: Path, experiment: ExperimentDir | None = None) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    if experiment is not None:
        with experiment.stage("labels"):
            experiment.write_labels(build_labels(instances))
    results: list[dict[str, Any]] = []
    skipped: list[str] = []
    scan_start = time.perf_counter()
    legacy_rows: list[dict[str, Any]] = []
    for instance in instances:
        t0 = time.perf_counter()
        scores = instance_scores(instance, runs_root, host_slices)
        if experiment is not None:
            experiment.note_instance_seconds(str(scores.get("instanceId") or instance.get("instanceId")), time.perf_counter() - t0)
        if scores.get("skipped"):
            skipped.append(f"{instance.get('scenarioId')} {instance.get('channel')}: {scores['skipped']}")
            continue
        # legacy row keeps the historical shape (diagnostics + instanceId
        # inside "scores") so re-runs stay byte-comparable with the
        # pre-standard d2-results.jsonl; the canonical scores.jsonl carries
        # the benchmark specification contract (scores = methodId: float only).
        legacy_rows.append(
            {
                "instanceId": scores["instanceId"],
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": instance.get("markers") or {},
                "scores": scores,
            }
        )
        results.append(
            {
                "instanceId": scores["instanceId"],
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": instance.get("markers") or {},
                "scores": {m: scores[m] for m in METHODS},
                "diagnostics": {k: v for k, v in scores.items() if k not in METHODS and k != "instanceId"},
            }
        )
    methods = METHODS
    scan_seconds = time.perf_counter() - scan_start

    eval_start = time.perf_counter()
    evaluations = [evaluate(results, m) for m in methods]
    eval_seconds = time.perf_counter() - eval_start
    oracle_start = time.perf_counter()
    oracle = t1_oracle(results, runs_root)
    oracle_seconds = time.perf_counter() - oracle_start
    if experiment is not None:
        experiment.note_stage_seconds("t1Oracle", oracle_seconds)

    out_dir.mkdir(parents=True, exist_ok=True)
    write_start = time.perf_counter()
    with (out_dir / "d2-results.jsonl").open("w", encoding="utf-8") as handle:
        for row in legacy_rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    if experiment is not None:
        for row in results:
            experiment.write_score_row(row)
        experiment.note_stage_seconds("corpusScanAndScore", scan_seconds)
        experiment.note_stage_seconds("evaluations", eval_seconds)
        experiment.note_stage_seconds("artifactWrite", time.perf_counter() - write_start)

    lines = [
        "# D2 single-channel window detection (T2 headline)",
        "",
        f"Generated {_now()} over {len(results)} instances (240-instance corpus); "
        "hit-rate @ zero-FP = vulnerable windows above the max fixed-control score; "
        f"per-scenario detection = >=2/3 rounds; CI: bootstrap over scenarios "
        f"({BOOTSTRAP_ROUNDS} draws, seed {BOOTSTRAP_SEED}).",
        "",
        "| method | hit@0FP | 95% CI | hit@5%FP | AUC | scenarios detected |",
        "|---|---|---|---|---|---|",
    ]
    for ev in evaluations:
        hit = ev.get("hitZeroFP")
        hit_text = "n/a" if hit is None else f"{hit:.1%}"
        ci = ev.get("hitCI95") or [0, 0]
        fpr5 = ev.get("hitFPR5")
        auc = ev.get("auc")
        lines.append(
            f"| {ev['method']} | {hit_text} | {ci[0]:.1%}–{ci[1]:.1%} "
            f"| {'n/a' if fpr5 is None else f'{fpr5:.1%}'} | {'n/a' if auc is None else f'{auc:.3f}'} "
            f"| {ev.get('scenariosDetected', 0)}/{ev.get('scenariosTotal', 0)} |"
        )
    lines.append(f"| t1_oracle (dual-channel, reference) | — | — | — | — | {oracle['scenariosDetected']}/{oracle['scenariosTotal']} |")
    lines.append("")
    (out_dir / "d2-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "generatedAt": _now(),
        "instances": len(results),
        "skipped": skipped,
        "evaluations": [{k: v for k, v in ev.items() if k != "perScenarioRounds"} for ev in evaluations],
        "oracle": {k: v for k, v in oracle.items() if k != "perScenarioRounds"},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_single_channel")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=None)
    parser.add_argument("--out", required=True)
    parser.add_argument("--exp", default=None, help="benchmark specification experiment directory (parent/exp-id); enables the full artifact tier")
    args = parser.parse_args(argv)
    host_slices = Path(args.host_slices) if args.host_slices else Path(args.out) / "host-slices-empty"
    experiment = None
    if args.exp:
        exp_path = Path(args.exp)
        metadata_path = Path(args.metadata)
        config = {
            "family": "d2-statistical",
            "methods": ["d2a", "d2b", "d2c", "d2d", "d2d_intra_mem", "d2d_intra_cpu", "d2d_host", "floor"],
            "bootstrapRounds": BOOTSTRAP_ROUNDS,
            "bootstrapSeed": BOOTSTRAP_SEED,
            "fprGrid": [0.0, 0.01, 0.05],
            "excludedServices": sorted(DEFAULT_EXCLUDED_SERVICES),
            "args": {k: str(v) for k, v in vars(args).items()},
        }
        corpus_pointer = {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(Path(args.runs_root)),
        }
        experiment = ExperimentDir(exp_path.parent, exp_path.name, config, corpus_pointer)
    summary = run(Path(args.metadata), Path(args.runs_root), host_slices, Path(args.out), experiment=experiment)
    if experiment is not None:
        experiment.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
