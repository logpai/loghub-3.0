"""Evaluate a detector on 240 runs or report all 698 runs by recording condition."""

from collections import Counter, defaultdict
from datetime import datetime
import math
import random

from benchmark import Loghub3Dataset
from benchmark.detection.breakdown import table4_breakdown
from benchmark.detection.derive_metrics import _auc, threshold_at_fpr
from benchmark.release_data import load_runs, load_services, manifest

# Match the paper's statistical log baseline in both views of the same window.
_EXCLUDED = {"otel-collector"}


def _key(row):
    return row["split"], row["scenario"], row["round"], row["role"]


def _counts():
    windows = defaultdict(dict)
    for row in load_services():
        service = row["service"]
        if service in _EXCLUDED:
            continue
        counts = windows[_key(row)]
        if service in counts:
            raise ValueError("Duplicate service in a run")
        counts[service] = row["trigger_log_lines"]
    return windows


def _messages(dataset, row):
    """Read one window at a time. Drop the leading Docker timestamp."""
    start, end = (
        datetime.fromisoformat(row["markers"][k]) for k in ("TRIGGER_START", "TRIGGER_END")
    )
    windows = {}
    for path in sorted((dataset.evidence_dir(row["instanceId"]) / "logs").glob("*.log")):
        if path.stem in _EXCLUDED:
            continue
        messages = windows[path.stem] = []
        with path.open("rb") as stream:
            for line in stream:
                stamp, _, body = line.partition(b" ")
                try:
                    when = datetime.fromisoformat(stamp.decode("ascii"))
                    if start <= when <= end:
                        messages.append(body.rstrip(b"\r\n").decode("utf-8", errors="replace"))
                except (ValueError, TypeError):
                    continue
    return windows


def _recordings(archive_dir, cache_dir):
    records = {}
    datasets = Loghub3Dataset.open_all(archive_dir=archive_dir, cache_dir=cache_dir)
    for split, dataset in datasets.items():
        for row in dataset.iter_instances():
            key = split, row["scenarioId"], row["round"], row["role"]
            if key in records:
                raise ValueError("Duplicate recording")
            records[key] = dataset, row
    return records


def _metrics(pairs, threshold, *, scenarios):
    """Evaluate one split. A scenario may occur in several paired rounds."""
    positives, controls = zip(*pairs)
    groups = set(scenarios)
    zero_cutoff = threshold_at_fpr(controls, 0.0)
    five_cutoff = threshold_at_fpr(controls, 0.05)
    if threshold is not None:
        cutoff = threshold
        mode = "fixed"
    elif all(isinstance(v, bool) for pair in pairs for v in pair):
        cutoff = 0.5
        mode = "boolean"
    else:
        cutoff = five_cutoff
        mode = "global"

    tp = sum(p > cutoff for p in positives)
    fp = sum(c > cutoff for c in controls)
    zero_hits = Counter(s for s, p in zip(scenarios, positives) if p > zero_cutoff)
    hits = sum(zero_hits.values())
    n = len(pairs)
    result = dict(
        runs=2 * n,
        auroc=_auc(list(positives), list(controls)),
        f1=2 * tp / (n + tp + fp),
        fpr=fp / n,
        hits=hits,
        recall_at_zero_fp=hits / n,
        zero_fp_threshold=zero_cutoff,
        recall_at_five_fp=sum(p > five_cutoff for p in positives) / n,
        five_fp_threshold=five_cutoff,
        threshold_mode=mode,
        threshold=cutoff,
    )
    if all(rounds == 3 for rounds in Counter(scenarios).values()):
        result["scenarios_at_zero_fp"] = sum(zero_hits[s] >= 2 for s in groups)
        result["scenarios"] = len(groups)
    return result


def evaluate(
    score,
    *,
    inputs="counts",
    all_conditions=False,
    threshold=None,
    archive_dir=None,
    cache_dir=None,
):
    """Call score once per benchmark run. Set all_conditions=True for all 698 runs.

    The default report["base"] covers all 40 defects in 240 runs. Each additional
    condition is scored separately. F1 and FPR use the global 5% operating
    point unless given a fixed threshold or boolean decisions.
    """
    if inputs not in ("counts", "logs"):
        raise ValueError("Use inputs='counts' or inputs='logs'")
    if threshold is not None and not math.isfinite(threshold):
        raise ValueError("Use a finite decision threshold")
    counts = _counts()
    runs = load_runs()
    keys = [_key(row) for row in runs]
    expected = {s: entry["runs"] for s, entry in manifest()["splits"].items()}
    if (
        len(set(keys)) != len(keys)
        or set(keys) != counts.keys()
        or Counter(k[0] for k in keys) != expected
    ):
        raise ValueError("Incomplete or duplicate run data")

    records = None
    if inputs == "logs":
        records = _recordings(archive_dir, cache_dir)
        if counts.keys() != records.keys():
            raise ValueError("Recordings and run table disagree")

    components = {}
    for row in runs:
        if row["split"] == "base":
            name = row["scenario"]
            if components.setdefault(name, row["component"]) != row["component"]:
                raise ValueError(f"Inconsistent component for {name}")

    # Always score the benchmark first, in the same order with or without extensions.
    selected = ["base"]
    if all_conditions:
        selected.extend(name for name in expected if name != "base")
    ordered = []
    for split in selected:
        batch = [key for key in keys if key[0] == split]
        random.Random(0).shuffle(batch)
        ordered.extend(batch)
    pairs = defaultdict(lambda: defaultdict(dict))
    boolean_scores = None
    for key in ordered:
        split, scenario, round_no, role = key
        window = counts[key]
        if records is not None:
            window = _messages(*records[key])
            if {s: len(lines) for s, lines in window.items()} != counts[key]:
                raise ValueError(f"Log window disagrees with service counts for {key}")
        value = score(dict(sorted(window.items())))
        if boolean_scores is None:
            boolean_scores = isinstance(value, bool)
        if isinstance(value, bool) != boolean_scores:
            raise TypeError("Return either boolean decisions or numeric scores consistently")
        if not math.isfinite(value):
            raise ValueError("score() must return a finite number")
        pairs[split][scenario, round_no][role] = value if boolean_scores else float(value)

    report = {}
    for split in selected:
        pos, neg = ("fault", "sham") if split == "faults" else ("exploited", "blocked")
        rows = pairs[split].values()
        if any(pair.keys() != {pos, neg} for pair in rows):
            raise ValueError(f"Unpaired outcomes in {split}")
        scores = [(pair[pos], pair[neg]) for pair in rows]
        scenarios = [scenario for scenario, _ in pairs[split]]
        result = _metrics(scores, threshold, scenarios=scenarios)
        if split == "base":
            result.update(
                table4_breakdown(scores, scenarios, components, result["zero_fp_threshold"])
            )
        report[split] = result
    return report


def print_report(report):
    names = {
        "base": "Default benchmark",
        "traces": "Execution tracing",
        "live": "Background traffic",
        "faults": "Injected faults",
        "matched": "Matched warmup",
    }
    runs = sum(row["runs"] for row in report.values())
    print(f"Evaluated {runs} runs across {runs // 2} pairs.")
    print(
        f"{'Condition':<20} {'Runs':>5}  {'Recall@0FP':>10}  {'Recall@5%FP':>11}  "
        f"{'AUROC':>6}  {'F1':>6}  {'FPR':>7}"
    )
    for split, row in report.items():
        print(
            f"{names.get(split, split):<20} {row['runs']:5}  {row['recall_at_zero_fp']:10.1%}  "
            f"{row['recall_at_five_fp']:11.1%}  {row['auroc']:6.3f}  {row['f1']:6.3f}  "
            f"{row['fpr']:7.1%}"
        )
    first = report["base"]
    if "scenarios" in first:
        print(f"\nDefault benchmark details ({first['runs']} runs)")
        print(f"  Networked recall at zero FP     {first['network_recall_at_zero_fp']:.1%}")
        print(f"  Per-component recall at zero FP {first['component_recall_at_zero_fp']:.1%}")
        print(f"  Lift over the permutation null  {100 * first['component_lift']:+.1f} pp")
        print(f"  Within-component AUROC          {first['within_component_auroc']:.3f}")
        print(
            f"  PR-AUC (loud / quiet)           {first['loud_pr_auc']:.3f} / {first['quiet_pr_auc']:.3f}"
        )
        print(
            f"  Scenarios detected at zero FP   {first['scenarios_at_zero_fp']}/{first['scenarios']} (at least 2 of 3 rounds)\n"
        )
    print("Recall uses retrospective 0% and 5% FP thresholds per condition.")
    if first["threshold_mode"] == "fixed":
        print(f"F1 and FPR use scores strictly above {first['threshold']}.")
    elif first["threshold_mode"] == "boolean":
        print("F1 and FPR use the detector's True/False decisions.")
    else:
        print("F1 and FPR use the global 5% cutoff for each condition.")
