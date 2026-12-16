#!/usr/bin/env python3
"""Prepare the complete Loghub-3.0 recordings and generate run and pair indexes."""

import argparse
import csv
import json
import shlex
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

from tools.dataset_loader import Loghub3Dataset
from tools.prepare_dataset import service_profiles, summary
from tools.release_data import all_sources, cache_root, load_runs


def analyze_run(ds, row, expected):
    """Recompute measurements from raw files, using the reference table only for validation."""
    directory = ds.evidence_dir(row["instanceId"])
    files = {
        "evidence/" + path.relative_to(directory).as_posix(): path.read_bytes()
        for path in directory.rglob("*")
        if path.is_file()
    }
    profiles = list(service_profiles(row, files))
    if not profiles or not any(p.startswith("evidence/net-") for p in files):
        raise ValueError(f"Missing service logs or packet captures in {directory}")
    result = summary(row, row["split"], files, None, profiles)
    if "evidence/agent-traces.jsonl" in files:
        for line in files["evidence/agent-traces.jsonl"].splitlines():
            json.loads(line)
    else:
        result["agent_spans"] = None
    for key, value in expected.items():
        if result[key] != value:
            raise ValueError(f"Mismatch for {row['split']} / {row['instanceId']} / {key}")
    result["trigger_log_lines"] = sum(p["trigger_log_lines"] for p in profiles)
    result["build_log_lines"] = len(files.get("evidence/build-resolution.log", b"").splitlines())
    result["pretrigger_captures"] = sum(p.startswith("evidence/pretrigger-net-") for p in files)
    result["instance_id"] = row["instanceId"]
    result["evidence_dir"] = str(directory.resolve())
    return result


def analyze(archive_dir=None, cache_dir=None):
    paths = all_sources(archive_dir, cache_dir)
    expected = {(r["split"], r["scenario"], r["round"], r["role"]): r for r in load_runs()}
    results, pairs = [], []
    total = len(expected)
    for number, (split, path) in enumerate(paths.items(), 1):
        print(f"Reading archive {number} of {len(paths)}...", flush=True)
        ds = Loghub3Dataset.open_split(split, archive=path, cache_dir=cache_dir)
        before = len(pairs)
        for a, b in ds.iter_dual_channel_pairs():
            roles = ("fault", "sham") if split == "faults" else ("exploited", "blocked")
            if (a["role"], b["role"]) != roles or a["comparisonId"] != b["comparisonId"]:
                raise ValueError(f"Inconsistent pair in {split}: {a['scenarioId']}")
            current = []
            for row in (a, b):
                key = (split, row["scenarioId"], row["round"], row["role"])
                if key not in expected:
                    raise ValueError(f"Unexpected or duplicate run: {key}")
                result = analyze_run(ds, row, expected.pop(key))
                results.append(result)
                current.append(result)
            first, control = current
            pair = {k: first[k] for k in ("split", "scenario", "round", "component", "condition")}
            pair.update(
                first_role=first["role"],
                control_role=control["role"],
                first_id=first["instance_id"],
                control_id=control["instance_id"],
            )
            for metric in (
                "log_lines",
                "trigger_log_lines",
                "memory_range_mib",
                "packets",
                "captured_bytes",
                "agent_spans",
            ):
                x, y = first[metric], control[metric]
                pair[metric + "_delta"] = None if x is None or y is None else round(x - y, 6)
            pairs.append(pair)
        if (len(pairs) - before) * 2 != len(ds):
            raise ValueError(f"Unpaired run in {split}")
        print(f"Verified {len(results)} of {total} runs.", flush=True)
    if expected or len({r["instance_id"] for r in results}) != len(results):
        raise ValueError("Missing runs or duplicate instance IDs")
    return results, pairs


def run(archive_dir=None, cache_dir=None, output=None):
    results, pairs = analyze(archive_dir, cache_dir)
    out = Path(output or cache_root(cache_dir) / "analysis")
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out) as tmp:
        for filename, table in (("analysis.csv", results), ("pairs.csv", pairs)):
            path = Path(tmp) / filename
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(table[0]))
                writer.writeheader()
                writer.writerows(table)
            path.replace(out / filename)
    print(
        f"Complete: {len(results)} runs, {len(pairs)} pairs, "
        f"{sum(r['log_lines'] for r in results):,} log lines, "
        f"{sum(r['metric_samples'] for r in results):,} metric snapshots, "
        f"{sum(r['packets'] for r in results):,} trigger packets, "
        f"{sum(r['agent_spans'] or 0 for r in results):,} agent spans."
    )
    print(f"Results: {out.resolve()}/analysis.csv and pairs.csv")
    command = ["python3", "evaluate.py"]
    if cache_dir:
        command.extend(["--cache-dir", str(cache_dir)])
    print("Edit score() in evaluate.py to test your detector on all 698 runs.")
    print(shlex.join(command))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-dir", type=Path, help="directory containing the local archives")
    parser.add_argument("--cache-dir", type=Path, help="override the telemetry cache directory")
    parser.add_argument("--output", type=Path, help="write analysis.csv and pairs.csv here")
    args = parser.parse_args()
    try:
        run(args.archive_dir, args.cache_dir, args.output)
    except (OSError, ValueError, KeyError, BadZipFile) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
