"""Window-sensitivity analysis for the D2/D5 detection stack .

The corpus's trigger windows are short (median ~4 s) and half the target
services emit no trigger-window lines, so the near-floor results could be
a window artifact rather than a fault property. This harness re-scores
the same 240 windows under alternative scoring windows with the SAME
methods and the SAME T2 protocol (self-baseline, control-calibrated
zero-FP thresholds), changing only the window bounds:

- w0        [T_START, T_END]      canonical definition
- shift30   [T_START-30s, T_END]  scoring window shifted back; the
            self-baseline shrinks to [RUN_START, T_START-30s) so baseline
            and window never overlap (decoupled d2a/d2b bounds)
- post60    [T_START, T_END+60s]  post-trigger persistence: memory ramps
            and wedged loops keep degrading after the trigger ends
- effect60  [T_END, T_END+60s]    effects-only window: the trigger itself
            is excluded; baseline stays pre-trigger ([RUN_START, T_START))
            so novelty methods ask "does the system still look abnormal
            versus how it looked before the incident"

A corpus probe (2026-11-23) grounds the definitions: collected logs
extend 83-120 s past TRIGGER_END on every run (median 94 s), so post60 is
feasible while longer extensions are not — the ~90 s teardown ceiling is
a collection-layer finding, recorded here rather than hidden. Two
modality asymmetries are declared, not patched: pcap captures only the
canonical trigger window, and the host slices were pack-time cut to the
run window, so both stay at their canonical windows (host-slice and pcap
methods are excluded from the shifted definitions).

Components: d2a (novel templates), d2b (frequency shift), floor (window
line count), d2d_intra_mem/cpu (in-window growth, baseline-free). Fused
columns are plain max over raw components; the per-definition zero-FP
threshold comes from derive_metrics on that definition's fixed-channel
controls (same guarantee as the D5 control normalization, simpler here
because every column lives in one harness). All columns are flat numeric
method entries (w<def>__<method>), so derive_metrics evaluates the
experiment unchanged.

Runs on the lab host:

    python3 benchmark/detection/window_sensitivity.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --host-slices .runtime/dataset-40/host-slices \
        --exp .runtime/experiments/window-sensitivity
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import parse_docker_timestamp  # noqa: E402
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    d2a_score,
    d2b_score,
    d2d_intra_scores,
    load_instances,
    segment_lines,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

DEFINITIONS: dict[str, dict[str, Any]] = {
    "w0": {"shift": 0, "post": 0, "effectsOnly": False},
    "shift30": {"shift": 30, "post": 0, "effectsOnly": False},
    "post60": {"shift": 0, "post": 60, "effectsOnly": False},
    "effect60": {"shift": 0, "post": 60, "effectsOnly": True},
}
FUSED: dict[str, tuple[str, ...]] = {
    "fuse_L": ("d2a", "d2b", "floor"),
    "fuse_M": ("d2d_intra_mem", "d2d_intra_cpu"),
    "fuse_LM": ("d2a", "d2b", "floor", "d2d_intra_mem", "d2d_intra_cpu"),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def last_log_timestamp(run_dir: Path) -> datetime | None:
    """Latest docker timestamp across the run's collected logs — extended
    windows clamp to actually captured data."""
    latest = None
    logs_dir = run_dir / "evidence" / "logs"
    if not logs_dir.is_dir():
        return None
    for path in sorted(logs_dir.glob("*.log")):
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stamp = parse_docker_timestamp(line)
                if stamp is not None:
                    latest = max(latest or stamp, stamp)
    return latest


def score_window(
    run_dir: Path,
    baseline_start: str,
    baseline_end: str,
    window_start: str,
    window_end: str,
) -> dict[str, float]:
    scores: dict[str, float] = {}
    scores.update(
        d2a_score(run_dir, baseline_start, window_start, window_end, baseline_end=baseline_end)
    )
    scores.update(
        d2b_score(run_dir, baseline_start, window_start, window_end, baseline_end=baseline_end)
    )
    scores.update(d2d_intra_scores(run_dir, window_start, window_end))
    if "floor" not in scores:  # d2a emits floor; a skipped run still needs the column
        scores["floor"] = float(len(segment_lines(run_dir, window_start, window_end)))
    return {
        method: float(value)
        for method, value in scores.items()
        if method in {"d2a", "d2b", "floor", "d2d_intra_mem", "d2d_intra_cpu"}
    }


def run(metadata_path: Path, runs_root: Path, host_slices: Path, exp: ExperimentDir) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    exp.write_labels(build_labels(instances))
    windows = 0
    clamped_windows = 0
    t0 = time.perf_counter()
    for instance in instances:
        markers = instance.get("markers") or {}
        run_start = str(markers.get("RUN_START") or "")
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        if not (run_start and trigger_start and trigger_end):
            continue
        windows += 1
        instance_id = str(instance["instanceId"])
        run_dir = runs_root / instance_id
        capture_cap = last_log_timestamp(run_dir) or _iso(trigger_end)
        per_definition: dict[str, dict[str, Any]] = {}
        for def_name, spec in DEFINITIONS.items():
            trigger_start_dt = _iso(trigger_start)
            trigger_end_dt = _iso(trigger_end)
            if spec["effectsOnly"]:
                window_start = trigger_end_dt
                baseline_end = trigger_start_dt  # pre-trigger knowledge only
            else:
                window_start = trigger_start_dt - timedelta(seconds=spec["shift"])
                baseline_end = window_start
            window_end = trigger_end_dt + timedelta(seconds=spec["post"])
            clamped = window_end > capture_cap
            if clamped:
                window_end = capture_cap
            bounds = {
                "baselineStart": run_start,
                "baselineEnd": baseline_end.isoformat(),
                "windowStart": window_start.isoformat(),
                "windowEnd": window_end.isoformat(),
            }
            scores = score_window(run_dir, run_start, bounds["baselineEnd"], bounds["windowStart"], bounds["windowEnd"])
            per_definition[def_name] = {"scores": scores, "clamped": clamped, "bounds": bounds}
            if clamped:
                clamped_windows += 1
        # one row per window carrying ALL definitions' columns — the derive
        # detection family assumes every row carries every method; the
        # definition lives in the column prefix, the bounds map in diagnostics
        all_scores: dict[str, float] = {}
        bounds_map: dict[str, Any] = {}
        clamped_map: dict[str, bool] = {}
        for def_name, payload in per_definition.items():
            prefix = f"{def_name}__"
            component_scores = {f"{prefix}{m}": v for m, v in payload["scores"].items()}
            fused_scores = {
                f"{prefix}{fuse_name}": max(
                    (component_scores.get(f"{prefix}{m}", 0.0) for m in members), default=0.0
                )
                for fuse_name, members in FUSED.items()
            }
            all_scores.update(component_scores)
            all_scores.update(fused_scores)
            bounds_map[def_name] = payload["bounds"]
            clamped_map[def_name] = payload["clamped"]
        exp.write_score_row(
            {
                "instanceId": instance_id,
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": markers,
                "scores": all_scores,
                "diagnostics": {
                    "windowBounds": bounds_map,
                    "windowClamped": clamped_map,
                },
            }
        )
    exp.note_stage_seconds("rescore", time.perf_counter() - t0)
    return {
        "generatedAt": _now(),
        "windows": windows,
        "clampedWindowScores": clamped_windows,
        "definitions": DEFINITIONS,
        "rescoreSeconds": round(time.perf_counter() - t0, 1),
        "note": "derive_metrics evaluates every prefixed column; per-definition fixed controls give the zero-FP thresholds",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="window_sensitivity")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    config = {
        "family": "window-sensitivity",
        "definitions": DEFINITIONS,
        "fused": {name: list(members) for name, members in FUSED.items()},
        "protocol": "T2 self-baseline per definition (decoupled d2a/d2b bounds); per-definition fixed-channel controls give zero-FP thresholds; pcap and host-slice methods excluded (fixed capture windows, declared asymmetry)",
        "bootstrapSeed": BOOTSTRAP_SEED,
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(Path(args.runs_root)),
            "hostSlices": str(Path(args.host_slices)),
        },
    )
    summary = run(metadata_path, Path(args.runs_root), Path(args.host_slices), exp)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
