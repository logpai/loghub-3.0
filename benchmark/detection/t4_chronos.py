"""T4 Chronos bridge (benchmark specification): zero-shot quantile-forecast anomaly
detection over the per-service metric series (TMLR 2024, Apache-2.0,
amazon-science/chronos-forecasting — local weights, no API).

Method shape (their documented AD configuration): forecast the post-alert
window from the pre-alert context with a Chronos checkpoint and score the
actual points against the predicted quantile band:

    per-series score = max_i exceedance outside the [0.1, 0.9] band,
                       normalized by the band width

- per-service score = max over the service's stat series (mem/cpu/net);
- window detection score = max over services (detection family);
- per-service vectors (d4-rca family) come from the same run — the
  metric-exceedance ranking is a localization ordering for free.

Inputs mirror `t4_rcaval.metric_frame` exactly (merged host+per-run stats
over the [RUN_START, RUN_END] ambient window — the same structural-gap
handling, documented there). Runs the official package verbatim
(`chronos-forecasting` pip; Bolt API preferred, legacy fallback); no
thresholds tuned anywhere — the 0.1/0.9 band is the tutorial default.

Runs on the lab host (CPU torch):

    python3 benchmark/detection/t4_chronos.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --host-slices .runtime/dataset-40/host-slices \
        --exp-root .runtime/experiments --exp-id t4-chronos
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.d2_single_channel import _iso  # noqa: E402
from benchmark.detection.t4_rcaval import _PROJECT_TMPL, _epoch, metric_frame  # noqa: E402

DEFAULT_MODEL = os.environ.get("OA_T4_CHRONOS_MODEL", "amazon/chronos-bolt-small")
QUANTILES = (0.1, 0.5, 0.9)
STAT_SUFFIXES = ("_mem", "_cpu", "_net")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_pipeline(model_id: str) -> tuple[Any, str]:
    """Official package, Bolt API preferred; legacy ChronosPipeline falls
    back to sample-quantiles. The checkpoint downloads from HF on first
    use (hf-mirror relay documented in the GPU runbook)."""
    try:
        from chronos import ChronosBoltPipeline  # type: ignore[import-not-found] # noqa: PLC0415

        return ChronosBoltPipeline.from_pretrained(model_id), "bolt"
    except ImportError:
        from chronos import ChronosPipeline  # noqa: PLC0415

        return ChronosPipeline.from_pretrained(model_id), "legacy"


def forecast_band(pipeline: Any, flavor: str, context: list[float],
                  horizon: int) -> tuple[np.ndarray, np.ndarray]:
    """Return (q10, q90) arrays of length horizon for one series. The
    quantile argument name differs across installed chronos versions —
    resolved by introspection; versions without any quantile argument fall
    back to sample forecasting + numpy quantiles."""
    import inspect  # noqa: PLC0415
    import torch  # type: ignore[import-not-found] # noqa: PLC0415 - their API validates tensor inputs

    tensor = torch.tensor(np.array(context, dtype=np.float32))
    if flavor == "bolt":
        params = inspect.signature(pipeline.predict_quantiles).parameters
        kwargs: dict[str, Any] = {"prediction_length": horizon}
        for name in ("quantiles", "quantile_levels"):
            if name in params:
                kwargs[name] = list(QUANTILES)
                break
        out = pipeline.predict_quantiles(tensor, **kwargs)
        arr = out[0] if isinstance(out, tuple) else out
        arr = arr.numpy() if hasattr(arr, "numpy") else np.asarray(arr)
        # some versions keep the batch dim (batch, horizon, nq), some drop it
        per_point = arr[0] if arr.ndim == 3 else arr
        if per_point.ndim == 2 and per_point.shape[-1] == len(QUANTILES):
            return per_point[:, 0], per_point[:, 2]
    samples = pipeline.predict(tensor, prediction_length=horizon)
    arr = samples.numpy() if hasattr(samples, "numpy") else np.asarray(samples)
    flat = arr[0]  # (num_samples, horizon)
    return np.quantile(flat, 0.1, axis=0), np.quantile(flat, 0.9, axis=0)


def series_exceedance(actual: np.ndarray, q10: np.ndarray, q90: np.ndarray) -> float:
    """Max normalized exceedance outside the band; band width floored at a
    small epsilon for stability (not a tuned threshold)."""
    width = np.maximum(q90 - q10, 1e-6)
    above = np.maximum(actual - q90, 0.0)
    below = np.maximum(q10 - actual, 0.0)
    return float(np.max((above + below) / width)) if len(actual) else 0.0


def window_scores(frame: Any, pipeline: Any, flavor: str, markers: dict[str, str]) -> tuple[float, dict[str, float]]:
    """(detection score, per-service vectors) for one window's metric frame."""
    inj = _epoch(_iso(str(markers["TRIGGER_START"])))
    services: set[str] = set()
    for column in frame.columns:
        if column != "time":
            for suffix in STAT_SUFFIXES:
                if column.endswith(suffix):
                    services.add(column[: -len(suffix)])
                    break
    per_service: dict[str, float] = {}
    for service in sorted(services):
        for suffix in STAT_SUFFIXES:
            column = f"{service}{suffix}"
            if column not in frame.columns:
                continue
            series = frame[["time", column]].dropna()
            context = series[series["time"] < inj][column].to_numpy(dtype=np.float64)
            actual = series[series["time"] >= inj][column].to_numpy(dtype=np.float64)
            if len(context) < 8 or len(actual) < 1:
                continue  # series-starved stat; the other stats may still cover
            q10, q90 = forecast_band(pipeline, flavor, context[-512:].tolist(), len(actual))
            score = series_exceedance(actual[: len(q10)], q10, q90)
            per_service[service] = max(per_service.get(service, 0.0), score)
    detection = max(per_service.values()) if per_service else 0.0
    return detection, per_service


def run(metadata_path: Path, runs_root: Path, host_slices: Path, exp_detect: ExperimentDir,
        exp_rca: ExperimentDir, pipeline: Any, flavor: str, scenarios: set[str] | None = None,
        limit: int | None = None) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    exp_detect.write_labels(build_labels(instances))
    exp_rca.write_labels(build_labels(instances))
    done = skipped = total = 0
    for instance in instances:
        if scenarios is not None and str(instance["scenarioId"]) not in scenarios:
            continue
        if limit is not None and total >= limit:
            break
        total += 1
        markers = instance.get("markers") or {}
        if not (str(markers.get("RUN_START") or "") and str(markers.get("TRIGGER_START") or "")):
            continue
        instance_id = str(instance["instanceId"])
        start_ts = datetime.now(timezone.utc)
        frame = metric_frame(Path(host_slices) / instance_id, Path(runs_root) / instance_id,
                             _PROJECT_TMPL.format(instance_id=instance_id), markers)
        if frame.empty or len(frame) < 6:
            skipped += 1
            continue
        detection, per_service = window_scores(frame, pipeline, flavor, markers)
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        row = {
            "instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]), "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""), "markers": markers,
            "diagnostics": {"metricRows": int(len(frame)), "services": len(per_service),
                            "seconds": round(seconds, 2)},
        }
        detect_row = dict(row, scores={"t4_chronos": float(detection)})
        rca_row = dict(row, scores={"t4_chronos": per_service})
        exp_detect.write_score_row(detect_row)
        exp_rca.write_score_row(rca_row)
        exp_detect.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 20 == 0:
            print(f"chronos: {done} windows done ({skipped} skipped)", flush=True)
    exp_detect.note_stage_seconds("scoreSeconds", sum(exp_detect._timings["perInstanceSeconds"].values()))
    return {"generatedAt": _now(), "windows": done, "skipped": skipped, "flavor": flavor}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_chronos")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-chronos")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)
    pipeline, flavor = load_pipeline(args.model)
    pointer = {"metadataPath": args.metadata, "metadataSha256": file_sha256(Path(args.metadata)),
               "runsRoot": args.runs_root, "hostSlices": args.host_slices, "model": args.model}
    exp_detect = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-detect",
        {"family": "t4-detect", "method": "t4_chronos", "methods": ["t4_chronos"], "tier": "T4-non-LLM",
         "band": list(QUANTILES), "flavor": flavor, "model": args.model,
         "bootstrapSeed": BOOTSTRAP_SEED,
         "note": "zero-shot quantile-exceedance; no thresholds tuned (tutorial default band)"},
        pointer)
    exp_rca = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-rca",
        {"family": "d4-rca", "method": "t4_chronos", "methods": ["t4_chronos"], "tier": "T4-non-LLM",
         "pickOnlyMethods": [], "bootstrapSeed": BOOTSTRAP_SEED, "model": args.model},
        pointer)
    scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.host_slices),
                  exp_detect, exp_rca, pipeline, flavor, scenarios=scenarios, limit=args.limit)
    exp_detect.close()
    exp_rca.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
