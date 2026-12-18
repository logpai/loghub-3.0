"""T4/RCAEval bridge (benchmark specification): export each corpus window into
RCAEval's data shapes and run its official baselines verbatim.

Per window (all 240, both channels — the d4-rca protocol):

- metric DataFrame from the **host slices** (`host-slices/<id>/docker-stats.jsonl`,
  filtered to the run's compose project containers): columns `time` (epoch
  seconds) + `{service}_mem` (MiB) + `{service}_cpu` (percent) + `{service}_net`
  (per-interval rx delta MiB; cumulative counter differenced, negatives kept —
  container restarts are real signal the FP control absorbs). The host
  collector is continuous, so the pre-trigger segment exists — the per-run
  stats collector cannot backfill (the D2 d2d structural gap), and BARO's
  RobustScaler needs that baseline segment.
- logts DataFrame: 10-second buckets, `time` + one count column per service
  (bare service names — their multi-source z-score loop treats logts
  columns as services directly).
- `inject_time` = TRIGGER_START (epoch seconds); their split semantics
  (normal = time < inject_time) map one-to-one onto our trigger window
  protocol.

Methods run through their own code paths (`RCAEval.e2e.baro.baro`,
`mmbaro` — no re-implementation):
- baro returns per-column scores;
- mmbaro (mmnsigma+RobustScaler) returns **ranks only** — exported as the
  rank encoding score = 1/(rank+1) (monotone decreasing; AC@k is
  order-based, same convention as the D4 LLM picks).

Column→service mapping: `{service}_{stat}` → rsplit("_", 1) (compose
service names are hyphenated, stats are single words); logts columns map
to themselves. Per-service score = max over the service's columns,
restricted to the log-stem candidate universe (the D4 convention).

Writes ONE benchmark specification experiment directory (family "d4-rca", one scores row
per window with all methods) — derive_metrics recomputes AC@k offline.

Runs on the lab host (RCAEval tree at OA_T4_RCAEVAL_ROOT, default
.runtime/third_party_baselines/RCAEval, on sys.path; pandas/sklearn required):

    python3 benchmark/detection/t4_rcaval.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --host-slices .runtime/dataset-40/host-slices \
        --exp-root .runtime/experiments --exp-id t4-rcaval \
        --methods baro,mmbaro
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import os
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

RCAEVAL_ROOT = Path(os.environ.get("OA_T4_RCAEVAL_ROOT", ".runtime/third_party_baselines/RCAEval"))
if str(RCAEVAL_ROOT) not in sys.path:
    sys.path.insert(0, str(RCAEVAL_ROOT))

import pandas as pd  # noqa: E402 - RCAEval is pandas-native

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.evidence_tools import _mib  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

METHODS = ("baro", "mmbaro", "torai")
LOGTS_BUCKET_SECONDS = 10.0
_PROJECT_TMPL = "oa-experiment-{instance_id}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _epoch(stamp: Any) -> float:
    return float(stamp.timestamp())


def _project_service(name: str, project: str) -> str | None:
    """Deterministic container→service mapping without a candidate universe:
    containers of other projects/platform are skipped (the host collector
    sees every container on the machine); ours carry the project prefix."""
    prefix = f"{project}-"
    if not name.startswith(prefix):
        return None
    stem = name[len(prefix):]
    parts = stem.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        stem = parts[0]
    return stem or None


def _absorb_stats(rows: dict[Any, dict[str, float]], services: set[str], payload: dict[str, Any],
                  start: Any, end: Any, project: str, accept_bare: bool = False) -> None:
    collected = _iso(str(payload.get("collectedAt") or ""))
    if collected is None or not (start <= collected <= end):
        return
    for container in (payload.get("record") or payload or {}).get("containers", []):
        name = str(container.get("Name") or "")
        service = _project_service(name, project)
        if service is None:
            # per-run stats are project-scoped by the collector's label
            # filter, so bare service names are accepted from that source
            if not accept_bare or not name:
                continue
            service = name
        services.add(service)
        row = rows.setdefault(collected, {})
        row[f"{service}_mem"] = _mib(str(container.get("MemUsage", "").split("/")[0].strip())) or 0.0
        try:
            row[f"{service}_cpu"] = float(str(container.get("CPUPerc", "")).replace("%", "").strip())
        except ValueError:
            row[f"{service}_cpu"] = 0.0
        row[f"{service}_netrx"] = _mib(str(container.get("NetIO", "").split("/")[0].strip())) or 0.0


def metric_frame(slice_dir: Path, run_dir: Path, project: str, markers: dict[str, str],
                 grid_seconds: int = 1, anchor_epoch: float | None = None) -> pd.DataFrame:
    """Merge the two docker-stats sources into one RCAEval metric frame:

    - host slices (``docker-stats.jsonl``, continuous collector) cover the
      pre-trigger baseline segment;
    - per-run evidence stats (``evidence/metrics.jsonl``) cover the trigger
      window (the per-run collector starts ~2s before the trigger — the
      D2-era structural gap: stats cannot backfill, logs can).

    Neither source alone spans both segments (observed: the host series can
    stop before the trigger on short runs). Frame window = [RUN_START,
    RUN_END] (marker-sliced ambient window, benchmark specification)."""
    start = _iso(str(markers["RUN_START"]))
    end = _iso(str(markers.get("RUN_END") or markers["TRIGGER_END"]))
    services: set[str] = set()
    rows: dict[Any, dict[str, float]] = {}
    stats_path = slice_dir / "docker-stats.jsonl"
    if stats_path.exists():
        for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                _absorb_stats(rows, services, json.loads(line), start, end, project)
            except json.JSONDecodeError:
                continue
    per_run_path = run_dir / "evidence" / "metrics.jsonl"
    if per_run_path.exists():
        for line in per_run_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                _absorb_stats(rows, services, json.loads(line), start, end, project, accept_bare=True)
            except json.JSONDecodeError:
                continue
    if not rows:
        return pd.DataFrame(columns=["time"])
    frame = pd.DataFrame([{"time": _epoch(t), **row} for t, row in sorted(rows.items())])
    # floor to integer seconds — the grid is integer-second and reindex is
    # exact-match (fractional .473-style sample stamps vs a 1s grid never
    # match; the real-corpus all-NaN failure)
    frame["time"] = frame["time"].astype("int64")
    for service in sorted(services):
        rx = f"{service}_netrx"
        if rx in frame.columns:
            frame[f"{service}_net"] = frame[rx].diff().fillna(0.0).clip(lower=0.0)
            frame = frame.drop(columns=[rx])
    frame = frame.sort_values("time").reset_index(drop=True)
    frame = frame.replace([float("inf"), float("-inf")], float("nan")).ffill().fillna(0.0)
    # Resample the merged cadence to a 1s grid spanning the full
    # [RUN_START, RUN_END] ambient window: their multi-source methods
    # subsample with iloc[::15] (assuming 1s data), and on short runs the
    # stride can skip the entire anomal tail (observed: RUN_END as close
    # as trigger+5s). Forward-fill beyond the last sample holds the last
    # observed value flat to the window end — directionally dilutive for
    # max-z scoring, never inflating; disclosed here per benchmark specification.
    indexed = frame.drop(columns=["time"]).set_index(pd.to_datetime(frame["time"], unit="s"))
    # floored seconds collide across the two stats sources (host + per-run):
    # last value wins per column, NaN-skipping so they complement
    indexed = indexed.groupby(level=0).last()
    # the raw frame's times are FLOORED integer seconds while the markers
    # carry fractional seconds — the grid must start from the floored
    # integer too, or reindex matches nothing and every metric column goes
    # all-NaN (the real-corpus failure that exact-second fixtures hid)
    start_epoch = int(_epoch(start))
    end_epoch = int(_epoch(end))
    if anchor_epoch is not None:
        # 1s grid ANCHORED at inject_time and padded so the anchor lands on
        # their ::15 stride: the number of normal-side points before
        # t=inject_time is padded to a multiple of 15 (holding the earliest
        # post-provision sample flat — fabricated but benign, no trigger
        # information). Their subsample then samples t=inject_time itself
        # and every 15th second around it, so the anomal side of their
        # `time >= inject_time` split is never empty — both earlier failure
        # modes (raw cadence starving the tail; a 15s-spaced grid colliding
        # with their ::15 into 225s granularity) are pinned by tests.
        spacing = 1
        stride = 15
        # the anchor must be an integer second: grid row times are floored,
        # and floor(inj) < inj would silently move the anchor row into the
        # normal side (RUN_END can be trigger+47 MICROseconds on this corpus)
        anchor_epoch = float(math.ceil(anchor_epoch))
        span_points = int(-(-(anchor_epoch - start_epoch) // spacing))  # ceil seconds
        pad = (stride - span_points % stride) % stride
        start_epoch = int(anchor_epoch - (span_points + pad) * spacing)
        full_index = pd.date_range(pd.to_datetime(start_epoch, unit="s"),
                                   pd.to_datetime(end_epoch, unit="s"), freq=f"{spacing}s")
    else:
        full_index = pd.date_range(pd.to_datetime(start_epoch, unit="s"),
                                   pd.to_datetime(end_epoch, unit="s"), freq=f"{grid_seconds}s")
    resampled = indexed.reindex(full_index).ffill().bfill()
    out = resampled.reset_index()
    epoch_column = out.pop(out.columns[0])
    # resolution-proof epoch seconds (pandas 3 may store datetime64 in us)
    out.insert(0, "time", (epoch_column - pd.Timestamp("1970-01-01")) // pd.Timedelta(seconds=1))
    return out


def logts_frame(runs_root: Path, instance_id: str, markers: dict[str, str]) -> pd.DataFrame:
    """Evidence logs → 10s-bucket per-service line-count frame."""
    from benchmark.detection.d1_template_diff import parse_docker_timestamp

    start = _iso(str(markers["RUN_START"]))
    end = _iso(str(markers["TRIGGER_END"]))
    buckets: dict[int, dict[str, int]] = {}
    logs_dir = Path(runs_root) / instance_id / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start <= stamp <= end):
                continue
            bucket = int((_epoch(stamp) - _epoch(start)) // LOGTS_BUCKET_SECONDS)
            buckets.setdefault(bucket, {})[service] = buckets.setdefault(bucket, {}).get(service, 0) + 1
    rows = [{"time": _epoch(start) + bucket * LOGTS_BUCKET_SECONDS, **counts}
            for bucket, counts in sorted(buckets.items())]
    frame = pd.DataFrame(rows, columns=["time"] + sorted({s for c in buckets.values() for s in c}))
    return frame.fillna(0)


def column_service(column: str, universe: set[str]) -> str | None:
    """`{svc}_{stat}` → service (longest match); logts columns map directly."""
    if column in universe:
        return column
    stem = column.rsplit("_", 1)[0]
    if stem in universe:
        return stem
    hits = [s for s in universe if stem.startswith(s) or s in stem]
    return max(hits, key=len) if hits else None


def service_vectors(results: dict[str, dict[str, Any]], universe: set[str]) -> dict[str, dict[str, float]]:
    """Per-method {service: score}: column scores aggregated by max; ranks
    encoded as 1/(rank+1)."""
    vectors: dict[str, dict[str, float]] = {}
    for method, result in results.items():
        per_service: dict[str, float] = {}
        if "scores" in result:
            for column, score in result["scores"].items():
                service = column_service(str(column), universe)
                if service is not None:
                    per_service[service] = max(per_service.get(service, float("-inf")), float(score))
        else:
            for rank, column in enumerate(result.get("ranks", [])):
                service = column_service(str(column), universe)
                if service is not None and service not in per_service:
                    per_service[service] = 1.0 / (rank + 1)
        vectors[method] = dict(sorted(per_service.items(), key=lambda kv: -kv[1]))
    return vectors


def _resolve_methods(methods: list[str]) -> dict[str, Any]:
    """Import the official implementations from the RCAEval tree (their
    code paths run verbatim; tests stub this out). torai needs the
    causal-learn stack installed."""
    try:
        from RCAEval.e2e.baro import baro, mmbaro  # type: ignore[import-not-found] # noqa: PLC0415
        from RCAEval.e2e.torai import torai  # type: ignore[import-not-found] # noqa: PLC0415
    except ModuleNotFoundError as exc:
        raise SystemExit(
            f"RCAEval tree not importable ({exc}); set OA_T4_RCAEVAL_ROOT to the "
            "RCAEval checkout and pip install pandas scikit-learn causal-learn") from exc
    wired = {"baro": baro, "mmbaro": mmbaro, "torai": torai}
    unknown = [m for m in methods if m not in wired]
    if unknown:
        raise SystemExit(f"methods not wired in this bridge: {unknown} (wired: {sorted(wired)})")
    return {m: wired[m] for m in methods}


def run(metadata_path: Path, runs_root: Path, host_slices: Path, exp: ExperimentDir,
        methods: list[str], scenarios: set[str] | None = None, limit: int | None = None) -> dict[str, Any]:
    dispatch = _resolve_methods(methods)
    unknown = [m for m in methods if m not in dispatch]
    if unknown:
        raise SystemExit(f"methods not wired in this bridge: {unknown} (wired: {sorted(dispatch)})")
    instances = load_instances(metadata_path)
    exp.write_labels(build_labels(instances))
    done = 0
    total = 0
    empty_metric = 0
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
        metric = metric_frame(Path(host_slices) / instance_id, Path(runs_root) / instance_id,
                              _PROJECT_TMPL.format(instance_id=instance_id), markers)
        anomal = metric[metric["time"] >= _epoch(_iso(str(markers["TRIGGER_START"])))] if not metric.empty else metric
        if metric.empty or len(metric) < 4 or len(anomal) < 1:
            empty_metric += 1
            continue
        logts = logts_frame(runs_root, instance_id, markers)
        inject_time = _epoch(_iso(str(markers["TRIGGER_START"])))
        universe = {p.stem for p in (Path(runs_root) / instance_id / "evidence" / "logs").glob("*.log")}
        results: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}
        for method in methods:
            try:
                if method == "baro":
                    results[method] = dispatch[method](metric, inject_time=inject_time)
                else:
                    mm_metric = metric_frame(Path(host_slices) / instance_id,
                                             Path(runs_root) / instance_id,
                                             _PROJECT_TMPL.format(instance_id=instance_id),
                                             markers, grid_seconds=1, anchor_epoch=inject_time)
                    results[method] = dispatch[method](
                        {"metric": mm_metric, "logts": logts}, inject_time=inject_time)
            except Exception as exc:  # noqa: BLE001 - one method failing must not kill the others
                errors[method] = f"{type(exc).__name__}: {exc}"
                continue
        vectors = service_vectors(results, universe)
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        exp.write_score_row({
            "instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]), "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""), "markers": markers,
            "scores": vectors,
            "diagnostics": {"metricRows": int(len(metric)), "logtsRows": int(len(logts)),
                            "seconds": round(seconds, 2), "methodErrors": errors,
                            "metricNormal": int((metric["time"] < inject_time).sum()) if not metric.empty else 0,
                            "metricAnomal": int((metric["time"] >= inject_time).sum()) if not metric.empty else 0},
        })
        exp.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 20 == 0:
            print(f"rcaval: {done} windows done ({empty_metric} skipped empty-metric)", flush=True)
    exp.note_stage_seconds("exportAndScoreSeconds", sum(exp._timings["perInstanceSeconds"].values()))
    return {"generatedAt": _now(), "windows": done, "skippedEmptyMetric": empty_metric,
            "methods": methods}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_rcaval")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-rcaval")
    parser.add_argument("--methods", default="baro,mmbaro")
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)
    methods = [m.strip() for m in args.methods.split(",") if m.strip()]
    cfg = {
        "family": "d4-rca",
        "methods": methods,
        "tier": "T4-non-LLM",
        "pickOnlyMethods": [],
        "bootstrapSeed": BOOTSTRAP_SEED,
        "logtsBucketSeconds": LOGTS_BUCKET_SECONDS,
        "metricSource": "host-slices (continuous collector; per-run stats cannot backfill pre-trigger)",
        "netColumn": "rx counter differenced per interval, negatives clipped",
        "rankEncoding": "mmbaro exports ranks only; score = 1/(rank+1)",
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp_root), args.exp_id, cfg,
        {"metadataPath": str(args.metadata), "metadataSha256": file_sha256(Path(args.metadata)),
         "runsRoot": str(args.runs_root), "hostSlices": str(args.host_slices)})
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.host_slices), exp,
                  methods,
                  scenarios={s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None,
                  limit=args.limit)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
