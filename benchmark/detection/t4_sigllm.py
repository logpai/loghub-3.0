"""T4 SigLLM bridge (benchmark specification): frozen-LLM prompting anomaly detection on
the metric series (DSAA 2024, MIT, sintel-dev/sigllm — pip package, Orion
framework, official JSON pipelines run verbatim).

Faithfulness contract: the official `SigLLM` class + their
`gpt_prompter.json` pipeline run as published. Four documented
adaptations (benchmark specification):

1. LLM endpoint: their GPT primitive uses `OpenAI()` default-env auth —
   the adapter exports `OPENAI_API_KEY`/`OPENAI_BASE_URL` to the Ark
   gateway (the openai client reads both from the environment);
2. model name: the pipeline's GPT model hyperparameter is overridden to
   the canonical configured model;
3. tiktoken alias: their primitive calls
   `tiktoken.encoding_for_model(model)` which only knows OpenAI names —
   the adapter registers an alias to cl100k_base for the configured model
   (token accounting only, never sent to the gateway);
4. aggregation interval: their JSON defaults to 6h buckets (their KPI
   cadence); overridden to the median cadence of our series.

Per window: one SigLLM run per service per selected stat (default `mem`
only — cost control, recorded in config; `--stats` widens it). Anomaly
intervals overlapping the trigger+ambient segment give the per-service
score (max anomaly score); window detection score = max over services.
Both families from one run.

Runs on the lab host (pip install sigllm; OPENAI_* env; OA_LLM_* config):

    python3 benchmark/detection/t4_sigllm.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --host-slices .runtime/dataset-40/host-slices \
        --exp-root .runtime/experiments --exp-id t4-sigllm
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.t4_rcaval import _PROJECT_TMPL, metric_frame  # noqa: E402

METHOD = "t4_sigllm"
STATS = ("mem", "cpu", "net")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def apply_shims(cfg: dict[str, str]) -> None:
    """Env + tiktoken adaptations (see module docstring). Idempotent."""
    os.environ["OPENAI_API_KEY"] = cfg["key"]
    os.environ["OPENAI_BASE_URL"] = cfg["base_url"]
    import tiktoken  # noqa: PLC0415 - sigllm dependency

    alias = "cl100k_base"
    for model in {cfg["model"], "gpt-4o-mini", "gpt-3.5-turbo"}:
        try:
            tiktoken.encoding_for_model(model)
        except (KeyError, ValueError):
            try:
                tiktoken.model.MODEL_TO_ENCODING[model] = alias
            except AttributeError:
                pass

    # Ark's gateway-default light reasoning drains the small max_tokens
    # budget their forecast calls set (content came back EMPTY on every call
    # while reasoning_content absorbed the budget - the all-zero first wave);
    # disable thinking on the primitive's client, matching the
    # OA_LLM_THINKING=disabled policy the rest of step 14 runs under
    # (benchmark specification). Verified 2026-11-26: default -> content empty; disabled ->
    # content = the anomalous value. Skipped silently in environments
    # without the runtime deps (local unit tests) - the patch only matters
    # where sigllm actually runs.
    try:
        import sigllm.primitives.prompting.gpt as _gpt_mod  # type: ignore[import-not-found] # noqa: PLC0415 - their module
    except ModuleNotFoundError:
        return
    _orig_init = _gpt_mod.GPT.__init__

    def _patched_init(self: Any, *args: Any, **kwargs: Any) -> None:
        _orig_init(self, *args, **kwargs)
        _completions = self.client.chat.completions
        _orig_create = _completions.create

        def _create(*a: Any, **kw: Any) -> Any:
            kw["extra_body"] = {**(kw.get("extra_body") or {}),
                                "thinking": {"type": "disabled"}}
            return _orig_create(*a, **kw)

        _completions.create = _create

    _gpt_mod.GPT.__init__ = _patched_init


def resolve_pipeline_json(model_id: str) -> str:
    """Locate the installed sigllm gpt_prompter pipeline JSON."""
    from sigllm import pipelines  # noqa: PLC0415 - pip package

    candidate = Path(pipelines.__file__).parent / "prompter" / "gpt_prompter.json"
    if not candidate.exists():
        raise SystemExit(f"sigllm gpt_prompter.json not found at {candidate}")
    return str(candidate)


def run_sigllm_series(series: Any, pipeline_json: str, cfg: dict[str, str],
                      interval: int) -> Any:
    """One official SigLLM run over one univariate series (timestamp, value).
    Kept behind one function so tests can stub the framework."""
    import pandas as pd  # noqa: PLC0415
    from sigllm.core import SigLLM  # type: ignore[import-not-found] # noqa: PLC0415 - their API

    hyperparameters = {
        "mlstars.custom.timeseries_preprocessing.time_segments_aggregate#1": {
            "interval": interval, "method": "mean"},
        # this sigllm revision names the model knob `name` (their OpenAI()
        # client picks up OPENAI_API_KEY/OPENAI_BASE_URL from the env the
        # adapter exports); samples capped at 5 - the OpenAI-compatible gateway rejects
        # n > 5 (their default 10 targets the OpenAI cap)
        "sigllm.primitives.prompting.gpt.GPT#1": {"name": cfg["model"], "samples": 5},
    }
    data = pd.DataFrame({"timestamp": series["timestamp"].astype("int64"), "value": series["value"]})
    # shape adaptation (benchmark specification input-shape class, not quality tuning): the
    # shipped defaults (window_size=200, step=40) target multi-thousand-point
    # benchmark series. The window must fit the AGGREGATED length (the
    # aggregation roughly halves a 5s-cadence series; deriving the window from
    # the pre-aggregation length lands on 0 windows at the knife edge), so
    # measure it with the same primitive call the pipeline will make
    from mlstars.custom.timeseries_preprocessing import (  # type: ignore[import-not-found] # noqa: PLC0415 - their primitive
        time_segments_aggregate)
    aggregated = time_segments_aggregate(data, interval=interval, method="mean",
                                         time_column="timestamp")[0]
    n_agg = len(aggregated)
    window_size = max(2, min(200, n_agg // 2))
    hyperparameters["sigllm.primitives.prompting.timeseries_preprocessing.rolling_window_sequences#1"] = {
        "window_size": window_size, "step_size": window_size}
    pipeline = SigLLM(pipeline=pipeline_json, hyperparameters=hyperparameters)
    # this SigLLM revision exposes detect() as its native entry (zero-shot
    # prompting, returns start/end/score rows); the Orion fit/predict split
    # does not exist on it
    return pipeline.detect(data)


def window_service_scores(frame: Any, markers: dict[str, str], pipeline_json: str,
                          cfg: dict[str, str], stats: list[str], interval: int,
                          log_handle: Any) -> dict[str, float]:
    """Per-service max anomaly score from SigLLM runs over the selected stats."""
    inj = _iso(str(markers["TRIGGER_START"])).timestamp()
    end = _iso(str(markers.get("RUN_END") or markers["TRIGGER_END"])).timestamp()
    per_service: dict[str, float] = {}
    services: set[str] = set()
    for column in frame.columns:
        for suffix in (f"_{s}" for s in stats):
            if column != "time" and column.endswith(suffix):
                services.add(column[: -len(suffix)])
                break
    for service in sorted(services):
        best = 0.0
        for suffix in (f"_{s}" for s in stats):
            column = f"{service}{suffix}"
            if column not in frame.columns:
                continue
            # feed the WHOLE run series: the pipeline's aggregation + window
            # derivation needs enough points (trigger-only slices land on the
            # empty-window edge); scoring still only counts events that
            # overlap the trigger window
            sub = frame[["time", column]].dropna()
            if len(sub) < 8:
                continue  # starved stat; other stats may still cover
            result = run_sigllm_series(sub.rename(columns={"time": "timestamp",
                                                           column: "value"}),
                                       pipeline_json, cfg, interval)
            anomalies = getattr(result, "iterrows", None)
            if anomalies is None:
                continue
            for _, row in result.iterrows():
                start = float(row.get("start", 0))
                ev_end = float(row.get("end", start))
                score = float(row.get("score", 0) or 1.0)
                if ev_end >= inj and start <= end and score > best:
                    best = score  # event overlaps the trigger window
        per_service[service] = best
        if log_handle is not None:
            log_handle.write(json.dumps({"service": service, "score": best}, sort_keys=True) + "\n")
            log_handle.flush()
    return per_service


def run(metadata_path: Path, runs_root: Path, host_slices: Path, exp_detect: ExperimentDir,
        exp_rca: ExperimentDir, cfg: dict[str, str], stats: list[str],
        scenarios: set[str] | None = None, limit: int | None = None,
        shard_idx: int | None = None, shard_total: int | None = None) -> dict[str, Any]:
    pipeline_json = resolve_pipeline_json(cfg["model"])
    cadence = int(os.environ.get("OA_T4_SIGLLM_INTERVAL", "10"))
    instances = load_instances(metadata_path)
    full_labels = build_labels(instances)
    if shard_idx is not None and shard_total:
        # parallel shards share the exp dir: seed the full-corpus labels once
        if not (exp_detect.path / "labels.json").exists():
            exp_detect.write_labels(full_labels)
            exp_rca.write_labels(full_labels)
        instances = [inst for i, inst in enumerate(instances)
                     if i % shard_total == shard_idx - 1]
    else:
        exp_detect.write_labels(full_labels)
        exp_rca.write_labels(full_labels)
    # resume: skip instances already scored in the reopened dir (rows are
    # flushed per write, so parallel shards appending one dir stay line-atomic;
    # windows take minutes, so shard init/close never overlap)
    scored: set[str] = set()
    scores_path = exp_detect.path / "scores.jsonl"
    if scores_path.exists():
        for line in scores_path.read_text(encoding="utf-8").splitlines():
            try:
                scored.add(json.loads(line)["instanceId"])
            except (json.JSONDecodeError, KeyError):
                continue
    raw_dump = exp_detect.path / "logs" / "per-service-scores.jsonl"
    raw_handle = raw_dump.open("a", encoding="utf-8")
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
        if instance_id in scored:
            done += 1
            continue
        start_ts = datetime.now(timezone.utc)
        frame = metric_frame(Path(host_slices) / instance_id, Path(runs_root) / instance_id,
                             _PROJECT_TMPL.format(instance_id=instance_id), markers)
        if frame.empty or len(frame) < 4:
            skipped += 1
            continue
        per_service = window_service_scores(frame, markers, pipeline_json, cfg, stats,
                                            cadence, raw_handle)
        detection = max(per_service.values()) if per_service else 0.0
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        base_row = {
            "instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]), "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""), "markers": markers,
            "diagnostics": {"metricRows": int(len(frame)), "services": len(per_service),
                            "seconds": round(seconds, 1)},
        }
        exp_detect.write_score_row(dict(base_row, scores={METHOD: float(detection)}))
        exp_rca.write_score_row(dict(base_row, scores={METHOD: per_service}))
        exp_detect.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 5 == 0:
            print(f"sigllm: {done} windows done ({skipped} skipped)", flush=True)
    raw_handle.close()
    exp_detect.note_stage_seconds("scoreSeconds", sum(exp_detect._timings["perInstanceSeconds"].values()))
    return {"generatedAt": _now(), "windows": done, "skipped": skipped, "stats": stats,
            "interval": cadence}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_sigllm")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-sigllm")
    parser.add_argument("--stats", default="mem", help="comma-separated stats to run (cost: each stat multiplies LLM calls)")
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--shard", default=None,
                        help="K/N: process cases whose index modulo N equals K-1")
    args = parser.parse_args(argv)
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    apply_shims(cfg)
    pointer = {"metadataPath": args.metadata, "metadataSha256": file_sha256(Path(args.metadata)),
               "runsRoot": args.runs_root, "hostSlices": args.host_slices, "model": cfg["model"]}
    exp_detect = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-detect",
        {"family": "t4-detect", "method": METHOD, "methods": [METHOD], "tier": "T4-non-LLM-head",
         "stats": [s.strip() for s in args.stats.split(",")], "pipeline": "gpt_prompter.json",
         "thinking": "disabled via OA_LLM_THINKING=disabled (llm_call path NOT used; openai env)",
         "bootstrapSeed": BOOTSTRAP_SEED},
        pointer, allow_reopen=True)
    exp_rca = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-rca",
        {"family": "d4-rca", "method": METHOD, "methods": [METHOD], "tier": "T4-non-LLM-head",
         "pickOnlyMethods": [], "bootstrapSeed": BOOTSTRAP_SEED},
        pointer, allow_reopen=True)
    scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    shard_idx = shard_total = None
    if args.shard:
        head, sep, tail = args.shard.partition("/")
        if not sep or not head.isdigit() or not tail.isdigit():
            raise SystemExit("--shard expects K/N with integer K and N")
        shard_idx, shard_total = int(head), int(tail)
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.host_slices),
                  exp_detect, exp_rca, cfg, [s.strip() for s in args.stats.split(",")],
                  scenarios=scenarios, limit=args.limit,
                  shard_idx=shard_idx, shard_total=shard_total)
    exp_detect.close()
    exp_rca.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
