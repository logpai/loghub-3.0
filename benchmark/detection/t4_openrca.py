"""T4 OpenRCA RCA-Agent bridge (benchmark specification): the ICLR 2025 controller-executor
agent (microsoft/OpenRCA, MIT) over our corpus telemetry.

Faithfulness contract: their RCA_Agent, control_loop, executor, sandboxed
Docker kernel, controller/basic prompts, and api_router run verbatim. Four
documented adaptations (benchmark specification):

1. Dataset export: our window evidence is written into their expected
   dataset layout (`<their tree>/dataset/Loghub-3.0/telemetry/{logs/*.log,
   metrics/*.csv}`) so the SandboxedKernel's default dataset_root resolves
   it; their TELEMETRY_PATHS tuple is extended with "Loghub-3.0/telemetry"
   (additive — the sandbox skips nonexistent dirs, security posture
   unchanged).
2. Basic prompt: their per-system basic prompts (Bank/Telecom/Market) are
   parameterized by system layout — we supply the Loghub-3.0 basic prompt
   (our telemetry schema + the window's observed services as candidate
   components), their per-system bp pattern applied to our system.
3. LLM endpoint: `rca.api_router.get_chat_completion` reads a configs dict
   with a placeholder key and no reasoning-mode field — the adapter
   replaces the configs and the function (same signature) with the Ark
   gateway, the canonical model, `thinking: disabled` (benchmark specification), and the
   standard retry backoff.
4. Answer mapping: their prediction is a free-text RCA summary; the root
   cause component is resolved to the window's service universe by exact
   match first, then most-specific containment (same convention as the
   other T4 adapters). Alert-conditioned like mABC: detection rows carry
   score 1.0 flagged unusable; localization into the d4-rca family.

Prerequisites on the lab (once): docker build -t openrca-executor:local
<rca tree>/rca/baseline/rca_agent/sandbox. Runs on the lab host:

    python3 benchmark/detection/t4_openrca.py export --metadata ... --limit N
    python3 benchmark/detection/t4_openrca.py score  --metadata ... \
        --exp-root .runtime/experiments --exp-id t4-openrca --limit N
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

OPENRCA_ROOT = Path(os.environ.get("OA_T4_OPENRCA_ROOT", ".runtime/third_party_baselines/OpenRCA"))
if str(OPENRCA_ROOT) not in sys.path:
    sys.path.insert(0, str(OPENRCA_ROOT))

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.d2_single_channel import _iso  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.t4_rcaval import _PROJECT_TMPL, metric_frame  # noqa: E402

METHOD = "t4_openrca"
SYSTEM = "Loghub-3.0"
_STATE: dict[str, Any] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def export_window(
    metadata_path: Path,
    runs_root: Path,
    host_slices: Path,
    limit: int | None = None,
    scenarios: set[str] | None = None,
    exclude_services: set[str] | None = None,
    system: str = SYSTEM,
) -> list[dict[str, Any]]:
    """Per window → their dataset layout + the per-window Loghub-3.0 basic prompt."""
    instances = load_instances(metadata_path)
    excl = exclude_services or set()
    root = Path(os.environ.get("OA_T4_OPENRCA_ROOT", str(OPENRCA_ROOT)))
    dataset_root = root / "dataset"
    telemetry_root = dataset_root / system / "telemetry"
    exported: list[dict[str, Any]] = []
    index = 0
    for instance in instances:
        if scenarios is not None and str(instance["scenarioId"]) not in scenarios:
            continue
        if limit is not None and index >= limit:
            break
        markers = instance.get("markers") or {}
        if not (str(markers.get("RUN_START") or "") and str(markers.get("TRIGGER_START") or "")):
            continue
        instance_id = str(instance["instanceId"])
        (telemetry_root / "logs").mkdir(parents=True, exist_ok=True)
        (telemetry_root / "metrics").mkdir(parents=True, exist_ok=True)
        frame = metric_frame(Path(host_slices) / instance_id, Path(runs_root) / instance_id,
                             _PROJECT_TMPL.format(instance_id=instance_id), markers)
        for column in frame.columns:
            if column != "time":
                svc_prefix = column.rsplit("_", 1)[0]
                if svc_prefix in excl:
                    continue
                frame[["time", column]].dropna().to_csv(
                    telemetry_root / "metrics" / f"{column}.csv", index=False)
        services: set[str] = set()
        logs_dir = Path(runs_root) / instance_id / "evidence" / "logs"
        for path in sorted(logs_dir.glob("*.log")):
            if path.stem in excl:
                continue
            services.add(path.stem)
            (telemetry_root / "logs" / path.name).write_bytes(path.read_bytes())
        services.update(
            column.rsplit("_", 1)[0]
            for column in frame.columns
            if column != "time" and column.rsplit("_", 1)[0] not in excl
        )
        trig_iso = str(markers["TRIGGER_START"])
        instruction = (
            f"An alert fired on our microservice stack during {trig_iso}.."
            f"{markers.get('TRIGGER_END', '')}. The telemetry directory "
            f"dataset/{system}/telemetry/ contains this window's per-service logs "
            "(logs/) and per-service metric series (metrics/*.csv, columns time+value). "
            "Investigate the files, comparing the post-alert points against the earlier "
            "baseline points of the same series, and identify the root-cause service.")
        exported.append({"instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
                         "channel": str(instance["channel"]), "round": int(instance["round"]),
                         "component": str(instance.get("component") or ""), "markers": markers,
                         "instruction": instruction,
                         "services": sorted(services)})
        index += 1
    return exported


def _setup_openrca(cfg: dict[str, str]) -> None:
    """Patch their api_router configs + entry function BEFORE their
    controller imports it."""
    import rca.api_router as api_router  # type: ignore[import-not-found] # noqa: PLC0415

    api_router.configs = {"API_KEY": cfg["key"], "API_BASE": cfg["base_url"],
                          "MODEL": cfg["model"], "TEMPERATURE": 0.0}

    def llm_completion(messages: list[dict[str, str]], temperature: float | None = None,
                       tools: Any = None, parallel_tool_calls: bool = False) -> str:
        del tools, parallel_tool_calls  # their controller does not use tools
        body = json.dumps({
            "model": cfg["model"], "messages": messages,
            "temperature": 0.0 if temperature is None else temperature,
            "thinking": {"type": "disabled"},
        })
        request = urllib.request.Request(
            cfg["base_url"].rstrip("/") + "/chat/completions", data=body.encode("utf-8"),
            headers={"Authorization": f"Bearer {cfg['key']}", "Content-Type": "application/json"})
        last_error = ""
        retries = (5, 10, 20, 40, 60, 90)
        for attempt, backoff in enumerate(retries):
            try:
                with urllib.request.urlopen(request, timeout=300) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                content = str(payload["choices"][0]["message"].get("content") or "")
                handle = _STATE.get("log_handle")
                if handle is not None:
                    handle.write(json.dumps({"llmCall": True, "reply": content[:1500]},
                                            sort_keys=True) + "\n")
                    handle.flush()
                return content
            except Exception as exc:  # noqa: BLE001 - network loop
                last_error = str(exc)
                if attempt < len(retries) - 1:
                    time.sleep(backoff)
        raise RuntimeError(f"openrca llm call failed after retries: {last_error}")

    api_router.get_chat_completion = llm_completion


def parse_prediction(prediction: str, services: set[str]) -> dict[str, Any]:
    hit = None
    lowered = prediction.lower()
    for service in sorted(services, key=len, reverse=True):
        if service.lower() in lowered:
            hit = service
            break
    return {
        "fault_detected": True,  # alert-conditioned (benchmark specification, same as mABC)
        "confidence": 1.0 if hit is not None else 0.5,
        "suspect_services": [hit] if hit is not None else [],
        "reason": prediction[:300],
    }


def _parse_shard(spec: str) -> tuple[int, int]:
    parts = spec.split("/")
    if len(parts) != 2:
        raise ValueError(f"invalid --shard {spec!r}; expected k/N (1-indexed)")
    k, n = int(parts[0]), int(parts[1])
    if not (1 <= k <= n):
        raise ValueError(f"invalid --shard {spec!r}; need 1 <= k <= N")
    return k, n


def cmd_export(args: argparse.Namespace) -> int:
    raw_excl = getattr(args, "exclude_services", None)
    system = str(getattr(args, "system", SYSTEM) or SYSTEM)
    excl = {s.strip() for s in str(raw_excl).split(",") if s.strip()} if raw_excl else None
    exported = export_window(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.host_slices),
        args.limit,
        {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None,
        exclude_services=excl,
        system=system,
    )
    (Path(args.out_root) / "cases.json").parent.mkdir(parents=True, exist_ok=True)
    (Path(args.out_root) / "cases.json").write_text(json.dumps(exported, indent=2) + "\n")
    print(json.dumps({"windows": len(exported), "system": system, "excluded": sorted(excl or ())}))
    return 0


def make_bp(services: list[str], trigger_epoch: int, system: str = SYSTEM) -> Any:
    """Their per-system basic prompt as a namespace (ap.rules / bp.schema /
    bp.cand are the three attributes their controller reads)."""
    from types import SimpleNamespace  # noqa: PLC0415

    schema = f"""## TELEMETRY DIRECTORY STRUCTURE:

- The telemetry directory `dataset/{system}/telemetry/` contains `logs/` (one file per
  compose service, raw log lines with a leading timestamp) and `metrics/` (one CSV per
  `{{service}}_{{mem|cpu|net}}` series: columns `time` (epoch seconds) and `value`;
  `mem` is MiB, `cpu` is CPU percent, `net` is per-interval received MiB).

- The alert window starts at epoch {trigger_epoch}; points before it are the same
  stack's healthy baseline — changes already present before it are not faults.

## DATA SCHEMA

- metrics CSVs: `time,value` per row, one row per second of the run window.
- logs: raw application log lines per service.
"""
    cand = "## POSSIBLE ROOT-CAUSE SERVICES:\n\n" + "\n".join(f"- {s}" for s in services)
    return SimpleNamespace(schema=schema, cand=cand)


def cmd_score(args: argparse.Namespace) -> int:
    import logging  # noqa: PLC0415

    out_root = Path(args.out_root)
    cases = json.loads((out_root / "cases.json").read_text())
    system = str(args.system or SYSTEM)
    excl = {s.strip() for s in args.exclude_services.split(",") if s.strip()} if args.exclude_services else set()
    shard_spec = _parse_shard(args.shard) if args.shard else None
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    _setup_openrca(cfg)
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("t4_openrca")
    # their controller resolves SandboxedKernel's default dataset_root to
    # <tree>/dataset — our export lives there, so the kernel is untouched.
    # Import order matters: api_router is patched before the controller
    # binds get_chat_completion.
    import rca.baseline.rca_agent.rca_agent as rca_agent_module  # type: ignore[import-not-found] # noqa: PLC0415
    from rca.baseline.rca_agent.prompt import agent_prompt  # type: ignore[import-not-found] # noqa: PLC0415
    import rca.baseline.rca_agent.sandbox as sandbox_module  # type: ignore[import-not-found] # noqa: PLC0415 - runtime-only tree
    from rca.baseline.rca_agent.sandbox import TELEMETRY_PATHS  # noqa: PLC0415

    if f"{system}/telemetry" not in TELEMETRY_PATHS:
        sandbox_module.TELEMETRY_PATHS = tuple(TELEMETRY_PATHS) + (f"{system}/telemetry",)

    exp_rca = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-rca",
        {"family": "d4-rca", "method": METHOD, "methods": [METHOD], "tier": "T4",
         "pickOnlyMethods": [], "bootstrapSeed": BOOTSTRAP_SEED,
         "excludeServices": sorted(excl), "system": system,
         "detectionUsable": False,
         "note": "alert-conditioned method (same policy as mABC)"},
        {"metadataPath": args.metadata, "metadataSha256": file_sha256(Path(args.metadata)),
         "runsRoot": args.runs_root, "openrcaRoot": str(OPENRCA_ROOT), "model": cfg["model"]})
    exp_detect = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-detect",
        {"family": "t4-detect", "method": METHOD, "methods": [METHOD], "tier": "T4",
         "detectionUsable": False,
         "excludeServices": sorted(excl), "system": system,
         "note": "alert-conditioned: score fixed at 1.0, excluded from detection tables",
         "bootstrapSeed": BOOTSTRAP_SEED, "model": cfg["model"]},
        {"metadataPath": args.metadata, "metadataSha256": file_sha256(Path(args.metadata))})
    instances = load_instances(Path(args.metadata))
    exp_rca.write_labels(build_labels(instances))
    exp_detect.write_labels(build_labels(instances))
    traj_dir = exp_detect.path / "logs" / "trajectory"
    traj_dir.mkdir(parents=True, exist_ok=True)
    scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    scored_ids: set[str] = set()
    existing_scores = exp_detect.path / "scores.jsonl"
    if existing_scores.exists():
        for line in existing_scores.read_text(encoding="utf-8").splitlines():
            try:
                scored_ids.add(json.loads(line)["instanceId"])
            except (json.JSONDecodeError, KeyError):
                continue
    done = 0
    agent = rca_agent_module.RCA_Agent(agent_prompt, None)  # ap = their module (ap.rules); bp per-window
    filtered_cases = [c for c in cases if scenarios is None or c["scenarioId"] in scenarios]
    if shard_spec is not None:
        k, n = shard_spec
        filtered_cases = [c for idx, c in enumerate(filtered_cases) if idx % n == k - 1]
    for case in filtered_cases:
        if args.limit is not None and done >= args.limit:
            break
        instance_id = case["instanceId"]
        if instance_id in scored_ids:
            done += 1
            continue
        services_list = [s for s in case["services"] if s not in excl]
        services = set(services_list)
        trigger_epoch = int(_iso(str(case["markers"]["TRIGGER_START"])).timestamp())
        agent.bp = make_bp(services_list, trigger_epoch, system=system)  # per-window schema + candidates
        _STATE["log_handle"] = (traj_dir / f"{instance_id}.jsonl").open("w", encoding="utf-8")
        start_ts = datetime.now(timezone.utc)
        run_error = ""
        prediction: Any = ""
        trajectory: Any = ""
        try:
            prediction, trajectory, _prompt = agent.run(case["instruction"], logger)
        except Exception as exc:  # noqa: BLE001 - fail-open per window
            run_error = f"{type(exc).__name__}: {exc}"
        finally:
            _STATE["log_handle"].close()
            _STATE["log_handle"] = None
        final: dict[str, Any] = parse_prediction(str(prediction), services) if not run_error else {
            "fault_detected": True, "confidence": 0.5, "suspect_services": [], "reason": run_error[:300]
        }
        (traj_dir / f"{instance_id}.jsonl").write_text(json.dumps({
            "final": final, "prediction": str(prediction)[:1500],
            "runError": run_error,
            "trajectory": str(trajectory)[:8000]}, sort_keys=True) + "\n", encoding="utf-8")
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        base_row = {"instanceId": instance_id, "scenarioId": case["scenarioId"],
                    "round": int(case["round"]), "channel": case["channel"],
                    "component": case["component"], "markers": case["markers"],
                    "diagnostics": {"seconds": round(seconds, 1),
                                    "runError": bool(run_error),
                                    "parseError": final["suspect_services"] == []}}
        exp_rca.write_score_row(dict(base_row, scores={METHOD: dict.fromkeys(final["suspect_services"], 1.0)}))
        exp_detect.write_score_row(dict(base_row, scores={METHOD: 1.0}))
        exp_detect.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 5 == 0:
            print(f"openrca: {done} windows done", flush=True)
    exp_detect.note_stage_seconds("agentSeconds", sum(exp_detect._timings["perInstanceSeconds"].values()))
    exp_detect.close()
    exp_rca.close()
    print(json.dumps({"generatedAt": _now(), "windows": done}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_openrca")
    parser.add_argument("cmd", choices=["export", "score"])
    parser.add_argument("--metadata", default=str(ROOT / ".runtime" / "dataset-40" / "metadata.jsonl"))
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--out-root", default=str(ROOT / ".runtime" / "openrca"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-openrca")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--exclude-services", default="", help="comma-separated compose services to exclude live")
    parser.add_argument("--system", default=SYSTEM, help="dataset subdir name under OpenRCA dataset/")
    parser.add_argument("--shard", default=None, help="optional 1-indexed shard k/N for parallel scoring")
    args = parser.parse_args(argv)
    return {"export": cmd_export, "score": cmd_score}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
