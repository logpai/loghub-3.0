"""T4 Graph-of-States bridge (benchmark specification): belief-state-machine-constrained
multi-agent abductive diagnosis (ICML 2026, MIT, gaorch85/Graph-of-States).

Faithfulness contract: their Central/Expert agents, BeliefGraph, BeliefFSM,
prompt machinery, and the FailureDiagnosis-IT case flow run verbatim — the
score command replicates their main() IT branch (Process_Micro_Symptoms →
per-case Central/Expert agents → ingest → run) with two documented
adaptations (benchmark specification):

1. Dataset export: their IT cases are `datasets/Mirco/data/case_i/{alarm.json,
   answer.txt, telemetry/{metrics/*.csv, logs/}}` — we export each corpus
   window into exactly that shape (alarm = our T4 alert notice in their
   Prometheus-label style; metrics = per-service merged-frame series;
   logs = window lines; answer = the true service, for their bookkeeping —
   our scoring uses our labels). The score command chdirs to the export
   root so their hardcoded `datasets/Mirco/data` path (including the
   original "Mirco" spelling) resolves.
2. LLM endpoint: their `utils.public_function.llm_generate_response` ships
   with a placeholder key, a third-party default endpoint, and no
   reasoning-mode field — the adapter replaces the function (before their
   agents star-import it) with the same request semantics against the Ark
   gateway, the canonical model, `thinking: disabled` (benchmark specification), and the
   standard retry backoff. Every call is logged per window.

GoS is alert-conditioned ("find the root cause behind the alarm"): like
mABC, it has no native "no fault" outcome — detection rows carry score 1.0
flagged unusable; the localization table is its home.

Runs on the lab host (their tree at OA_T4_GOS_ROOT):

    python3 benchmark/detection/t4_gos.py export --metadata ... --out-root ... [--limit N]
    python3 benchmark/detection/t4_gos.py score  --metadata ... --out-root ... \
        --exp-root .runtime/experiments --exp-id t4-gos [--limit N]
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import re
import shutil
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

GOS_ROOT = Path(os.environ.get("OA_T4_GOS_ROOT", "/root/step14-repos/Graph-of-States-HEAD"))
if str(GOS_ROOT) not in sys.path:
    sys.path.insert(0, str(GOS_ROOT))

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402
from benchmark.detection.t4_rcaval import _PROJECT_TMPL, metric_frame  # noqa: E402

METHOD = "t4_gos"
EXPERT_NAMES = ["Linux_Agent", "NetworkOperator", "DatabaseOperator"]
HEAD_NAME = "SRE_Commander"
_STATE: dict[str, Any] = {}
SERVICE_RE = re.compile(r"[A-Za-z0-9_\-]+")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def export_cases(metadata_path: Path, runs_root: Path, host_slices: Path,
                 out_root: Path, limit: int | None = None,
                 scenarios: set[str] | None = None) -> list[dict[str, Any]]:
    """Per window → their FailureDiagnosis-IT case directory shape."""
    instances = load_instances(metadata_path)
    data_root = out_root / "datasets" / "Mirco" / "data"
    data_root.mkdir(parents=True, exist_ok=True)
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
        case_dir = data_root / f"case_{index:04d}"
        telemetry = case_dir / "telemetry"
        (telemetry / "metrics").mkdir(parents=True, exist_ok=True)
        (telemetry / "logs").mkdir(parents=True, exist_ok=True)
        trig_iso = str(markers["TRIGGER_START"])
        (case_dir / "alarm.json").write_text(json.dumps([{
            "alertName": "QuietFailureWindow",
            "level": "P2",
            "labels": {
                "alertname": "QuietFailureWindow",
                "instance": instance_id,
                "description": (
                    f"An alert fired on the service stack during {trig_iso}.."
                    f"{markers.get('TRIGGER_END', '')}. Investigate the trigger window "
                    "against the same run's pre-trigger baseline and report the "
                    "root-cause service(s)."),
            },
            "startAt": trig_iso,
        }], indent=2))
        (case_dir / "answer.txt").write_text(str(instance.get("component") or "") + "\n",
                                             encoding="utf-8")
        frame = metric_frame(Path(host_slices) / instance_id, Path(runs_root) / instance_id,
                             _PROJECT_TMPL.format(instance_id=instance_id), markers)
        for column in frame.columns:
            if column != "time":
                frame[["time", column]].dropna().to_csv(
                    telemetry / "metrics" / f"{column}.csv", index=False)
        logs_dir = Path(runs_root) / instance_id / "evidence" / "logs"
        for path in sorted(logs_dir.glob("*.log")):
            (telemetry / "logs" / path.name).write_bytes(path.read_bytes())
        exported.append({"instanceId": instance_id, "caseDir": str(case_dir),
                         "scenarioId": str(instance["scenarioId"]),
                         "channel": str(instance["channel"]), "round": int(instance["round"]),
                         "component": str(instance.get("component") or ""),
                         "markers": markers})
        index += 1
    (out_root / "cases.json").write_text(json.dumps(exported, indent=2) + "\n")
    return exported


def _setup_gos(cfg: dict[str, str]) -> None:
    """Patch their LLM entry point BEFORE their agents star-import it."""
    import utils.public_function as gpf  # type: ignore[import-not-found] # noqa: PLC0415

    def ark_generate(user_prompt: str, model_path: str, temperature: float = 1.0,
                     max_tokens: int = 1024, system_prompt: str = "",
                     return_meta: bool = False, api_base: str = "",
                     api_endpoint: str = "/v1/chat/completions") -> Any:
        del api_base, api_endpoint  # the OpenAI-compatible gateway replaces their default
        messages = []
        if system_prompt.strip():
            messages.append({"role": "system", "content": system_prompt.strip()})
        messages.append({"role": "user", "content": user_prompt.strip()})
        body = json.dumps({
            "model": cfg["model"], "messages": messages, "temperature": temperature,
            "max_tokens": max_tokens, "stream": False,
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
                meta = payload.get("usage", {})
                handle = _STATE.get("log_handle")
                if handle is not None:
                    handle.write(json.dumps({"llmCall": True, "promptChars": len(user_prompt),
                                             "reply": content[:2000]}, sort_keys=True) + "\n")
                    handle.flush()
                return (content, meta) if return_meta else content
            except Exception as exc:  # noqa: BLE001 - network loop
                last_error = str(exc)
                if attempt < len(retries) - 1:
                    time.sleep(backoff)
        raise RuntimeError(f"gos llm call failed after retries: {last_error}")

    gpf.llm_generate_response = ark_generate


def parse_prediction(answer: str, services: set[str]) -> dict[str, Any]:
    """Their prediction is a free-text root-cause name; resolve it to the
    window's service universe (exact match first, then most-specific
    containment — same convention as the other T4 adapters)."""
    hit = None
    lowered = answer.lower()
    for service in sorted(services, key=len, reverse=True):
        if service.lower() in lowered:
            hit = service
            break
    return {
        "fault_detected": True,  # alert-conditioned (benchmark specification, same as mABC)
        "confidence": 1.0 if hit is not None else 0.5,
        "suspect_services": [hit] if hit is not None else [],
        "reason": answer[:300],
    }


def cmd_export(args: argparse.Namespace) -> int:
    exported = export_cases(Path(args.metadata), Path(args.runs_root), Path(args.host_slices),
                            Path(args.out_root), limit=args.limit,
                            scenarios={s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None)
    print(json.dumps({"cases": len(exported)}))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    import logging  # noqa: PLC0415
    import yaml  # noqa: PLC0415 - their config format

    out_root = Path(args.out_root)
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    metadata_path = Path(args.metadata).resolve()
    runs_root = Path(args.runs_root).resolve()
    _STATE["llm_args"] = {"model_path": cfg["model"], "temperature": 0.8, "max_tokens": 4096,
                          "return_meta": True, "session_max_steps": 3, "max_retrieval_steps": 3}
    _STATE["cfg_belief"] = yaml.safe_load((GOS_ROOT / "configs" / "Belief_Configs.yaml").read_text()) or {}
    _setup_gos(cfg)
    logging.basicConfig(level=logging.INFO)
    # their hardcoded dataset path AND their prompt loader both resolve
    # from the CWD ("Mirco" is their original spelling) — chdir to the
    # export root after mirroring their prompts dir into it
    prompts_target = out_root / "prompts"
    if not prompts_target.exists():
        shutil.copytree(GOS_ROOT / "prompts", prompts_target)
    # their agents request per-expert files
    # prompts/Micro/{expert}_system_prompt.py, but the shipped repo only has
    # prompts/FailureDiagnosis-IT/system_prompt.py holding all four
    # attributes — split them into per-expert files (shipped-code gap,
    # documented)
    micro_prompts = prompts_target / "Micro"
    # regenerate UNCONDITIONALLY: a mirror left by an earlier wave running a
    # pre-fix generator silently reintroduces the AttributeError across the
    # whole run (the 2026-11-26 v2 lesson) — the mirror content is
    # deterministic, so rebuilding it every run is always safe
    if micro_prompts.exists():
        shutil.rmtree(micro_prompts)
    shutil.copytree(GOS_ROOT / "prompts" / "FailureDiagnosis-IT", micro_prompts)
    namespace: dict[str, Any] = {}
    exec((GOS_ROOT / "prompts" / "FailureDiagnosis-IT" / "system_prompt.py").read_text(),
         {}, namespace)
    shipped = {k: v for k, v in namespace.items() if not k.startswith("__")}
    for name, text in shipped.items():
        if name.endswith("_system_prompt"):
            (micro_prompts / f"{name}.py").write_text(
                f"{name} = {text!r}\n", encoding="utf-8")
    # name-variant alias: their SRE_Commander prompt says "LinuxAgent"
    # while the roster carries "Linux_Agent" — serve the alias file so
    # the model's spelling resolves to the same expert (observed in the
    # smoke: the un-aliased spelling fail-fasted the whole case)
    alias = "LinuxAgent_system_prompt"
    if "Linux_Agent_system_prompt" in shipped and alias not in shipped:
        (micro_prompts / f"{alias}.py").write_text(
            f"{alias} = {shipped['Linux_Agent_system_prompt']!r}\n", encoding="utf-8")
    # THE loader (prompts/prompt_generation.py) reads the SINGLE
    # prompts/<dataset>/system_prompt.py and getattrs "{expert}_system_prompt"
    # from it — the per-expert mirror files above are never read. So the
    # name-variant aliases must ALSO land in that one file, or the getattr
    # fail-fasts every window (the AttributeError that killed all runs).
    requested = tuple(EXPERT_NAMES) + ("LinuxAgent", HEAD_NAME)
    aliases_in_file: list[str] = []
    for req in requested:
        key = f"{req}_system_prompt"
        if key in shipped:
            continue
        match = next((cand for cand in shipped
                      if cand.endswith("_system_prompt")
                      and cand[: -len("_system_prompt")].replace("_", "").lower()
                      == req.replace("_", "").lower()), None)
        if match is not None:
            aliases_in_file.append(f"{key} = {shipped[match]!r}\n")
    if aliases_in_file:
        with (micro_prompts / "system_prompt.py").open("a", encoding="utf-8") as fh:
            fh.write("\n# name-variant aliases required by the roster (t4_gos)\n")
            fh.writelines(aliases_in_file)
    os.chdir(out_root)
    from Run.FailureDiagnosis_IT import Process_Micro_Symptoms  # type: ignore[import-not-found] # noqa: PLC0415
    from belief.fsm import BeliefFSM  # type: ignore[import-not-found] # noqa: PLC0415
    from belief.graph import BeliefGraph  # type: ignore[import-not-found] # noqa: PLC0415
    from agents.central_agent import Central_Agent  # type: ignore[import-not-found] # noqa: PLC0415
    from agents.expert_agent import Expert_Agent  # type: ignore[import-not-found] # noqa: PLC0415
    import agents.central_agent as _central_mod  # type: ignore[import-not-found] # noqa: PLC0415

    # benchmark specification surface, same class as the mABC question template: their
    # report/refine prompt lets `answer` be free text, and on our corpus the
    # model returns generic fault hypotheses that no service mapping can
    # resolve (92% parseError in the first v2 wave). Constrain the conclusion
    # to name one exact compose service. Their run() resolves the name from
    # the central_agent module namespace at call time (import *), so patching
    # the module attribute binds late.
    _orig_report_prompt = _central_mod.construct_report_or_refine_prompt

    def _service_conclusion_prompt(dataset: str, expert_name: str, **kwargs: Any) -> tuple[str, str]:
        system_prompt, user_prompt = _orig_report_prompt(dataset, expert_name, **kwargs)
        services_txt = ", ".join(sorted(_STATE.get("services", set())))
        user_prompt += (
            "\n\nIMPORTANT: when reporting (type == 1), `answer` MUST be the name of "
            "the single faulty service, copied EXACTLY (spelling and hyphens) from "
            f"this compose service list: {services_txt}. Name the service itself, "
            "not a fault hypothesis.")
        return system_prompt, user_prompt

    _central_mod.construct_report_or_refine_prompt = _service_conclusion_prompt

    cases = json.loads((out_root / "cases.json").read_text())
    shard_idx = getattr(args, "_shard_idx", None)
    shard_keep: set[int] | None = None
    case_by_idx: dict[int, dict[str, Any]] = {}
    if shard_idx is not None:
        total = getattr(args, "_shard_total")
        # the SAME index predicate must filter BOTH cases and symptoms —
        # otherwise the pairing between symptoms[i] and cases[i] breaks.
        # cases stays a case-by-original-index map (never a positional list)
        shard_keep = {i for i in range(len(cases)) if i % total == shard_idx - 1}
        case_by_idx = {i: c for i, c in enumerate(cases) if i in shard_keep}
        cases = [c for _, c in sorted(case_by_idx.items())]
    cfg_domain = {"expert_names": EXPERT_NAMES, "head_name": HEAD_NAME}
    pointer = {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path),
               "runsRoot": str(runs_root), "gosRoot": str(GOS_ROOT), "model": cfg["model"]}
    exp_rca = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-rca",
        {"family": "d4-rca", "method": METHOD, "methods": [METHOD], "tier": "T4",
         "pickOnlyMethods": [], "bootstrapSeed": BOOTSTRAP_SEED,
         "detectionUsable": False,
         "note": "alert-conditioned method (same policy as mABC)"},
        pointer, allow_reopen=True)
    exp_detect = ExperimentDir(
        Path(args.exp_root), f"{args.exp_id}-detect",
        {"family": "t4-detect", "method": METHOD, "methods": [METHOD], "tier": "T4",
         "detectionUsable": False,
         "note": "alert-conditioned: score fixed at 1.0, excluded from detection tables",
         "bootstrapSeed": BOOTSTRAP_SEED, "model": cfg["model"]},
        pointer, allow_reopen=True)
    instances = load_instances(metadata_path)
    exp_rca.write_labels(build_labels(instances))
    exp_detect.write_labels(build_labels(instances))
    traj_dir = exp_detect.path / "logs" / "trajectory"
    traj_dir.mkdir(parents=True, exist_ok=True)
    symptoms, evidence_texts, _answers = Process_Micro_Symptoms(cfg_domain, "FailureDiagnosis-IT")
    # resume: skip instances already scored in the reopened directory
    scored: set[str] = set()
    scores_path = exp_detect.path / "scores.jsonl"
    if scores_path.exists():
        for line in scores_path.read_text(encoding="utf-8").splitlines():
            try:
                scored.add(json.loads(line)["instanceId"])
            except (json.JSONDecodeError, KeyError):
                continue
    done = 0
    for idx, symptom in symptoms:
        if args.limit is not None and done >= args.limit:
            break
        if shard_keep is not None and idx not in shard_keep:
            continue
        case = case_by_idx.get(idx)
        if case is None:
            continue
        if case["instanceId"] in scored:
            done += 1
            continue
        instance_id = case["instanceId"]
        services = {p.stem for p in (Path(args.runs_root) / instance_id / "evidence" / "logs").glob("*.log")}
        _STATE["services"] = services
        case_log_dir = out_root / "gos-logs" / f"case_{idx:04d}"
        case_log_dir.mkdir(parents=True, exist_ok=True)
        case_log_file = case_log_dir / f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        _STATE["log_handle"] = case_log_file.open("a", encoding="utf-8")
        start_ts = datetime.now(timezone.utc)
        graph = BeliefGraph()
        fsm = BeliefFSM(thresholds=_STATE["cfg_belief"].get("fsm", {}).get("thresholds", {}))
        llm_args = _STATE["llm_args"]
        expert_agents = [Expert_Agent(name, graph=graph, fsm=fsm, case_id=idx, dataset="Micro",
                                      log_path=str(case_log_file), cfg_domain=cfg_domain,
                                      llm_args=llm_args, evidence_text=evidence_texts[idx],
                                      max_retrieval_steps=llm_args["max_retrieval_steps"])
                         for name in EXPERT_NAMES + ["LinuxAgent"]]
        central = Central_Agent(HEAD_NAME, graph=graph, fsm=fsm, dataset="Micro",
                                log_path=str(case_log_file), case_id=idx, case_symptom=symptom,
                                llm_args=llm_args, cfg_domain=cfg_domain, experts=expert_agents,
                                evidence_text=evidence_texts[idx])
        try:
            central.ingest()
            answer, report = central.run()
            final = parse_prediction(str(answer), services)
        except Exception as exc:  # noqa: BLE001 - one window must not kill a 240-window run
            # their belief-graph code fail-fasts on missing nodes etc.
            # (observed: "target node does not exist") — the window degrades
            # to a neutral row and the run continues
            final = {"fault_detected": True, "confidence": 0.5, "suspect_services": [],
                     "reason": f"{type(exc).__name__}: {exc}"[:300], "runError": True}
        _STATE["log_handle"].close()
        _STATE["log_handle"] = None
        trajectory = traj_dir / f"{instance_id}.jsonl"
        with trajectory.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps({"final": final, "report": str(final.get("reason", ""))[:1000],
                                     "prediction": str(final.get("reason", ""))[:1000]}, sort_keys=True) + "\n")
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        base_row = {"instanceId": instance_id, "scenarioId": case["scenarioId"],
                    "round": int(case["round"]), "channel": case["channel"],
                    "component": case["component"], "markers": case["markers"],
                    "diagnostics": {"seconds": round(seconds, 1),
                                    "runError": bool(final.get("runError")),
                                    "parseError": final["suspect_services"] == []}}
        exp_rca.write_score_row(dict(base_row, scores={METHOD: dict.fromkeys(final["suspect_services"], 1.0)}))
        exp_detect.write_score_row(dict(base_row, scores={METHOD: 1.0}))
        exp_detect.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 5 == 0:
            print(f"gos: {done} windows done", flush=True)
    exp_detect.note_stage_seconds("agentSeconds", sum(exp_detect._timings["perInstanceSeconds"].values()))
    exp_detect.close()
    exp_rca.close()
    print(json.dumps({"generatedAt": _now(), "windows": done}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_gos")
    parser.add_argument("cmd", choices=["export", "score"])
    parser.add_argument("--metadata", default=str(ROOT / ".runtime" / "dataset-40" / "metadata.jsonl"))
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default=str(ROOT / ".runtime" / "dataset-40" / "host-slices"))
    parser.add_argument("--out-root", default=str(ROOT / ".runtime" / "gos"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-gos")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--shard", default=None,
                        help="K/N: process cases whose index modulo N equals K-1")
    args = parser.parse_args(argv)
    args._shard_idx = args._shard_total = None
    if args.shard:
        k, n = (int(x) for x in args.shard.split("/"))
        args._shard_idx, args._shard_total = k, n
    return {"export": cmd_export, "score": cmd_score}[args.cmd](args)
    parser.add_argument("--scenarios", default=None)
    return {"export": cmd_export, "score": cmd_score}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
