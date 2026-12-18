"""T4 agent harness (benchmark specification): the on-call-agent tier over the corpus.

Two things live here:

1. A shared runner, `run_corpus`: iterates corpus windows, builds a
   `RunEvidence` replay per window, hands it to a `runner_fn`, persists
   the trajectory verbatim, and bridges the final answer into BOTH score
   families (detection hit@FP + d4-rca AC@k) as two benchmark specification experiment
   directories that share one trajectory log. Checkpoint/resume: an
   instance whose trajectory file ends with a ``final`` row is replayed
   from disk without an LLM call.

2. The reference ReAct agent (`runner_fn=rethink_runner`), our own T4
   implementation used to smoke-test the tool surface and reported as an
   explicitly ours harness row. The four published agents (OpenRCA
   RCA-Agent, mABC, Graph-of-States, DecompRCA) plug in as separate
   adapters that keep their own architectures and reuse `run_corpus` —
   they are never replaced by this loop (benchmark specification strawman guard).

Protocol constants from benchmark specification: max 12 steps, identifier-blind
variants NOT applied on the agent tier (documented decision), canonical
configured LLM only. Runs on the lab host:

    python3 benchmark/detection/t4_agent.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --exp-root .runtime/experiments \
        --exp-id t4-ref
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
import argparse
import json
import os
import re
import signal
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_llm_judge import llm_call  # noqa: E402
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.d4_rca import COMPOSE_FILES_DEFAULT  # noqa: E402
from benchmark.detection.evidence_tools import (  # noqa: E402
    RunEvidence,
    ToolBudgetExhausted,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

MAX_STEPS = 12
ACTION_RE = re.compile(r"Action:\s*([A-Za-z_]\w*)\s*(\{.*\})?", re.DOTALL)
FINAL_RE = re.compile(r"Final Answer:\s*(\{.*\})", re.DOTALL)
# ranked suspects get monotonically decreasing scores; only the order
# matters for AC@k, the exact values are a deterministic rank encoding
RANK_SCORES = (1.0, 0.9, 0.8, 0.7, 0.6, 0.5)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def system_prompt(max_steps: int) -> str:
    return (
        "You are an on-call operations engineer. An alert fired on a server stack "
        "during the window TRIGGER_START..TRIGGER_END (times are shown in the tool "
        "output timestamps, HH:MM:SS). Investigate with the tools, then report.\n\n"
        "IMPORTANT: before concluding, compare the trigger window against the SAME "
        "stack's pre-trigger baseline (use phase=\"baseline\") — behavior already "
        "present before the alert is not an anomaly.\n\n"
        "Tools:\n"
        f"{RunEvidence.TOOL_SPECS}\n"
        "Protocol — reply with exactly ONE of the following per turn:\n"
        "Thought: <short reasoning>\n"
        "Action: <tool_name> <json-args>\n\n"
        f"You have at most {max_steps} tool calls. When you have enough evidence, end with:\n"
        'Final Answer: {"fault_detected": true/false, "confidence": 0.0-1.0, '
        '"suspect_services": ["most-likely-first", ...], "reason": "one short sentence"}\n'
        "suspect_services uses the exact service names from the tools; [] if you "
        "believe nothing is faulty. You MUST end with a Final Answer JSON."
    )


def parse_action(reply: str) -> tuple[str, dict[str, Any]] | None:
    match = ACTION_RE.search(reply)
    if not match:
        return None
    tool = match.group(1)
    args: dict[str, Any] = {}
    if match.group(2):
        try:
            parsed = json.loads(match.group(2))
            if isinstance(parsed, dict):
                args = parsed
        except json.JSONDecodeError:
            pass
    return tool, args


def parse_final(reply: str) -> dict[str, Any] | None:
    candidates: list[str] = []
    final = FINAL_RE.search(reply)
    if final:
        candidates.append(final.group(1))
    candidates.extend(str(block) for block in re.findall(r"\{[^{}]*\}", reply, re.DOTALL))
    for block in candidates:
        try:
            payload = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and "fault_detected" in payload:
            return payload
    return None


def neutral_final(reason: str = "unparseable final answer") -> dict[str, Any]:
    return {"fault_detected": False, "confidence": 0.5, "suspect_services": [],
            "reason": reason, "parse_error": True}


def detect_score(final: dict[str, Any]) -> float:
    """Same convention as the D2n/o judges: P(anomalous) in [0, 1]."""
    anomalous = bool(final.get("fault_detected"))
    try:
        confidence = float(final.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = min(1.0, max(0.0, confidence))
    return confidence if anomalous else 1.0 - confidence


def service_vector(final: dict[str, Any], services: set[str]) -> dict[str, float]:
    """Rank -> score; unknown names dropped. Exact name match first, then
    the shortest (most specific) containing stem — never let a substring
    collision steal a service from its own rank (unit-tested)."""
    vector: dict[str, float] = {}
    rank = 0
    for raw in final.get("suspect_services") or []:
        wanted = str(raw).strip().lower()
        hit = next((s for s in sorted(services) if s.lower() == wanted), None)
        if hit is None:
            containing = [s for s in services if wanted in s.lower()]
            hit = min(containing, key=len) if containing else None
        if hit is not None and hit not in vector and rank < len(RANK_SCORES):
            vector[hit] = RANK_SCORES[rank]
            rank += 1
    return vector


class WindowBudgetExceeded(BaseException):
    """Per-window wall-clock budget (harness fairness, benchmark specification): inherits from
    BaseException so upstream ``except Exception`` retry loops cannot swallow it."""


def _alarm_handler(signum: int, frame: Any) -> None:
    raise WindowBudgetExceeded("per-window wall-clock budget exceeded")


def react_runner(evidence: RunEvidence, cfg: dict[str, str], markers: dict[str, str],
                 max_steps: int, log_handle: Any) -> dict[str, Any]:
    """The reference ReAct loop (ours, not a published method's)."""
    transcript = [system_prompt(max_steps),
                  f"TRIGGER_START={markers['TRIGGER_START']} TRIGGER_END={markers['TRIGGER_END']}",
                  f"stack overview:\n{evidence.list_services()}"]
    evidence.obs_chars += len(transcript[-1])
    for step in range(1, max_steps + 1):
        reply = llm_call("\n\n".join(transcript), cfg)
        final = parse_final(reply)
        if final is not None:
            log_handle.write(json.dumps({"step": step, "final": final}, sort_keys=True) + "\n")
            return final
        action = parse_action(reply)
        if action is None:
            reply2 = llm_call("\n\n".join(transcript) + (
                "\n\nYour reply contained no Action and no Final Answer. Either call a tool "
                "(Action: <tool> <json-args>) or give the Final Answer JSON now."), cfg)
            final = parse_final(reply2)
            action = parse_action(reply2)
            reply = reply2
            if final is not None:
                log_handle.write(json.dumps({"step": step, "final": final}, sort_keys=True) + "\n")
                return final
        log_handle.write(json.dumps({"step": step, "reply": reply[:2000]}, sort_keys=True) + "\n")
        if action is None:
            observation = "no parsable action; you must reply with Action: or Final Answer:"
        else:
            tool, args = action
            try:
                observation = evidence.dispatch(tool, args)
            except ToolBudgetExhausted as exc:
                transcript.append("Thought: budget exhausted.")
                observation = str(exc)
        transcript.append(f"{reply.strip()}\n\nObservation:\n{observation}")
        log_handle.write(json.dumps({"step": step, "observation": observation[:2000],
                                     "obsCharsTotal": evidence.obs_chars}, sort_keys=True) + "\n")
        log_handle.flush()
    nudge = ("\n\nStep limit reached. Reply with ONLY the Final Answer JSON now:\n"
             '{"fault_detected": ..., "confidence": ..., "suspect_services": [...], "reason": "..."}')
    reply = llm_call("\n\n".join(transcript) + nudge, cfg)
    final = parse_final(reply) or neutral_final()
    log_handle.write(json.dumps({"step": max_steps + 1, "final": final}, sort_keys=True) + "\n")
    return final


def _trajectory_done(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    last: dict[str, Any] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            return None  # truncated mid-write -> redo
        last = row
    if last is not None and isinstance(last.get("final"), dict):
        return {str(key): value for key, value in last["final"].items()}
    return None


def run_corpus(metadata_path: Path, runs_root: Path, compose_paths: list[Path],
               exp_root: Path, exp_id: str, cfg: dict[str, str],
               runner_fn: Callable[..., dict[str, Any]] = react_runner,
               method: str = "t4_ref", max_steps: int = MAX_STEPS,
               window_budget_minutes: float = 60,
               shard_idx: int | None = None, shard_total: int | None = None,
               scenarios: set[str] | None = None, limit: int | None = None,
               rounds: set[int] | None = None,
               exclude_services: frozenset[str] | None = None,
               instance_ids: set[str] | None = None,
               sec_net_map: dict[str, Any] | None = None,
               sec_sigma_map: dict[str, Any] | None = None) -> dict[str, Any]:
    excluded = frozenset(exclude_services or ())
    extra_cfg: dict[str, Any] = {}
    if rounds is not None:
        extra_cfg["rounds"] = sorted(rounds)
    if excluded:
        extra_cfg["excludeServices"] = sorted(excluded)
    if sec_net_map is not None or sec_sigma_map is not None:
        extra_cfg["securityToolsEnabled"] = True
    if os.environ.get("OA_LLM_THINKING"):
        extra_cfg["thinking"] = os.environ["OA_LLM_THINKING"]
    detect_exp = ExperimentDir(
        exp_root, f"{exp_id}-detect",
        {"family": "t4-detect", "method": method, "methods": [method], "maxSteps": max_steps,
         "tier": "T4",
         "blindVariants": "not-applicable (benchmark specification: agents run standard only)",
         "bootstrapSeed": BOOTSTRAP_SEED, "model": cfg.get("model", ""),
         "args": {}, **extra_cfg},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path),
         "runsRoot": str(runs_root)}, allow_reopen=True)
    rca_exp = ExperimentDir(
        exp_root, f"{exp_id}-rca",
        {"family": "d4-rca", "method": method, "methods": [method], "maxSteps": max_steps,
         "tier": "T4",
         "pickOnlyMethods": [], "bootstrapSeed": BOOTSTRAP_SEED,
         "composeFiles": [str(p) for p in compose_paths],
         "model": cfg.get("model", ""), **extra_cfg},
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path),
         "runsRoot": str(runs_root)}, allow_reopen=True)
    instances = load_instances(metadata_path)
    full_labels = build_labels(instances)
    if scenarios is not None:
        instances = [inst for inst in instances if str(inst["scenarioId"]) in scenarios]
    if rounds is not None:
        instances = [inst for inst in instances if int(inst["round"]) in rounds]
    if instance_ids is not None:
        instances = [inst for inst in instances if str(inst["instanceId"]) in instance_ids]
    if shard_idx is not None and shard_total:
        # parallel shards: this process handles the cases whose
        # index modulo shard_total equals shard_idx - 1 (1-based)
        instances = [inst for i, inst in enumerate(instances)
                     if i % shard_total == shard_idx - 1]
    if shard_idx is None:
        detect_exp.write_labels(full_labels)
        rca_exp.write_labels(full_labels)
    elif not (detect_exp.path / "labels.json").exists():
        # shards share one dir: seed the FULL-corpus labels once (first
        # writer wins; every shard writes identical bytes)
        detect_exp.write_labels(full_labels)
        rca_exp.write_labels(full_labels)
    trajectory_dir = detect_exp.path / "logs" / "trajectory"
    trajectory_dir.mkdir(parents=True, exist_ok=True)

    def _scored_ids(scores_path: Path) -> set[str]:
        ids: set[str] = set()
        if scores_path.exists():
            for line in scores_path.read_text(encoding="utf-8").splitlines():
                try:
                    ids.add(json.loads(line)["instanceId"])
                except (json.JSONDecodeError, KeyError):
                    continue
        return ids

    # resume: per family — an instance whose detect row survived a mid-window
    # crash but whose rca row did not (or vice versa) must NOT be skipped, or
    # the rca family silently loses coverage
    detect_scored = _scored_ids(detect_exp.path / "scores.jsonl")
    rca_scored = _scored_ids(rca_exp.path / "scores.jsonl")
    done = resumed = 0
    total = 0
    for instance in instances:
        if limit is not None and total >= limit:
            break
        total += 1
        markers = instance.get("markers") or {}
        if not (str(markers.get("RUN_START") or "") and str(markers.get("TRIGGER_START") or "")
                and str(markers.get("TRIGGER_END") or "")):
            continue
        instance_id = str(instance["instanceId"])
        if instance_id in detect_scored and instance_id in rca_scored:
            resumed += 1
            done += 1
            continue
        trajectory_path = trajectory_dir / f"{instance_id}.jsonl"
        start_ts = datetime.now(timezone.utc)
        final = _trajectory_done(trajectory_path)
        resumed_here = final is not None
        if final is None:
            sec_summary: dict[str, Any] | None = None
            if sec_net_map is not None or sec_sigma_map is not None:
                sec_summary = {
                    "network": (sec_net_map or {}).get(instance_id) or {},
                    "sigma": (sec_sigma_map or {}).get(instance_id) or {},
                }
            evidence = RunEvidence(runs_root / instance_id, markers, instance_id,
                                   compose_paths, exclude_services=excluded,
                                   security_summary=sec_summary)
            with trajectory_path.open("w", encoding="utf-8") as handle:
                old_alarm = signal.signal(signal.SIGALRM, _alarm_handler)
                signal.alarm(int(window_budget_minutes * 60))
                try:
                    final = runner_fn(evidence, cfg, markers, max_steps, handle)
                except ToolBudgetExhausted:
                    final = neutral_final("observation budget exhausted")
                except WindowBudgetExceeded:
                    final = neutral_final("wall-clock budget exceeded")
                finally:
                    signal.alarm(0)
                    signal.signal(signal.SIGALRM, old_alarm)
        else:
            resumed += 1
        if not resumed_here:
            with trajectory_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"final": final}, sort_keys=True) + "\n")
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        services: set[str] = set()
        logs_dir = runs_root / instance_id / "evidence" / "logs"
        if logs_dir.exists():
            services = {p.stem for p in logs_dir.glob("*.log")} - excluded
        detect_row = {
            "instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]), "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""), "markers": markers,
            "scores": {method: detect_score(final)},
            "diagnostics": {"reason": str(final.get("reason", ""))[:200],
                            "parseError": bool(final.get("parse_error")),
                            "seconds": round(seconds, 1)},
        }
        rca_row = dict(detect_row)
        rca_row["scores"] = {method: service_vector(final, services)}
        if instance_id not in detect_scored:
            detect_exp.write_score_row(detect_row)
        if instance_id not in rca_scored:
            rca_exp.write_score_row(rca_row)
        detect_exp.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 5 == 0:
            print(f"{method}: {done} windows done (resumed {resumed})", flush=True)
    detect_exp.note_stage_seconds("agentLoopSeconds", sum(detect_exp._timings["perInstanceSeconds"].values()))
    detect_exp.close()
    rca_exp.close()
    return {"generatedAt": _now(), "windows": done, "resumed": resumed, "method": method,
            "detectExp": str(detect_exp.path), "rcaExp": str(rca_exp.path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_agent")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", required=True)
    parser.add_argument("--compose", nargs="*", default=None,
                        help="compose files defining topology (default: OA_STACK_COMPOSE_FILES or %s)"
                             % (COMPOSE_FILES_DEFAULT,))
    parser.add_argument("--scenarios", default=None, help="comma-separated scenario id filter")
    parser.add_argument("--limit", type=int, default=None, help="smoke: cap the number of windows")
    args = parser.parse_args(argv)
    env_compose = os.environ.get("OA_STACK_COMPOSE_FILES")
    candidates = [Path(p) for p in (args.compose or (env_compose.split(",") if env_compose else COMPOSE_FILES_DEFAULT))]
    compose_paths = [ROOT / p if not p.is_absolute() else p for p in candidates if p.exists()]
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    summary = run_corpus(Path(args.metadata), Path(args.runs_root), compose_paths,
                         Path(args.exp_root), args.exp_id, cfg,
                         scenarios=scenarios, limit=args.limit)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
