"""T4 adapter for mABC (EMNLP 2024 Findings; benchmark specification) into the T4 agent
harness. Faithfulness contract: the seven-agent collaboration, their
ReAct-ToT run loop, the blockchain-inspired voting, the two-pass
orchestration (ProcessScheduler analysis pass -> Solution Engineer
conclusion pass) and the sub-agent dispatch-through-tools pattern all run
verbatim from the official tree (`OA_T4_MABC_ROOT`, default
.runtime/third_party_baselines/mABC). The adapter touches exactly four surfaces,
each a documented benchmark specification adaptation:

1. LLM endpoint: their `utils/llm.py` binds `OpenAI(api_key=...)` at
   import time from `settings.py`; the adapter patches the module
   attributes (key/model/retries) and the OpenAI constructor's base_url
   to the OpenAI-compatible gateway (OpenAI-compatible chat/completions).
2. Tool modules: the per-agent tools files are replaced by this repo's
   service-centric rewrites (`t4_mabc_tools/`), which proxy the T4
   evidence replay. Their prompt generator reads the module SOURCE, so
   rewriting the files is the sanctioned way the tool prompts change;
   the agents' role descriptions, prompts and voting flow are untouched.
3. Question template: their endpoint-alert template becomes a
   service-alert template with the same output contract shape
   ("Root Cause Endpoint/Service: X, ... Reason: Y").
4. Answer mapping: the final "Root Cause Service" line maps to the T4
   final-answer JSON. mABC is alert-conditioned — it has no "no fault"
   outcome — so detection rows carry score 1.0 and are flagged
   `detectionUsable: false` (the localization table is its home; benchmark specification
   paper composition notes this).

Trajectory capture: their internals call `utils.llm.llm_chat`; the
adapter wraps it to append every LLM exchange to the per-window
trajectory file (benchmark specification raw-evidence obligation).

Runs on the lab host:

    python3 benchmark/detection/t4_mabc.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --exp-root .runtime/experiments --exp-id t4-mabc --limit 2
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.evidence_tools import RunEvidence  # noqa: E402
from benchmark.detection.t4_agent import neutral_final, run_corpus  # noqa: E402
from benchmark.detection.t4_mabc_tools import evidence as mabc_evidence  # noqa: E402

MABC_ROOT = Path(os.environ.get("OA_T4_MABC_ROOT", ".runtime/third_party_baselines/mABC"))
SERVICE_RE = re.compile(r"Root Cause Service:\s*([A-Za-z0-9_\-\.]+)", re.IGNORECASE)
REASON_RE = re.compile(r"Root Cause Reason:\s*(.+)", re.IGNORECASE)
METHOD = "t4_mabc"
DEFAULT_WINDOW_BUDGET_MINUTES = 60


class WindowBudgetExceeded(BaseException):
    """Per-window wall-clock budget (harness fairness, documented): inherits from
    BaseException so upstream ``except Exception`` retry loops cannot swallow it."""


def _alarm_handler(signum: int, frame: Any) -> None:
    raise WindowBudgetExceeded("per-window wall-clock budget exceeded")

_STATE: dict[str, Any] = {}


def _setup_mabc(cfg: dict[str, str]) -> None:
    """Import the official tree with the endpoint/tool shims in place."""
    if str(MABC_ROOT) not in sys.path:
        sys.path.insert(0, str(MABC_ROOT))
    import openai  # type: ignore[import-not-found] # noqa: PLC0415 - adapter bootstrap
    import settings as mabc_settings  # type: ignore[import-not-found] # noqa: PLC0415 - the mABC tree
    import utils.llm as mabc_llm  # type: ignore[import-not-found] # noqa: PLC0415 - the mABC tree

    mabc_settings.OPENAI_API_KEY = cfg["key"]
    mabc_settings.OPENAI_MODEL = cfg["model"]
    mabc_settings.OPENAI_MAX_RETRIES = 3
    mabc_settings.OPENAI_RETRY_SLEEP = 10
    # their llm_chat does `from settings import ...` at module import; patch
    # the bound names on their module directly (import order: this must run
    # before the first llm_chat call, which it does)
    mabc_llm.OPENAI_API_KEY = cfg["key"]
    mabc_llm.OPENAI_MODEL = cfg["model"]
    mabc_llm.OPENAI_MAX_RETRIES = 3
    mabc_llm.OPENAI_RETRY_SLEEP = 10

    class _CreateProxy:
        """Output-budget and OpenAI-compatible protocol shim (infra, not method): their
        create() call has max_tokens commented out, so the gateway default
        truncated the engineer pass's final answer mid-sentence (observed in
        the first smoke). 8192 matches their own commented-out value, doubled.
        Optional OA_LLM_THINKING / OA_LLM_TEMPERATURE env overrides forward
        provider-level reasoning mode / temperature constraints without
        modifying the upstream mABC tree."""

        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def create(self, **kwargs: Any) -> Any:
            kwargs.setdefault("max_tokens", 8192)
            thinking = os.environ.get("OA_LLM_THINKING")
            if thinking:
                extra_body = dict(kwargs.get("extra_body") or {})
                extra_body.setdefault("thinking", {"type": thinking})
                kwargs["extra_body"] = extra_body
            temp_override = os.environ.get("OA_LLM_TEMPERATURE")
            if temp_override:
                kwargs["temperature"] = float(temp_override)
            return self._inner.create(**kwargs)

    def _compat_openai(**kwargs: Any) -> Any:
        client = openai.OpenAI(base_url=cfg["base_url"], **kwargs)
        client.chat.completions = _CreateProxy(client.chat.completions)
        return client

    mabc_llm.OpenAI = _compat_openai

    original_llm_chat = mabc_llm.llm_chat

    def logging_llm_chat(messages: list[dict[str, str]], stop_words: Any) -> str:
        reply: str = original_llm_chat(messages, stop_words)
        handle = _STATE.get("log_handle")
        if handle is not None:
            handle.write(json.dumps({
                "llmCall": True,
                "promptChars": sum(len(str(m.get("content") or "")) for m in messages),
                "reply": str(reply)[:2000],
            }, sort_keys=True) + "\n")
            handle.flush()
        return reply

    mabc_llm.llm_chat = logging_llm_chat


def _question(markers: dict[str, str]) -> str:
    return (
        "Background: in a docker-compose microservice stack, each service emits logs and "
        "container metrics; the compose topology (caller -> callee dependencies) describes "
        "how faults propagate between services. An alert fired on the stack during the "
        f"window TRIGGER_START..TRIGGER_END ({markers['TRIGGER_START']} .. "
        f"{markers['TRIGGER_END']}). Each service also has a pre-trigger baseline segment "
        "in the same run (phase=\"baseline\" tools): behavior already present in the "
        "baseline is not an anomaly.\n\n"
        "Task: find the root cause service behind the alert by analyzing the per-service "
        "metrics, logs and the dependency topology. Compare the trigger window against "
        "the pre-trigger baseline before concluding.\n\n"
        "Format: Root Cause Service: XXX, Root Cause Reason: XXX"
    )


def _parse_answer(text: str, services: set[str]) -> dict[str, Any]:
    service_match = SERVICE_RE.search(text)
    reason_match = REASON_RE.search(text)
    if service_match is None:
        failed = neutral_final("no 'Root Cause Service' line in the final answer")
        failed["rawTail"] = text[-400:]
        return failed
    wanted = service_match.group(1).strip().lower()
    hit = next((s for s in sorted(services) if s.lower() == wanted), None)
    if hit is None:
        containing = [s for s in services if wanted in s.lower()]
        hit = min(containing, key=len) if containing else None
    reason = reason_match.group(1).strip()[:300] if reason_match else ""
    return {
        "fault_detected": True,  # alert-conditioned method (see module docstring)
        "confidence": 1.0 if hit is not None else 0.5,
        "suspect_services": [hit] if hit is not None else [],
        "reason": reason,
        "rawTail": text[-400:],
    }


def mabc_runner(evidence: RunEvidence, cfg: dict[str, str], markers: dict[str, str],
                max_steps: int, log_handle: Any) -> dict[str, Any]:
    del max_steps  # their own run loop governs depth; the cap is theirs, not ours
    mabc_evidence.set_evidence(evidence)
    _STATE["log_handle"] = log_handle
    services = set(evidence._services) or (
        {p.stem for p in (evidence.run_dir / "evidence" / "logs").glob("*.log")}
        - evidence.excluded_services
    )
    agents_base_profile = __import__("agents.base.profile", fromlist=["object"])
    agents_base_run = __import__("agents.base.run", fromlist=["object"])
    use_sec = evidence.has_security_alerts()
    sched_mod_name = "process_scheduler_sec_tools" if use_sec else "process_scheduler_tools"
    scheduler_tools = __import__(f"benchmark.detection.t4_mabc_tools.{sched_mod_name}",
                                 fromlist=["object"])
    engineer_tools = __import__("benchmark.detection.t4_mabc_tools.solution_engineer_tools",
                                fromlist=["object"])
    tdir = Path(__file__).resolve().parent / "t4_mabc_tools"

    scheduler = agents_base_profile.ProcessScheduler()
    scheduler.tool_path = str(tdir / f"{sched_mod_name}.py")
    question_text = _question(markers)
    if use_sec:
        question_text += (
            "\n\nAdditional security-layer telemetry is available via get_security_overview() "
            "and DataDetective's query_security_alerts() (Suricata IDS, OWASP CRS WAF, TShark "
            "HTTP/TCP summary, Sigma log rules, and agent traces if present). Consult these "
            "signals especially when application logs appear quiet."
        )
    analysis = agents_base_run.ReActTotRun().run(
        agent=scheduler, question=question_text,
        agent_tool_env=vars(scheduler_tools),
        eval_run=agents_base_run.ThreeHotCotRun(0, 0),
        agents=[cls() for cls in (
            agents_base_profile.DataDetective, agents_base_profile.DependencyExplorer,
            agents_base_profile.ProbabilityOracle, agents_base_profile.FaultMapper,
            agents_base_profile.AlertReceiver, agents_base_profile.ProcessScheduler,
            agents_base_profile.SolutionEngineer)])
    log_handle.write(json.dumps({"stage": "scheduler-pass", "answer": str(analysis)[:6000]},
                                sort_keys=True) + "\n")

    follow_up = ("Based on the analysis, what is the root cause service?\n\n"
                 "Format: Root Cause Service: XXX, Root Cause Reason: XXX\n\n" + str(analysis))
    engineer = agents_base_profile.SolutionEngineer()
    engineer.tool_path = str(tdir / "solution_engineer_tools.py")
    answer = agents_base_run.ReActTotRun().run(
        agent=engineer, question=follow_up,
        agent_tool_env=vars(engineer_tools),
        eval_run=agents_base_run.ThreeHotCotRun(),
        agents=[agents_base_profile.SolutionEngineer()])
    log_handle.write(json.dumps({"stage": "engineer-pass", "answer": str(answer)[:6000]},
                                sort_keys=True) + "\n")
    final = _parse_answer(str(answer), services)
    log_handle.write(json.dumps({"final": final}, sort_keys=True) + "\n")
    return final


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="t4_mabc")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="t4-mabc")
    parser.add_argument("--scenarios", default=None)
    parser.add_argument("--rounds", default=None,
                        help="comma-separated round numbers, e.g. 1")
    parser.add_argument("--exclude-services", default=None,
                        help="comma-separated services to hide from evidence tools (e.g. integration)")
    parser.add_argument("--sec-net-features", default=None,
                        help="optional network-security.json from sec_network_baselines")
    parser.add_argument("--sec-sigma-features", default=None,
                        help="optional sigma-logs.json from sec_sigma_logs")
    parser.add_argument("--instance-ids", default=None,
                        help="optional comma-separated instanceId filter")
    parser.add_argument("--window-budget-minutes", type=float,
                        default=float(DEFAULT_WINDOW_BUDGET_MINUTES))
    parser.add_argument("--shard", default=None,
                        help="K/N: process cases whose index modulo N equals K-1")
    args = parser.parse_args(argv)
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    _setup_mabc(cfg)
    compose_paths = [
        ROOT / p for p in ("atrium/deploy/compose/stack.yaml", "atrium/deploy/compose/experiment.override.yaml")
        if (ROOT / p).exists()]
    scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    rounds = {int(r.strip()) for r in args.rounds.split(",") if r.strip()} if args.rounds else None
    instance_ids = {s.strip() for s in args.instance_ids.split(",") if s.strip()} if args.instance_ids else None
    exclude_services = (
        frozenset(s.strip() for s in args.exclude_services.split(",") if s.strip())
        if args.exclude_services
        else frozenset()
    )
    sec_net_map: dict[str, Any] | None = None
    if args.sec_net_features:
        sec_net_map = json.loads(Path(args.sec_net_features).read_text(encoding="utf-8")).get("windows") or {}
    sec_sigma_map: dict[str, Any] | None = None
    if args.sec_sigma_features:
        sec_sigma_map = json.loads(Path(args.sec_sigma_features).read_text(encoding="utf-8")).get("windows") or {}
    shard_idx = shard_total = None
    if args.shard:
        head, sep, tail = args.shard.partition("/")
        if not sep or not head.isdigit() or not tail.isdigit():
            raise SystemExit("--shard expects K/N with integer K and N")
        shard_idx, shard_total = int(head), int(tail)
    summary = run_corpus(Path(args.metadata), Path(args.runs_root), compose_paths,
                         Path(args.exp_root), args.exp_id, cfg,
                         runner_fn=mabc_runner, method=METHOD,
                         window_budget_minutes=args.window_budget_minutes,
                         scenarios=scenarios, rounds=rounds,
                         exclude_services=exclude_services,
                         instance_ids=instance_ids,
                         sec_net_map=sec_net_map,
                         sec_sigma_map=sec_sigma_map,
                         shard_idx=shard_idx, shard_total=shard_total)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
