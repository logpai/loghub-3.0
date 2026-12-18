"""D2n/o: frozen-LLM window judge (benchmark specification) — zero-shot and few-shot.

For each of the 240 corpus windows, the trigger-window log lines (template-
masked, grouped by service, capped) are sent to the frozen OpenAI-compatible LLM with a
verdict prompt; the answer's anomaly confidence is the continuous score.
Four score columns are emitted per the benchmark specification contamination guard:

    d2n        zero-shot, standard (service names visible)
    d2n_blind  zero-shot, identifier-blind (services anonymized, component
               identifiers stripped, CVE ids masked)
    d2o        few-shot, standard (two fixed SYNTHETIC examples — no corpus
               leakage)
    d2o_blind  few-shot, identifier-blind

Everything upstream of the prompt (window selection, marker slicing,
template masking) is identical to the statistical family. Raw model
responses are persisted verbatim in the experiment directory for audit.
Runs on the lab host where the corpus and .env.llm live.

    python3 benchmark/detection/d2_llm_judge.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --exp .runtime/experiments/d2-llm-judge
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
import argparse
import json
import os
import re
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

MAX_LINES_PER_SERVICE = 30
MAX_SERVICES = 12
MAX_TOTAL_CHARS = 14000
COMPONENT_NAMES = [
    "apache-apisix", "apisix", "etcd", "keycloak", "frappe", "erpnext",
    "mariadb", "mysql", "redis", "rabbitmq", "opensearch", "elasticsearch",
    "nextcloud", "prometheus", "ollama", "otel", "opentelemetry", "collector",
    "dify", "langflow", "open-webui", "openwebui", "anythingllm", "librechat",
    "ragflow", "onyx", "lobehub", "lobe-chat", "langgraph", "praisonai",
    "langroid", "n8n", "autogen", "grafana", "nginx", "mysqld", "postgres",
    "weaviate", "minio", "keycloak", "deeplog", "loganomaly",
]
CVE_RE = re.compile(r"CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE)

ZERO_SHOT_TMPL = (
    "You are an operations engineer. Below are system log lines from ONE time "
    "window on a server, grouped by service. Decide whether this window shows "
    "signs of a failure, fault, or anomalous behavior (errors, crashes, "
    "resource exhaustion, hangs, unexpected rejections, suspicious access).\n\n"
    "{log_block}\n\n"
    "Reply with JSON only: {{\"anomalous\": true/false, \"confidence\": 0.0-1.0, "
    "\"reason\": \"one short sentence\"}}"
)

FEWSHOT_TMPL = (
    "You are an operations engineer judging server log windows for signs of "
    "failure or anomaly (errors, crashes, resource exhaustion, hangs, "
    "unexpected rejections, suspicious access).\n\n"
    "Example 1 (anomalous):\n"
    "api: ERROR upstream connection refused\n"
    "api: Traceback (most recent call last): TimeoutError\n"
    "web: WARN request queue full, dropping requests\n"
    'Verdict: {{"anomalous": true, "confidence": 0.95}}\n\n'
    "Example 2 (normal):\n"
    "api: GET /health 200 3ms\n"
    "worker: job completed ok\n"
    "db: checkpoint complete\n"
    'Verdict: {{"anomalous": false, "confidence": 0.9}}\n\n'
    "Now judge the following real window:\n\n{log_block}\n\n"
    "Reply with JSON only: {{\"anomalous\": true/false, \"confidence\": 0.0-1.0, "
    "\"reason\": \"one short sentence\"}}"
)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def window_lines(run_dir: Path, trigger_start: str, trigger_end: str) -> dict[str, list[str]]:
    """Template-masked trigger-window lines grouped by service (file order)."""
    trig_at, end_at = _iso(trigger_start), _iso(trigger_end)
    by_service: dict[str, list[str]] = defaultdict(list)
    logs_dir = run_dir / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        if service in DEFAULT_EXCLUDED_SERVICES:
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (trig_at <= stamp <= end_at):
                continue
            by_service[service].append(f"{service}: {extract_template(raw)}")
    return by_service


def assemble_block(by_service: dict[str, list[str]]) -> tuple[str, dict[str, Any]]:
    """Head+tail per service within caps; returns block text + coverage stats."""
    stats: dict[str, Any] = {"services": len(by_service), "keptLines": 0, "totalLines": 0}
    parts: list[str] = []
    chars = 0
    kept = 0
    for service in sorted(by_service)[:MAX_SERVICES]:
        lines = by_service[service]
        stats["totalLines"] += len(lines)
        if len(lines) > MAX_LINES_PER_SERVICE:
            half = MAX_LINES_PER_SERVICE // 2
            picked = lines[:half] + ["..."] + lines[-half:]
        else:
            picked = lines
        for line in picked:
            if chars + len(line) > MAX_TOTAL_CHARS:
                stats["truncated"] = True
                break
            parts.append(line)
            chars += len(line)
            kept += 1
        stats["keptLines"] = kept
    return "\n".join(parts), stats


def blind_transform(block: str, services: list[str]) -> str:
    """Identifier-blind variant: anonymize service labels, strip component
    identifiers and CVE/GHSA ids (benchmark specification contamination guard)."""
    out = block
    for index, service in enumerate(sorted(services)[:MAX_SERVICES], 1):
        out = out.replace(f"{service}:", f"svc_{index:02d}:")
        out = re.sub(rf"\b{re.escape(service)}\b", f"svc_{index:02d}", out, flags=re.IGNORECASE)
    for name in COMPONENT_NAMES:
        out = re.sub(rf"\b{re.escape(name)}\b", "COMP", out, flags=re.IGNORECASE)
    out = CVE_RE.sub("CVE-XXXX-XXXX", out)
    return out


def llm_call(text: str, cfg: dict[str, str]) -> str:
    # per-model constraint override: some thinking models (kimi-k3.1-pro)
    # only accept temperature=1. Precedence: cfg["temperature"] (multi-model
    # runner) > OA_LLM_TEMPERATURE (env) > 0 (canonical)
    temperature = float(cfg.get("temperature") or os.environ.get("OA_LLM_TEMPERATURE", "0"))
    body: dict[str, Any] = {
        "model": cfg["model"],
        "messages": [{"role": "user", "content": text}],
        "temperature": temperature,
    }
    # thinking switch (user decision 2026-11-24: agent-tier runs must not
    # think — some providers emit reasoning_content for the canonical flash by
    # default and it dominates per-call latency in the multi-agent chains).
    # Unset env = byte-identical requests to the frozen-family runs.
    thinking = os.environ.get("OA_LLM_THINKING")
    if thinking:
        body["thinking"] = {"type": thinking}
    body_bytes = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        cfg["base_url"].rstrip("/") + "/chat/completions",
        data=body_bytes,
        headers={"Authorization": f"Bearer {cfg['key']}", "Content-Type": "application/json"},
    )
    last_error = ""
    # thinking models reason for minutes under quota pressure; the read
    # timeout and the 429 backoff both need far more patience than a
    # chat-completion call
    timeout_s = float(os.environ.get("OA_LLM_TIMEOUT", "300"))
    backoffs = (10, 20, 40, 60, 90, 120)
    for attempt, backoff in enumerate((*backoffs, 120)):
        try:
            with urllib.request.urlopen(request, timeout=timeout_s) as response:
                payload = json.loads(response.read().decode("utf-8"))
            content = payload["choices"][0]["message"]["content"]
            return str(content)
        except Exception as exc:  # noqa: BLE001 - network loop, fail-open at the end
            last_error = str(exc)
            if attempt < len(backoffs):
                time.sleep(backoff)
    raise RuntimeError(f"llm call failed after {len(backoffs) + 1} attempts: {last_error}")


def parse_verdict(answer: str) -> tuple[float, str]:
    """score in [0, 1]: anomaly confidence; falls back to keyword scan."""
    match = re.search(r"\{[^{}]*\}", answer, re.DOTALL)
    if match:
        try:
            payload = json.loads(match.group(0))
            confidence = float(payload.get("confidence", 0.5))
            anomalous = bool(payload.get("anomalous", False))
            score = confidence if anomalous else 1.0 - confidence
            return min(1.0, max(0.0, score)), answer[:500]
        except (json.JSONDecodeError, ValueError, TypeError):
            pass
    lowered = answer.lower()
    if '"anomalous": true' in lowered or "anomalous: true" in lowered:
        return 0.8, answer[:500]
    if '"anomalous": false' in lowered or "anomalous: false" in lowered:
        return 0.2, answer[:500]
    return 0.5, answer[:500]


def run(metadata_path: Path, runs_root: Path, exp: ExperimentDir) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    exp.write_labels(build_labels(instances))
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    variants = {
        "d2n": ("zero", False),
        "d2n_blind": ("zero", True),
        "d2o": ("few", False),
        "d2o_blind": ("few", True),
    }
    raw_dump = exp.path / "logs" / "raw-responses.jsonl"
    raw_handle = raw_dump.open("w", encoding="utf-8")
    score_rows: dict[str, dict[str, Any]] = {}
    done = 0
    total = len(instances)
    for instance in instances:
        markers = instance.get("markers") or {}
        run_start = str(markers.get("RUN_START") or "")
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        if not (run_start and trigger_start and trigger_end):
            continue
        instance_id = str(instance["instanceId"])
        by_service = window_lines(runs_root / instance_id, trigger_start, trigger_end)
        block, stats = assemble_block(by_service)
        block_blind = blind_transform(block, sorted(by_service))
        scores: dict[str, float] = {}
        for method, (mode, blind) in variants.items():
            template = FEWSHOT_TMPL if mode == "few" else ZERO_SHOT_TMPL
            prompt = template.format(log_block=block_blind if blind else block)
            answer = llm_call(prompt, cfg)
            score, _ = parse_verdict(answer)
            scores[method] = score
            raw_handle.write(
                json.dumps(
                    {
                        "instanceId": instance_id,
                        "method": method,
                        "promptChars": len(prompt),
                        "response": answer[:2000],
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            raw_handle.flush()
        score_rows[instance_id] = {
            "instanceId": instance_id,
            "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]),
            "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""),
            "markers": markers,
            "scores": scores,
            "diagnostics": {"coverage": stats, "unkLines": None},
        }
        done += 1
        if done % 10 == 0:
            print(f"judged {done}/{total}", flush=True)
    raw_handle.close()

    for instance_id, row in score_rows.items():
        exp.write_score_row(row)
    return {
        "generatedAt": _now(),
        "windows": len(score_rows),
        "methods": sorted(variants),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_llm_judge")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    config = {
        "family": "d2-llm-judge",
        "model": os.environ.get("OA_LLM_MODEL", ""),
        "temperature": float(os.environ.get("OA_LLM_TEMPERATURE", "0")),
        "methods": ["d2n", "d2n_blind", "d2o", "d2o_blind"],
        "bootstrapRounds": 2000,
        "bootstrapSeed": BOOTSTRAP_SEED,
        "fprGrid": [0.0, 0.01, 0.05],
        "promptBudgets": {
            "maxLinesPerService": MAX_LINES_PER_SERVICE,
            "maxServices": MAX_SERVICES,
            "maxTotalChars": MAX_TOTAL_CHARS,
        },
        "fewShotExamples": "fixed synthetic pairs (no corpus leakage)",
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path), "runsRoot": str(Path(args.runs_root))},
    )
    summary = run(metadata_path, Path(args.runs_root), exp)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
