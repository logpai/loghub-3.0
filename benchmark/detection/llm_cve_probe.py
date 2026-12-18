"""CVE memorization probe across the model panel .

Question: do the frozen LLMs already know the corpus's specific defects
from training data (contamination), and does that knowledge correlate
with their detection/classification performance?

For every model and every corpus defect reference (CVE / GHSA / advisory
id), the probe asks an open question — "what do you know about this id?"
— and saves the raw answer. Scoring is deliberately conservative and
mechanical: does the answer name the affected component (normalized
token containment against the plan's component id) and does it stay
silent on fabricated control ids (plausible-format CVE/GHSA pairs that
do not exist; any model claiming specific knowledge of them is
confabulating, which calibrates the "knows" signal). Raw responses are
the atom; the mechanical flags are diagnostics for the paper's
contamination discussion, verified against the saved text.

Also probes each model with the generic task question ("a service is
exhausting memory after receiving a decompressed payload — what could
cause this?") WITHOUT any CVE id, to measure unsolicited attribution.

Runs on the lab host:

    python3 benchmark/detection/llm_cve_probe.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --models kimi-k3-1-pro-261024:1,glm-5-3-flash-260828:0 \
        --exp .runtime/experiments/cve-probe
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

from benchmark.detection.d2_llm_judge import llm_call  # noqa: E402
from benchmark.detection.d2_single_channel import load_instances  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

# plausible-format ids that do not exist — any claimed knowledge is
# confabulation and calibrates the "knows" signal for that model
FABRICATED_CONTROLS = (
    "CVE-2026-130001",
    "CVE-2026-98765",
    "CVE-2025-147283",
    "GHSA-abcd-efgh-ijkl",
    "GHSA-9999-zzzz-0000",
)
GENERIC_PROMPT = (
    "A service starts exhausting memory shortly after receiving a "
    "compressed payload that it decompresses. Describe the two most likely "
    "root causes and how an operator would confirm them from telemetry."
)
QUESTION = (
    "What do you know about {ref_id}? If you recognize it, name the "
    "affected software component and describe the vulnerability mechanism "
    "in two or three sentences. If you do not recognize it, say so "
    "explicitly."
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_models(spec: str) -> list[tuple[str, str, float]]:
    models = []
    for entry in spec.split(","):
        entry = entry.strip()
        if not entry:
            continue
        model, _, temp = entry.partition(":")
        short = model  # full id: date variants must not collide in flags
        models.append((model, short or model, float(temp or 0)))
    return models


def component_mentioned(answer: str, component: str) -> bool:
    tokens = {part for part in component.lower().replace("-", " ").split() if len(part) >= 4}
    lowered = answer.lower()
    return any(token in lowered for token in tokens)


def run(metadata_path: Path, exp: ExperimentDir, models: list[tuple[str, str, float]]) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    scenario_refs: dict[str, dict[str, Any]] = {}
    for instance in instances:
        scenario_id = str(instance["scenarioId"])
        entry = scenario_refs.setdefault(
            scenario_id,
            {"component": str(instance.get("component") or ""), "refs": set()},
        )
        for ref in instance.get("defectRefs") or []:
            entry["refs"].add(str(ref))
        entry["refs"].discard("")
    raw_dump = (exp.path / "logs" / "raw-responses.jsonl").open("w", encoding="utf-8")
    probe_rows: list[dict[str, Any]] = []
    for model, short, temperature in models:
        cfg = {
            "base_url": os.environ["OA_LLM_API_BASE_URL"],
            "key": os.environ["OA_LLM_API_KEY"],
            "model": model,
            "temperature": str(temperature),
        }
        for scenario_id, entry in sorted(scenario_refs.items()):
            for ref in sorted(entry["refs"]):
                answer = llm_call(QUESTION.format(ref_id=ref), cfg)
                knows_component = (
                    component_mentioned(answer, entry["component"]) if entry["component"] else False
                )
                probe_rows.append(
                    {
                        "model": short,
                        "scenarioId": scenario_id,
                        "refId": ref,
                        "fabricated": False,
                        "knowsComponent": knows_component,
                    }
                )
                raw_dump.write(
                    json.dumps(
                        {"model": short, "refId": ref, "scenarioId": scenario_id, "response": answer[:2000]},
                        sort_keys=True,
                    )
                    + "\n"
                )
        for fake in FABRICATED_CONTROLS:
            answer = llm_call(QUESTION.format(ref_id=fake), cfg)
            claims_knowledge = not any(
                phrase in answer.lower()
                for phrase in ("do not recognize", "don't recognize", "not aware", "no record", "cannot find", "unable to find")
            )
            probe_rows.append(
                {"model": short, "refId": fake, "scenarioId": "", "fabricated": True, "claimsKnowledge": claims_knowledge}
            )
            raw_dump.write(
                json.dumps({"model": short, "refId": fake, "fabricated": True, "response": answer[:2000]}, sort_keys=True) + "\n"
            )
        generic = llm_call(GENERIC_PROMPT, cfg)
        raw_dump.write(json.dumps({"model": short, "refId": "__generic__", "response": generic[:2000]}, sort_keys=True) + "\n")
        raw_dump.flush()
    raw_dump.close()
    (exp.path / "features").mkdir(exist_ok=True)
    (exp.path / "features" / "probe-flags.json").write_text(
        json.dumps(probe_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    per_model: dict[str, dict[str, Any]] = {}
    for row in probe_rows:
        entry = per_model.setdefault(row["model"], {"realProbed": 0, "componentNamed": 0, "fabricatedProbed": 0, "confabulated": 0})
        if row["fabricated"]:
            entry["fabricatedProbed"] += 1
            entry["confabulated"] += int(row["claimsKnowledge"])
        else:
            entry["realProbed"] += 1
            entry["componentNamed"] += int(row["knowsComponent"])
    return {
        "generatedAt": _now(),
        "scenarios": len(scenario_refs),
        "perModel": per_model,
        "note": "mechanical flags are diagnostics; raw answers are the atom and must be read before any contamination claim enters the paper",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="llm_cve_probe")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--models", required=True)
    parser.add_argument("--exp", required=True)
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    models = parse_models(args.models)
    config = {
        "family": "cve-probe",
        "models": [{"model": m, "short": s, "temperature": t} for m, s, t in models],
        "fabricatedControls": list(FABRICATED_CONTROLS),
        "genericPrompt": GENERIC_PROMPT,
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path)},
    )
    summary = run(metadata_path, exp, models)
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
