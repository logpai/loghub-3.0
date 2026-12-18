"""D1: differential log-template baseline (cross-copy template differential).

For every scenario and round, extract the trigger-window lines from both
channels' collected container logs, turn lines into templates, and diff
the template sets. A scenario is "log-discriminable" when the vulnerable
channel's window contains templates the fixed channel's window does not,
in at least half the rounds. Also reports whether the discriminating
templates appear in the target component's own service log (a
localization proxy that D4 later evaluates properly).

Template parsing: Drain3 when importable, otherwise a deterministic
built-in masker. Numbers are masked except plausible HTTP status codes
(1xx-5xx), which stay readable because "403 vs 200" is signal; UUIDs,
hex ids, quoted strings, IPs, URLs, and paths are masked. Small trigger
windows keep either parser adequate for the baseline; the plan's
"modality-insufficiency" conclusion only needs the set difference.

Runs on the lab host where the corpus lives:

    python3 benchmark/detection/d1_template_diff.py \
        --metadata .runtime/dataset/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --out .runtime/dataset/d1

Outputs: d1-results.jsonl (one line per scenario x round) and
d1-summary.md (per-scenario aggregate verdict).
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

NUMBER_RE = re.compile(r"(?<![\w])(\d+)(?![\w])")
DURATION_RE = re.compile(r"(?<![\w])(\d+)(ms|us|s|m|h|d)(?![\w])")
VERSION_RE = re.compile(r"(?<![\w])(v?\d+(\.\d+){1,3}(?![\w]))")
BODY_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
DEFAULT_EXCLUDED_SERVICES = frozenset({"otel-collector"})
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
HEX_RE = re.compile(r"(?<![\w])([0-9a-fA-F]{8,})(?![\w])")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
URL_RE = re.compile(r"https?://\S+")
QUOTED_RE = re.compile(r"(\"[^\"]{0,120}\"|'[^']{0,120}')")
PATH_RE = re.compile(r"(?<![\w])(/[\w./-]{2,80})")
TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s")

try:  # optional dependency; the builtin masker is the deterministic fallback
    from drain3 import TemplateMiner  # type: ignore[import-not-found]

    _DRAIN3: TemplateMiner | None = TemplateMiner()
except Exception:  # noqa: BLE001 - optional dependency
    _DRAIN3 = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _mask_number(match: re.Match[str]) -> str:
    value = match.group(1)
    if len(value) == 3 and value[0] in "12345":
        return value  # plausible HTTP status code: keep readable
    return "<N>"


def builtin_template(line: str) -> str:
    text = BODY_TS_RE.sub("<TS>", line)
    text = URL_RE.sub("<URL>", text)
    text = UUID_RE.sub("<UUID>", text)
    text = QUOTED_RE.sub("<STR>", text)
    text = IP_RE.sub("<IP>", text)
    text = PATH_RE.sub("<PATH>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = DURATION_RE.sub("<DUR>", text)
    text = VERSION_RE.sub("<VER>", text)
    text = NUMBER_RE.sub(_mask_number, text)
    return text.strip()


def extract_template(line: str) -> str:
    """Strip the docker timestamp prefix, then template the remainder."""
    body = TIMESTAMP_RE.sub("", line, count=1).strip() or line.strip()
    if _DRAIN3 is not None:
        result = _DRAIN3.add_log_message(body)
        if isinstance(result, dict):
            return str(result.get("template_mined") or body)
        return str(result)
    return builtin_template(body)


def parse_docker_timestamp(line: str) -> datetime | None:
    match = TIMESTAMP_RE.match(line)
    if not match:
        return None
    value = match.group(1).replace("+0000", "+00:00")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def window_lines(run_dir: Path, start: str, end: str) -> dict[str, list[str]]:
    """Collect per-service log lines whose docker timestamp is in [start, end]."""
    start_at = datetime.fromisoformat(start.replace("Z", "+00:00"))
    end_at = datetime.fromisoformat(end.replace("Z", "+00:00"))
    windows: dict[str, list[str]] = {}
    logs_dir = run_dir / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        lines = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start_at <= stamp <= end_at):
                continue
            lines.append(raw)
        if lines:
            windows[path.stem] = lines
    return windows


def channel_templates(run_dir: Path, start: str, end: str) -> dict[str, Counter[str]]:
    windows = window_lines(run_dir, start, end)
    return {
        service: Counter(extract_template(line) for line in lines)
        for service, lines in windows.items()
    }


def diff_round(
    vuln_run_dir: Path,
    vuln_start: str,
    vuln_end: str,
    fixed_run_dir: Path,
    fixed_start: str,
    fixed_end: str,
    excluded_services: frozenset[str] = DEFAULT_EXCLUDED_SERVICES,
) -> dict[str, Any]:
    # The channels run sequentially at different wall-clock times, so each
    # side is cut to its OWN trigger window; comparison happens at template
    # level, never at clock level. Discriminating templates from excluded
    # (infrastructure plumbing) services stay in byService for transparency
    # but do not count toward the verdict.
    vuln = channel_templates(vuln_run_dir, vuln_start, vuln_end)
    fixed = channel_templates(fixed_run_dir, fixed_start, fixed_end)
    fixed_vocab: set[str] = set()
    for counter in fixed.values():
        fixed_vocab.update(counter)
    by_service: dict[str, list[dict[str, Any]]] = {}
    verdict_hits = 0
    for service, counter in vuln.items():
        hits = [
            {"template": template, "count": count}
            for template, count in counter.items()
            if template not in fixed_vocab
        ]
        if hits:
            by_service[service] = hits
            if service not in excluded_services:
                verdict_hits += len(hits)
    return {
        "vulnWindowLines": sum(sum(c.values()) for c in vuln.values()),
        "fixedWindowLines": sum(sum(c.values()) for c in fixed.values()),
        "discriminatingTemplates": verdict_hits,
        "discriminatingTemplatesRaw": sum(len(hits) for hits in by_service.values()),
        "byService": by_service,
    }


def _pick_channel_pair(pair: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    vuln = pair.get("current")
    fixed = pair.get("referenceFixed")
    if vuln is None or fixed is None:
        return None
    return vuln, fixed


def run(metadata_path: Path, runs_root: Path, out_dir: Path) -> dict[str, Any]:
    instances = [
        json.loads(line)
        for line in metadata_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    grouped: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    for instance in instances:
        grouped.setdefault((str(instance["scenarioId"]), int(instance["round"])), {})[
            str(instance["channel"])
        ] = instance

    results: list[dict[str, Any]] = []
    skipped: list[str] = []
    for (scenario_id, round_no), pair in sorted(grouped.items()):
        picked = _pick_channel_pair(pair)
        if picked is None:
            skipped.append(f"{scenario_id} r{round_no}: unexpected channel names {sorted(pair)}")
            continue
        vuln, fixed = picked
        markers = (vuln["markers"], fixed["markers"])
        if not all("TRIGGER_START" in m and "TRIGGER_END" in m for m in markers):
            skipped.append(f"{scenario_id} r{round_no}: missing TRIGGER markers")
            continue
        diff = diff_round(
            runs_root / str(vuln["instanceId"]),
            str(markers[0]["TRIGGER_START"]),
            str(markers[0]["TRIGGER_END"]),
            runs_root / str(fixed["instanceId"]),
            str(markers[1]["TRIGGER_START"]),
            str(markers[1]["TRIGGER_END"]),
        )
        target_component = str(vuln.get("component") or "")
        normalized = target_component.replace("-", "").replace("_", "").lower()
        target_service_hit = any(
            normalized
            and normalized in service.replace("-", "").replace("_", "").lower()
            and service not in DEFAULT_EXCLUDED_SERVICES
            for service in diff["byService"]
        )
        results.append(
            {
                "scenarioId": scenario_id,
                "round": round_no,
                "vulnWindow": {"start": markers[0]["TRIGGER_START"], "end": markers[0]["TRIGGER_END"]},
                "fixedWindow": {"start": markers[1]["TRIGGER_START"], "end": markers[1]["TRIGGER_END"]},
                "targetComponent": target_component,
                "targetServiceHit": target_service_hit,
                **diff,
            }
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "d1-results.jsonl").open("w", encoding="utf-8") as handle:
        for row in results:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    per_scenario: dict[str, list[dict[str, Any]]] = {}
    for row in results:
        per_scenario.setdefault(str(row["scenarioId"]), []).append(row)
    discriminable = {
        scenario_id: sum(1 for r in rows if int(r["discriminatingTemplates"]) > 0) * 2 >= len(rows)
        for scenario_id, rows in per_scenario.items()
    }
    lines = [
        "# D1 differential template baseline",
        "",
        f"Generated {_now()} over {len(results)} scenario-rounds; discriminable = "
        "the vulnerable window contains templates absent from the fixed window in >= half the rounds.",
        "",
        "| scenario | component | rounds | discriminable | rounds with hits | discriminating templates | target-service hit |",
        "|---|---|---|---|---|---|---|",
    ]
    for scenario_id in sorted(per_scenario):
        rows = per_scenario[scenario_id]
        hit_rounds = sum(1 for r in rows if int(r["discriminatingTemplates"]) > 0)
        total_templates = sum(int(r["discriminatingTemplates"]) for r in rows)
        service_hits = sum(1 for r in rows if r["targetServiceHit"])
        component = str(rows[0]["targetComponent"])
        verdict = "yes" if discriminable[scenario_id] else "no"
        lines.append(
            f"| {scenario_id} | {component} | {len(rows)} | {verdict} | {hit_rounds}/{len(rows)} "
            f"| {total_templates} | {service_hits}/{len(rows)} |"
        )
    lines.append("")
    summary = {
        "generatedAt": _now(),
        "scenarioRounds": len(results),
        "scenarios": len(per_scenario),
        "discriminableScenarios": sum(1 for v in discriminable.values() if v),
        "skipped": skipped,
    }
    lines.append("```json")
    lines.append(json.dumps(summary, sort_keys=True, indent=1))
    lines.append("```")
    (out_dir / "d1-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d1_template_diff")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.out))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
