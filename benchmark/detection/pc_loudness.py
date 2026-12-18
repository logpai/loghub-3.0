"""PC loudness gradient (positive control, within-corpus phase).

The 40 scenarios split into a LOUD set (10 resource/crash/backpressure
defects whose signatures are metric-visible by construction - playbook
§31-§35, the disruptive pair, the backpressure drill) and a QUIET set
(the remaining security-behavior defects). For every completed detection
experiment this reports per-scenario hit@0FP and the loud-vs-quiet
gradient. If the harness signal path is intact, the loud set fires and
the quiet set pins at the floor - the positive control for "the methods
are broken" vs "the failures are quiet".

    python3 benchmark/detection/pc_loudness.py \
        --exp-root .runtime/experiments \
        --exp-ids d2-statistical-rerun,t4-chronos-detect,t4-sigllm-detect,t4-lograg,d5-ablation \
        --out .runtime/experiments/pc-loudness
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402

from benchmark.detection.breakdown import LOUD_SCENARIOS  # noqa: E402


def _read_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _scenario_hits(rows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    """Per method per scenario: hit@0FP (score > global control max) over
    vulnerable windows, matching the headline convention."""
    by_method: dict[str, dict[str, list[tuple[float, int]]]] = {}
    for row in rows:
        is_vuln = row.get("channel") == "current"
        scenario = str(row["scenarioId"])
        for method, value in (row.get("scores") or {}).items():
            if not isinstance(value, (int, float)):
                continue
            bucket = by_method.setdefault(method, {}).setdefault(scenario, [])
            bucket.append((float(value), 1 if is_vuln else 0))
    out: dict[str, dict[str, float]] = {}
    for method, per_scenario in by_method.items():
        controls = [score for bucket in per_scenario.values() for score, lab in bucket if lab == 0]
        threshold = max(controls) if controls else 0.0
        hits: dict[str, float] = {}
        for scenario, bucket in per_scenario.items():
            vuln = [score for score, lab in bucket if lab == 1]
            if vuln:
                hits[scenario] = sum(1 for score in vuln if score > threshold) / len(vuln)
        out[method] = hits
    return out


def run(exp_root: Path, exp_ids: list[str], out_id: str) -> dict[str, Any]:
    loud = set(LOUD_SCENARIOS)
    per_exp: dict[str, Any] = {}
    table = ["| experiment | method | loud-set hit | quiet-set hit | loud>quiet |",
             "|---|---|---|---|---|"]
    for exp_id in exp_ids:
        scores_path = Path(exp_root) / exp_id / "scores.jsonl"
        if not scores_path.exists():
            continue
        per_scenario = _scenario_hits(_read_rows(scores_path))
        for method, hits in per_scenario.items():
            loud_vals = [hits[s] for s in loud if s in hits]
            quiet_vals = [v for s, v in hits.items() if s not in loud]
            loud_mean = sum(loud_vals) / len(loud_vals) if loud_vals else None
            quiet_mean = sum(quiet_vals) / len(quiet_vals) if quiet_vals else None
            per_exp.setdefault(exp_id, {})[method] = {
                "loudMean": loud_mean, "quietMean": quiet_mean,
                "loudScenariosWithSignal": sum(1 for v in loud_vals if v > 0),
                "loudScenarios": len(loud_vals),
                "perScenario": hits}
            loud_txt = f"{loud_mean * 100:.1f}%" if loud_mean is not None else "—"
            quiet_txt = f"{quiet_mean * 100:.1f}%" if quiet_mean is not None else "—"
            better = "✓" if (loud_mean or 0) > (quiet_mean or 0) else "✗"
            table.append(f"| {exp_id} | {method} | {loud_txt} | {quiet_txt} | {better} |")

    headline = ("# PC loudness gradient (within-corpus positive control)\n\n"
                "Generated " + _now() + ". LOUD set = " + str(len(loud)) +
                " resource/crash/backpressure scenarios; QUIET = the rest. "
                "The loud set firing while the quiet set pins at the floor is the "
                "positive control proving the harness signal path is intact.\n\n"
                + "\n".join(table) + "\n")
    out = ExperimentDir(Path(exp_root), out_id,
                        {"family": "pc-loudness", "tier": "analysis",
                         "loudScenarios": list(loud), "args": {}}, None)
    out.write_metrics({"perExperiment": per_exp}, headline)
    out.close()
    return {"generatedAt": _now(), "outDir": str(out.path), "table": table}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pc_loudness")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-ids", required=True)
    parser.add_argument("--out", default="pc-loudness")
    args = parser.parse_args(argv)
    summary = run(Path(args.exp_root), [s.strip() for s in args.exp_ids.split(",") if s.strip()],
                  args.out)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
