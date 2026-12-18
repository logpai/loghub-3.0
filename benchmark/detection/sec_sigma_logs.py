"""Track B4: Sigma Security Log Rule Engine over Container + Host Logs.

Evaluates a curated SigmaHQ-aligned YAML security rule pack
(``benchmark/detection/rules/sigma_pack.yaml``) across every run's container logs
(excluding ``integration`` probe chatter by default, matching T2/T4 hygiene)
and optional host-sliced journald logs.

Strictly follows T2 single-channel protocol:
- ``sec_sigma_raw``: total Sigma rule matches in the trigger window;
- ``sec_sigma_delta``: trigger-window match rate minus same-run pre-trigger
  baseline rate (clamped >= 0) to suppress chronic background alerts;
- ``sec_sigma_weighted``: severity-weighted baseline-subtracted match score
  (critical=4, high=3, medium=2, low=1).

Emits canonical benchmark specification ``sec-sigma`` experiment directory + per-window rule
hit summaries JSON for B6 (multimodal security LLM) and B7 (mABC security tools).

Runs on the test host:

    python3 benchmark/detection/sec_sigma_logs.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --host-slices .runtime/dataset-40/host-slices \
        --exp-root .runtime/experiments \
        --features-out .runtime/dataset-40/sec-features/sigma-logs.json \
        --workers 32
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from multiprocessing import Pool
from pathlib import Path
from typing import Any
import argparse
import json
import re
import shutil
import sys
import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "sigma_pack.yaml"
LEVEL_WEIGHTS = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_sigma_rules(path: Path = DEFAULT_RULES_PATH) -> list[dict[str, Any]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    compiled: list[dict[str, Any]] = []
    for entry in raw.get("rules") or []:
        det = entry.get("detection") or {}
        pats = [re.compile(str(p)) for p in (det.get("any_re") or [])]
        compiled.append(
            {
                "id": str(entry["id"]),
                "title": str(entry["title"]),
                "category": str(entry.get("category") or "general"),
                "level": str(entry.get("level") or "medium").lower(),
                "weight": LEVEL_WEIGHTS.get(str(entry.get("level") or "medium").lower(), 2.0),
                "patterns": pats,
            }
        )
    return compiled


def score_log_lines_sigma(
    baseline_lines: list[tuple[str, str]],
    trigger_lines: list[tuple[str, str]],
    rules: list[dict[str, Any]],
    base_dur_s: float,
    trig_dur_s: float,
) -> dict[str, Any]:
    """Match Sigma rules over (service, line) tuples in baseline vs trigger windows."""
    base_counts: Counter[str] = Counter()
    trig_counts: Counter[str] = Counter()
    by_service: dict[str, Counter[str]] = {}
    samples: list[dict[str, str]] = []

    for _svc, text in baseline_lines:
        for rule in rules:
            if any(p.search(text) for p in rule["patterns"]):
                base_counts[rule["id"]] += 1

    for svc, text in trigger_lines:
        for rule in rules:
            if any(p.search(text) for p in rule["patterns"]):
                rid = rule["id"]
                trig_counts[rid] += 1
                by_service.setdefault(svc, Counter())[f"{rid}:{rule['title']}"] += 1
                if len(samples) < 12:
                    samples.append({"service": svc, "ruleId": rid, "title": rule["title"], "line": text[:180]})

    rule_map = {r["id"]: r for r in rules}
    b_dur = max(1.0, base_dur_s)
    t_dur = max(1.0, trig_dur_s)
    raw_total = float(sum(trig_counts.values()))
    delta_total = 0.0
    weighted_delta = 0.0
    for rid, t_cnt in trig_counts.items():
        expected = base_counts.get(rid, 0) * (t_dur / b_dur)
        excess = max(0.0, float(t_cnt) - expected)
        delta_total += excess
        weighted_delta += excess * float(rule_map[rid]["weight"])

    return {
        "sec_sigma_raw": raw_total,
        "sec_sigma_delta": delta_total,
        "sec_sigma_weighted": weighted_delta,
        "triggerHits": {f"{rid}:{rule_map[rid]['title']}": cnt for rid, cnt in trig_counts.items()},
        "baselineHits": dict(base_counts),
        "byService": {s: dict(c) for s, c in by_service.items()},
        "samples": samples,
    }


def _worker(payload: tuple[dict[str, Any], str, str, str]) -> tuple[str, dict[str, Any]]:
    inst, runs_root_s, host_slices_s, rules_path_s = payload
    rules = load_sigma_rules(Path(rules_path_s))
    iid = str(inst["instanceId"])
    markers = inst.get("markers") or {}
    rs = _iso(str(markers.get("RUN_START") or ""))
    ts = _iso(str(markers.get("TRIGGER_START") or ""))
    te = _iso(str(markers.get("TRIGGER_END") or ""))
    run_dir = Path(runs_root_s) / iid

    base_lines: list[tuple[str, str]] = []
    trig_lines: list[tuple[str, str]] = []
    logs_dir = run_dir / "evidence" / "logs"
    if logs_dir.is_dir() and rs and ts and te:
        for path in sorted(logs_dir.glob("*.log")):
            svc = path.stem
            if svc in DEFAULT_EXCLUDED_SERVICES or svc == "integration":
                continue
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                stamp = parse_docker_timestamp(raw)
                if stamp is None:
                    continue
                if rs <= stamp < ts:
                    base_lines.append((svc, raw))
                elif ts <= stamp <= te:
                    trig_lines.append((svc, raw))

    # Optional host-sliced journald log (T2-admissible per benchmark specification)
    if host_slices_s and rs and ts and te:
        jpath = Path(host_slices_s) / iid / "journald.log"
        if jpath.exists():
            for raw in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
                stamp = parse_docker_timestamp(raw)
                if stamp is None:
                    continue
                if rs <= stamp < ts:
                    base_lines.append(("host-journald", raw))
                elif ts <= stamp <= te:
                    trig_lines.append(("host-journald", raw))

    base_dur = max(1.0, (ts - rs).total_seconds()) if (rs and ts) else 1.0
    trig_dur = max(1.0, (te - ts).total_seconds()) if (ts and te) else 1.0
    res = score_log_lines_sigma(base_lines, trig_lines, rules, base_dur, trig_dur)
    return iid, {
        "instanceId": iid,
        "scenarioId": str(inst["scenarioId"]),
        "round": int(inst["round"]),
        "channel": str(inst["channel"]),
        "component": str(inst.get("component") or ""),
        **res,
    }


def run_sigma(
    metadata_path: Path,
    runs_root: Path,
    host_slices: Path | None,
    exp_root: Path,
    features_out: Path,
    rules_path: Path = DEFAULT_RULES_PATH,
    workers: int = 32,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)
    rules = load_sigma_rules(rules_path)
    work = [(inst, str(runs_root), str(host_slices) if host_slices else "", str(rules_path)) for inst in instances]
    if workers > 1 and len(work) > 1:
        with Pool(processes=min(workers, len(work))) as pool:
            results = pool.map(_worker, work, chunksize=4)
    else:
        results = [_worker(w) for w in work]
    by_id = dict(results)
    ordered = [by_id[str(inst["instanceId"])] for inst in instances]

    features_out.parent.mkdir(parents=True, exist_ok=True)
    features_out.write_text(
        json.dumps(
            {
                "generatedAt": _now(),
                "rulesPath": str(rules_path),
                "rulesCount": len(rules),
                "windows": {r["instanceId"]: r for r in ordered},
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    exp_dir = exp_root / "sec-sigma"
    if exp_dir.exists():
        shutil.rmtree(exp_dir)
    exp = ExperimentDir(
        exp_root,
        "sec-sigma",
        {
            "family": "sec-detect",
            "methods": ["sec_sigma_raw", "sec_sigma_delta", "sec_sigma_weighted"],
            "rulesPath": str(rules_path),
            "rulesCount": len(rules),
            "bootstrapSeed": BOOTSTRAP_SEED,
        },
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(runs_root),
        },
    )
    exp.write_labels(labels)
    for inst, rec in zip(instances, ordered):
        exp.write_score_row(
            {
                "instanceId": rec["instanceId"],
                "scenarioId": rec["scenarioId"],
                "round": rec["round"],
                "channel": rec["channel"],
                "component": rec["component"],
                "markers": inst.get("markers") or {},
                "scores": {
                    "sec_sigma_raw": float(rec["sec_sigma_raw"]),
                    "sec_sigma_delta": float(rec["sec_sigma_delta"]),
                    "sec_sigma_weighted": float(rec["sec_sigma_weighted"]),
                },
            }
        )
    exp.close()
    return {
        "windows": len(ordered),
        "rulesCount": len(rules),
        "nonZeroTriggerWindows": sum(1 for r in ordered if float(r["sec_sigma_raw"]) > 0),
        "featuresOut": str(features_out),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_sigma_logs")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--host-slices", default="")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--features-out", required=True)
    parser.add_argument("--rules", default=str(DEFAULT_RULES_PATH))
    parser.add_argument("--workers", type=int, default=32)
    args = parser.parse_args(argv)
    summary = run_sigma(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.host_slices) if args.host_slices else None,
        Path(args.exp_root),
        Path(args.features_out),
        Path(args.rules),
        args.workers,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
