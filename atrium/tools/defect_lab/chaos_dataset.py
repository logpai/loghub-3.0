"""Packer for the chaos positive-control corpus (``datasetctl pack-chaos``).

Input: chaos ledgers, one TSV line per single-channel run::

    conditionIndex  condition  scenarioId  role  runId  status

(role is ``fault`` or ``sham``; the last line wins per (conditionIndex,
scenarioId, role), earlier lines stay archived as history).

Output (``--out``):

- ``metadata.jsonl``          standard view: scored window = TRIGGER window
                              (probe + fault hold);
- ``metadata-matched.jsonl``  matched-duration view: scored window =
                              [FAULT_START, FAULT_START + d], d = median
                              fixed-channel trigger duration of the same
                              scenario in the canonical v1 corpus;
- ``ledgers/``, ``pack-summary.json``.

EVALUATION-ROLE ENCODING. Every chaos run is a ``referenceFixed`` run (see
``trueChannel``). To reuse the existing single-channel scorers unchanged,
``channel`` carries the evaluation role instead: ``current`` = fault run
(positive), ``referenceFixed`` = its paired sham run (negative). ``round`` is
the pre-registered condition index and ``comparisonId`` the synthetic pair id
``chaos:<scenario>:<condition>``. Nothing here is a differential comparison.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median
from typing import Any
import glob
import hashlib
import json
import shutil

from .chaos import CONDITIONS
from .dataset import (
    _collector_error_count,
    _cwes_for,
    _evidence_files,
    _modality_state,
    _service_logs,
    _write_jsonl,
)
from .runner import DEFECT_CATALOG_PATH, PLAN_PATH, RUN_ROOT, load_yaml

RAW_MARKERS = ("RUN_START", "TRIGGER_START", "FAULT_START", "FAULT_END", "TRIGGER_END", "RUN_END")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _fmt(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def load_chaos_ledgers(patterns: list[str]) -> tuple[list[dict[str, Any]], list[Path], int]:
    paths: list[Path] = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern))
        if not matches:
            raise FileNotFoundError(f"no chaos ledger files match: {pattern}")
        paths.extend(Path(m) for m in matches)
    latest: dict[tuple[int, str, str], dict[str, Any]] = {}
    total = 0
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) != 6:
                raise ValueError(f"malformed chaos ledger line in {path}: {line!r}")
            total += 1
            entry: dict[str, Any] = {
                "conditionIndex": int(parts[0]),
                "condition": parts[1],
                "scenarioId": parts[2],
                "role": parts[3],
                "runId": parts[4],
                "status": parts[5],
            }
            if entry["role"] not in {"fault", "sham"}:
                raise ValueError(f"unknown chaos role in {path}: {line!r}")
            latest[(int(parts[0]), parts[2], parts[3])] = entry
    return list(latest.values()), paths, total - len(latest)


def _raw_markers(run_dir: Path) -> dict[str, str]:
    markers: dict[str, str] = {}
    path = run_dir / "markers.jsonl"
    if not path.exists():
        return markers
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = str(payload.get("marker") or "")
        if name in RAW_MARKERS and name not in markers:
            markers[name] = str(payload.get("timestamp") or "")
    return markers


def _chaos_log(run_dir: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"applied": False, "errors": 0}
    path = run_dir / "evidence" / "chaos.jsonl"
    if not path.exists():
        info["missing"] = True
        return info
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = rec.get("kind")
        if kind == "init":
            info["targetService"] = rec.get("targetService")
            info["targetContainer"] = rec.get("targetContainer")
            info["holdSeconds"] = rec.get("holdSeconds")
        elif kind == "fault_window":
            info["applied"] = bool(rec.get("applied"))
            info["faultStart"] = rec.get("faultStart")
            info["faultEnd"] = rec.get("faultEnd")
        elif kind in {"error", "fault_failed", "revert_error"}:
            info["errors"] += 1
    return info


def v1_trigger_seconds(v1_metadata: Path | None) -> dict[str, float]:
    """Median fixed-channel trigger duration per scenario in the canonical corpus."""
    if v1_metadata is None or not v1_metadata.exists():
        return {}
    durations: dict[str, list[float]] = {}
    for line in v1_metadata.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("channel") != "referenceFixed":
            continue
        markers = row.get("markers") or {}
        try:
            seconds = (_iso(markers["TRIGGER_END"]) - _iso(markers["TRIGGER_START"])).total_seconds()
        except (KeyError, ValueError):
            continue
        durations.setdefault(str(row["scenarioId"]), []).append(seconds)
    return {scen: float(median(values)) for scen, values in durations.items() if values}


def build_chaos_instance(
    entry: dict[str, Any],
    runs_root: Path,
    plan_entry: dict[str, Any],
    catalog: dict[str, Any],
) -> dict[str, Any]:
    run_dir = runs_root / entry["runId"]
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    raw = _raw_markers(run_dir)
    log = _chaos_log(run_dir)
    fault, level = CONDITIONS[entry["conditionIndex"] - 1]
    if f"{fault}-{level}" != entry["condition"]:
        raise ValueError(f"condition index/name mismatch in ledger: {entry}")
    defect_refs = list(plan_entry.get("defectRefs", []))
    assertions = manifest.get("assertions", [])
    return {
        "instanceId": entry["runId"],
        "round": entry["conditionIndex"],
        "comparisonId": f"chaos:{entry['scenarioId']}:{entry['condition']}",
        "scenarioId": entry["scenarioId"],
        "component": plan_entry.get("component"),
        "category": plan_entry.get("category"),
        "executionPath": plan_entry.get("executionPath"),
        "safetyClass": plan_entry.get("safetyClass"),
        "defectRefs": defect_refs,
        "cwe": _cwes_for(str(plan_entry.get("component")), defect_refs, catalog),
        "vulnerableVersion": plan_entry.get("vulnerableVersion"),
        "fixedVersion": plan_entry.get("fixedVersion"),
        "channel": "current" if entry["role"] == "fault" else "referenceFixed",
        "trueChannel": str(manifest.get("channel")),
        "comparisonStatus": "chaos-paired",
        "cleanupConfirmed": bool((manifest.get("cleanup") or {}).get("confirmed")),
        "channelStatus": manifest.get("status"),
        "assertionsPassed": sum(1 for a in assertions if a.get("status") == "passed"),
        "assertionsTotal": len(assertions),
        "observables": manifest.get("observables", {}),
        "differences": [],
        "markers": {k: raw[k] for k in ("RUN_START", "TRIGGER_START", "TRIGGER_END", "RUN_END") if k in raw},
        "rawMarkers": raw,
        "modalities": _modality_state(run_dir),
        "serviceLogs": _service_logs(run_dir),
        "collectorErrors": _collector_error_count(run_dir),
        "files": _evidence_files(run_dir),
        "host": None,
        "chaos": {
            "role": entry["role"],
            "fault": fault,
            "level": level,
            "condition": entry["condition"],
            "conditionIndex": entry["conditionIndex"],
            "targetService": log.get("targetService"),
            "targetContainer": log.get("targetContainer"),
            "applied": bool(log.get("applied")) if entry["role"] == "fault" else False,
            "faultStart": log.get("faultStart") or raw.get("FAULT_START"),
            "faultEnd": log.get("faultEnd") or raw.get("FAULT_END"),
            "holdSeconds": log.get("holdSeconds"),
            "chaosLogErrors": log.get("errors", 0),
        },
    }


def matched_view(instance: dict[str, Any], seconds: float | None) -> dict[str, Any] | None:
    """Re-window an instance to [FAULT_START, FAULT_START + seconds] (capped at FAULT_END)."""
    raw = instance.get("rawMarkers") or {}
    if seconds is None or "FAULT_START" not in raw or "FAULT_END" not in raw:
        return None
    start = _iso(raw["FAULT_START"])
    end = min(start + timedelta(seconds=max(1.0, seconds)), _iso(raw["FAULT_END"]))
    row: dict[str, Any] = json.loads(json.dumps(instance))
    row["markers"] = {
        **row["markers"],
        "TRIGGER_START": _fmt(start),
        "TRIGGER_END": _fmt(end),
    }
    row["chaos"]["matchedSeconds"] = round((end - start).total_seconds(), 3)
    return row


def pack_chaos(
    ledger_patterns: list[str],
    out_dir: Path,
    runs_root: Path = RUN_ROOT,
    v1_metadata: Path | None = None,
) -> dict[str, Any]:
    entries, ledgers, superseded = load_chaos_ledgers(ledger_patterns)
    plan = load_yaml(PLAN_PATH)
    catalog = load_yaml(DEFECT_CATALOG_PATH)
    plan_entries = {s["id"]: s for s in plan["spec"]["scenarios"]}
    durations = v1_trigger_seconds(v1_metadata)

    instances: list[dict[str, Any]] = []
    warnings: list[str] = []
    for entry in sorted(entries, key=lambda e: (e["scenarioId"], e["conditionIndex"], e["role"])):
        plan_entry = plan_entries.get(entry["scenarioId"])
        if plan_entry is None:
            warnings.append(f"scenario not in plan: {entry['scenarioId']}")
            continue
        if not (runs_root / entry["runId"] / "run-manifest.json").exists():
            warnings.append(f"run-manifest.json missing: {entry['runId']}")
            continue
        instances.append(build_chaos_instance(entry, runs_root, plan_entry, catalog))

    # Keep only complete pairs: one fault and one sham per (scenario, condition).
    pairs: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
    for inst in instances:
        pairs.setdefault((inst["scenarioId"], inst["round"]), {})[inst["chaos"]["role"]] = inst
    complete = [
        row for pair in pairs.values() if {"fault", "sham"} <= set(pair) for row in pair.values()
    ]
    incomplete = sorted(f"{s}:{c}" for (s, c), pair in pairs.items() if {"fault", "sham"} > set(pair))
    if incomplete:
        warnings.append(f"incomplete pairs dropped: {incomplete}")
    complete.sort(key=lambda r: (r["scenarioId"], r["round"], r["channel"]))

    matched: list[dict[str, Any]] = []
    for row in complete:
        view = matched_view(row, durations.get(row["scenarioId"]))
        if view is None:
            warnings.append(f"no matched view for {row['instanceId']} ({row['scenarioId']})")
            continue
        matched.append(view)

    out_dir.mkdir(parents=True, exist_ok=True)
    ledgers_dir = out_dir / "ledgers"
    ledgers_dir.mkdir(exist_ok=True)
    for path in ledgers:
        shutil.copy2(path, ledgers_dir / path.name)
    _write_jsonl(out_dir / "metadata.jsonl", complete)
    _write_jsonl(out_dir / "metadata-matched.jsonl", matched)

    by_condition: dict[str, dict[str, int]] = {}
    for row in complete:
        stats = by_condition.setdefault(
            row["chaos"]["condition"], {"pairs": 0, "faultApplied": 0, "faultNotApplied": 0}
        )
        if row["chaos"]["role"] == "fault":
            stats["pairs"] += 1
            stats["faultApplied" if row["chaos"]["applied"] else "faultNotApplied"] += 1
    summary = {
        "generatedAt": _now(),
        "instances": len(complete),
        "matchedInstances": len(matched),
        "scenarios": len({r["scenarioId"] for r in complete}),
        "byCondition": by_condition,
        "supersededLedgerLines": superseded,
        "v1TriggerSeconds": {k: round(v, 3) for k, v in sorted(durations.items())},
        "warnings": warnings,
        "inputs": [
            {"path": str(p), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in ledgers
        ],
    }
    (out_dir / "pack-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary
