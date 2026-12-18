"""Dataset packer for the multi-modal defect corpus (Phase 5).

Reads the sweep ledgers and the per-run evidence under
``.runtime/defect-runs/`` and produces, in the output directory:

- ``ledgers/``            archived ledger copies (pack inputs, /tmp is volatile);
- ``metadata.jsonl``      one line per channel-run instance (see the plan §3);
- ``coverage-matrix.md``  scenario x modality coverage table;
- ``host-slices/``        per-instance slices of the resident host-level
                          collection (ADR-019: windows come from post-provision
                          markers only, so provisioning never enters a slice);
- ``pack-summary.json``   counts, input hashes, generatedAt.

Ledger dedupe rule: when the same (round, scenario) appears more than once
(flake + retry), the LAST line wins; earlier lines stay archived as history.
Empty pcaps (24-byte pcap header, no packets) do not count as network
coverage; the matrix reports per-scenario ``ok/instances`` per modality.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import glob
import hashlib
import json
import re
import shutil
import sys

from .runner import DEFECT_CATALOG_PATH, PLAN_PATH, RUN_ROOT, load_yaml

MARKER_ORDER = ("RUN_START", "TRIGGER_START", "TRIGGER_END", "RUN_END")
PCAP_HEADER_BYTES = 24
HOST_FILE_RE = re.compile(r"^host-(?P<source>[A-Za-z0-9-]+)-(?P<day>\d{8})\.jsonl$")
ChannelKey = str  # "vulnerableRun" | "fixedRun"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_ledgers(patterns: list[str]) -> list[Path]:
    found: list[Path] = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern))
        if not matches:
            raise FileNotFoundError(f"no ledger files match: {pattern}")
        found.extend(Path(match) for match in matches)
    return found


def load_ledger_entries(paths: list[Path]) -> list[dict[str, Any]]:
    """Parse TSV lines (round, comparisonId, scenario, status); last wins."""
    entries: list[dict[str, Any]] = []
    seen: dict[tuple[int, str], int] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) != 4:
                raise ValueError(f"malformed ledger line in {path}: {line!r}")
            entry = {
                "round": int(parts[0]),
                "comparisonId": parts[1],
                "scenarioId": parts[2],
                "status": parts[3],
                "ledger": path.name,
            }
            round_no = int(parts[0])
            key = (round_no, str(parts[2]))
            if key in seen:
                entries[seen[key]]["superseded"] = True
            entry["superseded"] = False
            seen[key] = len(entries)
            entries.append(entry)
    return entries


def _parse_markers(run_dir: Path) -> dict[str, str]:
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
        if name in MARKER_ORDER and name not in markers:
            markers[name] = str(payload.get("timestamp") or "")
    return markers


def _parse_iso(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _evidence_files(run_dir: Path) -> list[dict[str, Any]]:
    evidence = run_dir / "evidence"
    files: list[dict[str, Any]] = []
    if evidence.is_dir():
        for path in sorted(evidence.rglob("*")):
            if path.is_file():
                files.append(
                    {
                        "path": path.relative_to(run_dir).as_posix(),
                        "bytes": path.stat().st_size,
                        "sha256": _sha256_file(path),
                    }
                )
    return files


def _modality_state(run_dir: Path) -> dict[str, bool]:
    evidence = run_dir / "evidence"
    logs = [p for p in evidence.glob("logs/*.log") if p.stat().st_size > 0] if (evidence / "logs").is_dir() else []
    metrics = evidence / "metrics.jsonl"
    events = evidence / "docker-events.jsonl"
    pcaps = list(evidence.glob("net-*.pcap"))
    traces = evidence / "agent-traces.jsonl"
    build_res = evidence / "build-resolution.log"
    state = {
        "logs": bool(logs),
        "metrics": metrics.exists() and metrics.stat().st_size > 0,
        "events": events.exists() and events.stat().st_size > 0,
        "network": any(p.stat().st_size > PCAP_HEADER_BYTES for p in pcaps),
    }
    if traces.exists() or build_res.exists():
        state["agentTraces"] = (traces.exists() and traces.stat().st_size > 0) or (
            build_res.exists() and build_res.stat().st_size > 0
        )
    return state


def _service_logs(run_dir: Path) -> list[str]:
    logs_dir = run_dir / "evidence" / "logs"
    return sorted(p.stem for p in logs_dir.glob("*.log")) if logs_dir.is_dir() else []


def _collector_error_count(run_dir: Path) -> int:
    path = run_dir / "evidence" / "collector-errors.log"
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def _cwes_for(component: str, defect_refs: list[str], catalog: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for record in catalog.get("spec", {}).get("records", []):
        if record.get("component") != component or record.get("bugRef") not in defect_refs:
            continue
        for cwe in record.get("cwe", []):
            if cwe not in cwes:
                cwes.append(cwe)
    return cwes


def build_instance(
    entry: dict[str, Any],
    channel_key: ChannelKey,
    runs_root: Path,
    plan_entry: dict[str, Any],
    catalog: dict[str, Any],
) -> dict[str, Any]:
    comparison_dir = runs_root / entry["comparisonId"]
    comparison = json.loads((comparison_dir / "comparison.json").read_text(encoding="utf-8"))
    run_id = comparison[channel_key]["runId"]
    run_dir = runs_root / run_id
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assertions = manifest.get("assertions", [])
    differences = [
        {"name": d["name"], "distinct": bool(d["distinct"])} for d in comparison.get("differences", [])
    ]
    defect_refs = list(plan_entry.get("defectRefs", []))
    return {
        "instanceId": run_id,
        "round": entry["round"],
        "comparisonId": entry["comparisonId"],
        "scenarioId": entry["scenarioId"],
        "component": plan_entry.get("component"),
        "category": plan_entry.get("category"),
        "executionPath": plan_entry.get("executionPath"),
        "safetyClass": plan_entry.get("safetyClass"),
        "defectRefs": defect_refs,
        "cwe": _cwes_for(str(plan_entry.get("component")), defect_refs, catalog),
        "vulnerableVersion": plan_entry.get("vulnerableVersion"),
        "fixedVersion": plan_entry.get("fixedVersion"),
        "channel": comparison["vulnerableChannel" if channel_key == "vulnerableRun" else "fixedChannel"],
        "comparisonStatus": comparison["status"],
        "cleanupConfirmed": bool(comparison.get("cleanupConfirmed")),
        "channelStatus": manifest["status"],
        "assertionsPassed": sum(1 for a in assertions if a.get("status") == "passed"),
        "assertionsTotal": len(assertions),
        "observables": manifest.get("observables", {}),
        "differences": differences,
        "markers": _parse_markers(run_dir),
        "modalities": _modality_state(run_dir),
        "serviceLogs": _service_logs(run_dir),
        "collectorErrors": _collector_error_count(run_dir),
        "files": _evidence_files(run_dir),
        "host": None,
    }


def build_coverage_matrix(instances: list[dict[str, Any]], rounds: list[int]) -> str:
    scenarios: dict[str, list[dict[str, Any]]] = {}
    for instance in instances:
        scenarios.setdefault(str(instance["scenarioId"]), []).append(instance)
    modalities = ("logs", "metrics", "events", "network")
    lines = [
        "# Dataset coverage matrix",
        "",
        f"Generated {_now()} from {len(instances)} instances over rounds "
        + (", ".join(str(r) for r in rounds) or "n/a"),
        "",
        "Cell = instances with a usable signal / total instances. A usable "
        "signal means non-empty logs/metrics/events, or a pcap with packets "
        f"(>{PCAP_HEADER_BYTES} bytes).",
        "",
        "| scenario | component | instances | " + " | ".join(modalities) + " | collectorErrors |",
        "|---|---|---|" + "---|" * len(modalities) + "---|",
    ]
    for scenario_id in sorted(scenarios):
        group = scenarios[scenario_id]
        first = group[0]
        cells = [f"{sum(1 for i in group if i['modalities'][m])}/{len(group)}" for m in modalities]
        errors = sum(int(i["collectorErrors"]) for i in group)
        lines.append(
            f"| {scenario_id} | {first['component']} | {len(group)} | "
            + " | ".join(cells)
            + f" | {errors or ''} |"
        )
    lines.append("")
    flagged = [
        i for i in instances if i["channelStatus"] != "passed" or i["comparisonStatus"] != "differential-verified"
    ]
    if flagged:
        lines.append("## Flagged instances")
        lines.append("")
        for i in flagged:
            lines.append(
                f"- {i['scenarioId']} r{i['round']} {i['channel']}: "
                f"comparison={i['comparisonStatus']} channel={i['channelStatus']}"
            )
        lines.append("")
    return "\n".join(lines)


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def slice_host_evidence(
    instances: list[dict[str, Any]],
    host_dir: Path,
    slices_dir: Path,
    warnings: list[str],
) -> dict[str, int]:
    """Slice the resident host-level collection into per-instance windows.

    The scored window for each instance is [RUN_START, RUN_END] — both are
    post-provision markers emitted by the runner itself, so provisioning
    (image pulls, version banners) can never enter a slice (ADR-019 rule 2).
    Envelope lines are copied verbatim; only ``collectedAt`` is parsed.
    Fail-open: instances without both markers get no slice and one warning.
    """
    windows: list[tuple[datetime, datetime, str]] = []
    for instance in instances:
        markers = instance.get("markers") or {}
        start = _parse_iso(str(markers.get("RUN_START") or ""))
        end = _parse_iso(str(markers.get("RUN_END") or ""))
        if start is None or end is None or end < start:
            warnings.append(f"host slice skipped, missing markers: {instance['instanceId']}")
            continue
        windows.append((start, end, str(instance["instanceId"])))
    stats = {"instancesWithHost": 0, "sliceFiles": 0, "sliceLines": 0}
    if not windows:
        return stats
    hosts: dict[str, dict[str, Any]] = {}
    handles: dict[tuple[str, str], Any] = {}
    counts: dict[tuple[str, str], int] = {}
    try:
        for path in sorted(host_dir.iterdir()):
            match = HOST_FILE_RE.match(path.name)
            if not match:
                continue
            day = datetime.strptime(str(match.group("day")), "%Y%m%d").date()
            if not any(day <= w[1].date() and day >= w[0].date() for w in windows):
                continue
            source = str(match.group("source"))
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                warnings.append(f"host file unreadable: {path.name}: {exc}")
                continue
            for line in lines:
                if not line.strip():
                    continue
                try:
                    collected_at = str(json.loads(line).get("collectedAt") or "")
                except json.JSONDecodeError:
                    continue
                moment = _parse_iso(collected_at)
                if moment is None:
                    continue
                for start, end, run_id in windows:
                    if start <= moment <= end:
                        # a line belongs to every window containing it; windows
                        # are disjoint in serial sweeps but that is not assumed
                        key = (run_id, source)
                        handle = handles.get(key)
                        if handle is None:
                            out_dir = slices_dir / run_id
                            out_dir.mkdir(parents=True, exist_ok=True)
                            handle = (out_dir / f"{source}.jsonl").open("w", encoding="utf-8")
                            handles[key] = handle
                            counts[key] = 0
                        handle.write(line + "\n")
                        counts[key] += 1
    finally:
        for handle in handles.values():
            handle.close()
    for (run_id, source), count in counts.items():
        path = slices_dir / run_id / f"{source}.jsonl"
        entry = hosts.setdefault(run_id, {"windowStart": None, "windowEnd": None, "slices": []})
        entry["slices"].append({"source": source, "bytes": path.stat().st_size, "sha256": _sha256_file(path), "lines": count})
        stats["sliceFiles"] += 1
        stats["sliceLines"] += count
    by_id = {str(i["instanceId"]): i for i in instances}
    for run_id, entry in hosts.items():
        markers = by_id[run_id]["markers"]
        entry["windowStart"] = markers.get("RUN_START")
        entry["windowEnd"] = markers.get("RUN_END")
        by_id[run_id]["host"] = entry
        stats["instancesWithHost"] += 1
    return stats


def pack(
    ledger_patterns: list[str],
    out_dir: Path,
    runs_root: Path = RUN_ROOT,
    sweep_log: Path | None = None,
    host_collect_dir: Path | None = None,
) -> dict[str, Any]:
    ledgers = _resolve_ledgers(ledger_patterns)
    entries = load_ledger_entries(ledgers)
    active = [e for e in entries if not e["superseded"]]
    superseded = len(entries) - len(active)

    plan = load_yaml(PLAN_PATH)
    catalog = load_yaml(DEFECT_CATALOG_PATH)
    plan_entries = {s["id"]: s for s in plan["spec"]["scenarios"]}

    instances: list[dict[str, Any]] = []
    warnings: list[str] = []
    for entry in active:
        plan_entry = plan_entries.get(entry["scenarioId"])
        if plan_entry is None:
            warnings.append(f"scenario not in plan: {entry['scenarioId']}")
            continue
        comparison_dir = runs_root / entry["comparisonId"]
        if not (comparison_dir / "comparison.json").exists():
            warnings.append(f"comparison.json missing: {entry['comparisonId']}")
            continue
        for channel_key in ("vulnerableRun", "fixedRun"):
            instances.append(build_instance(entry, channel_key, runs_root, plan_entry, catalog))

    out_dir.mkdir(parents=True, exist_ok=True)
    ledgers_dir = out_dir / "ledgers"
    ledgers_dir.mkdir(exist_ok=True)
    for path in ledgers:
        shutil.copy2(path, ledgers_dir / path.name)
    if sweep_log is not None and sweep_log.exists():
        shutil.copy2(sweep_log, ledgers_dir / sweep_log.name)

    _write_jsonl(out_dir / "metadata.jsonl", instances)
    (out_dir / "coverage-matrix.md").write_text(build_coverage_matrix(instances, sorted({e["round"] for e in active})), encoding="utf-8")

    host_stats: dict[str, int] = {"instancesWithHost": 0, "sliceFiles": 0, "sliceLines": 0}
    if host_collect_dir is not None:
        if host_collect_dir.is_dir():
            host_stats = slice_host_evidence(instances, host_collect_dir, out_dir / "host-slices", warnings)
            # metadata.jsonl is rewritten: slicing mutated the host fields
            _write_jsonl(out_dir / "metadata.jsonl", instances)
        else:
            warnings.append(f"host-collect dir missing: {host_collect_dir}")

    modality_counts = {
        m: sum(1 for i in instances if i["modalities"][m]) for m in ("logs", "metrics", "events", "network")
    }
    summary = {
        "generatedAt": _now(),
        "rounds": sorted({e["round"] for e in active}),
        "scenarios": len({i["scenarioId"] for i in instances}),
        "instances": len(instances),
        "supersededLedgerLines": superseded,
        "modalityCounts": modality_counts,
        "hostSlices": host_stats,
        "warnings": warnings,
        "inputs": [{"path": str(p), "sha256": _sha256_file(p)} for p in ledgers],
    }
    (out_dir / "pack-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def coverage(metadata_path: Path, out_path: Path) -> dict[str, Any]:
    instances = [
        json.loads(line)
        for line in metadata_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rounds = sorted({int(i["round"]) for i in instances})
    out_path.write_text(build_coverage_matrix(instances, rounds), encoding="utf-8")
    return {"instances": len(instances), "out": str(out_path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="datasetctl")
    commands = parser.add_subparsers(dest="command", required=True)
    pack_cmd = commands.add_parser("pack", help="build metadata.jsonl + coverage matrix from ledgers and run evidence")
    pack_cmd.add_argument("--ledger", action="append", required=True, help="ledger TSV path or glob (repeatable)")
    pack_cmd.add_argument("--out", required=True, help="dataset output directory")
    pack_cmd.add_argument("--runs-root", default=str(RUN_ROOT), help="defect-runs root (default .runtime/defect-runs)")
    pack_cmd.add_argument("--sweep-log", default=None, help="sweep log to archive alongside the ledgers")
    pack_cmd.add_argument(
        "--host-collect",
        default=None,
        help="resident host-collect root (host-*-YYYYMMDD.jsonl); slices per instance into OUT/host-slices",
    )
    chaos_cmd = commands.add_parser(
        "pack-chaos", help="build the chaos positive-control corpus (fault/sham pairs, two views)"
    )
    chaos_cmd.add_argument("--ledger", action="append", required=True, help="chaos ledger TSV path or glob")
    chaos_cmd.add_argument("--out", required=True, help="chaos corpus output directory")
    chaos_cmd.add_argument("--runs-root", default=str(RUN_ROOT), help="defect-runs root")
    chaos_cmd.add_argument(
        "--v1-metadata", default=None, help="canonical metadata.jsonl for matched-duration windows"
    )
    coverage_cmd = commands.add_parser("coverage", help="rebuild the coverage matrix from a metadata.jsonl")
    coverage_cmd.add_argument("--metadata", required=True)
    coverage_cmd.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            sweep_log = Path(args.sweep_log) if args.sweep_log else None
            host_dir = Path(args.host_collect) if args.host_collect else None
            summary = pack(
                ledger_patterns=args.ledger,
                out_dir=Path(args.out),
                runs_root=Path(args.runs_root),
                sweep_log=sweep_log,
                host_collect_dir=host_dir,
            )
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0 if not summary["warnings"] else 1
        if args.command == "pack-chaos":
            from .chaos_dataset import pack_chaos

            chaos_summary = pack_chaos(
                ledger_patterns=args.ledger,
                out_dir=Path(args.out),
                runs_root=Path(args.runs_root),
                v1_metadata=Path(args.v1_metadata) if args.v1_metadata else None,
            )
            print(json.dumps(chaos_summary, indent=2, sort_keys=True))
            return 0
        if args.command == "coverage":
            print(json.dumps(coverage(Path(args.metadata), Path(args.out)), indent=2, sort_keys=True))
            return 0
        return 2
    except (OSError, ValueError, json.JSONDecodeError, KeyError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
