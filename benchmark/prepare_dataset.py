"""Build private review archives and a payload-free public run table on the lab host."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import struct
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

SPLITS = {
    "base": ("dataset-40", 240),
    "traces": ("dataset-40-v2", 90),
    "live": ("dataset-40-phaseB-v2", 80),
    "faults": ("dataset-chaos", 216),
    "matched": ("dataset-chaos-ref", 72),
}
FIELDS = (
    "instanceId",
    "comparisonId",
    "scenarioId",
    "component",
    "category",
    "round",
    "vulnerableVersion",
    "fixedVersion",
    "defectRefs",
    "cwe",
    "channel",
    "comparisonStatus",
    "markers",
)
# Exclude host journals, probe output, Docker events, environment, and extra files.
MEMBER = re.compile(
    r"evidence/(logs/[\w.-]+\.log|metrics\.jsonl|agent-traces\.jsonl|"
    r"build-resolution\.log|(?:pretrigger-)?net-[\w.-]+\.pcap)"
)


def sources(root):
    import yaml  # Only needed to build the table, never to read it.

    revisions = {}
    for p in (root / "third_party/components").glob("*/versions.yaml"):
        spec = yaml.safe_load(p.read_bytes())["spec"]
        for key in (
            "current",
            "referenceFixed",
            "switchableBuggyVersions",
            "latestVerifiedCompatible",
        ):
            items = spec.get(key) or []
            for item in items if isinstance(items, list) else [items]:
                sha = item.get("sourceCommit") or item.get("sourceArchiveChecksum")
                if sha:
                    revisions[p.parent.name, str(item["version"])] = sha
    return revisions


def service_profiles(row, files):
    """Only counts and numeric measurements leave the lab in the public tables."""
    start, end = (
        datetime.fromisoformat(row["markers"][k]) for k in ("TRIGGER_START", "TRIGGER_END")
    )
    memory, cpu = defaultdict(list), defaultdict(list)
    for line in files["evidence/metrics.jsonl"].splitlines():
        sample = json.loads(line)
        if (
            not start
            <= datetime.fromisoformat(sample["collectedAt"])
            <= end + timedelta(seconds=15)
        ):
            continue
        for c in sample["containers"]:
            service = (
                c["Name"].removeprefix(f"oa-experiment-{row['instanceId']}-").removesuffix("-1")
            )
            match = re.fullmatch(
                r"([\d.]+)\s*(B|KiB|MiB|GiB|TiB)", c["MemUsage"].split("/")[0].strip()
            )
            if match:
                unit = ("B", "KiB", "MiB", "GiB", "TiB").index(match[2])
                memory[service].append(float(match[1]) * 1024 ** (unit - 2))
            if c["CPUPerc"].endswith("%"):
                cpu[service].append(float(c["CPUPerc"][:-1]))
    for path, raw in sorted(files.items()):
        if not path.startswith("evidence/logs/"):
            continue
        service = Path(path).stem
        if not re.fullmatch(r"[a-z0-9-]+", service):
            raise ValueError("Unexpected service identifier")
        points = memory[service]
        triggered = 0
        for line in raw.split(b"\n"):
            try:
                stamp = datetime.fromisoformat(line[:40].split(b" ", 1)[0].decode("ascii"))
                triggered += int(start <= stamp <= end)
            except (ValueError, TypeError):
                continue
        yield dict(
            service=service,
            log_lines=raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n")),
            trigger_log_lines=triggered,
            metric_samples=len(points),
            memory_peak_mib=round(max(points), 6) if points else "",
            memory_range_mib=round(max(points) - min(points), 6) if points else "",
            cpu_peak_pct=max(cpu[service], default=""),
        )


def summary(row, split, files, revisions, profiles):
    start, end = (
        datetime.fromisoformat(row["markers"][k]) for k in ("TRIGGER_START", "TRIGGER_END")
    )
    chaos = row.get("chaos") or {}
    version = row[
        "vulnerableVersion"
        if row.get("trueChannel", row["channel"]) == "current"
        else "fixedVersion"
    ]
    role = (
        chaos.get("role") or {"current": "exploited", "referenceFixed": "blocked"}[row["channel"]]
    )
    metrics = files["evidence/metrics.jsonl"]
    traces = files.get("evidence/agent-traces.jsonl")
    packets = size = 0
    for k, v in files.items():
        if not k.startswith("evidence/net-") or not v:
            continue
        if len(v) < 24 or v[:4].hex() != "d4c3b2a1":
            raise ValueError("Unexpected PCAP header")
        pos = 24
        while pos < len(v):
            (captured,) = struct.unpack_from("<I", v, pos + 8)
            pos += 16 + captured
            if pos > len(v):
                raise ValueError("Truncated packet")
            packets += 1
            size += captured
    return dict(
        split=split,
        scenario=row["scenarioId"],
        component=row["component"],
        category=row["category"],
        round=row["round"],
        role=role,
        condition=chaos.get("condition", ""),
        version=version,
        source_revision=row["sourceRevision"]
        if revisions is None
        else revisions[row["component"], str(version)],
        defect_refs="|".join(row["defectRefs"]),
        duration_s=round((end - start).total_seconds(), 6),
        log_lines=sum(p["log_lines"] for p in profiles),
        metric_samples=len(metrics.splitlines()),
        memory_range_mib=max(p["memory_range_mib"] or 0 for p in profiles),
        packets=packets,
        captured_bytes=size,
        agent_spans=len(traces.splitlines()) if traces is not None else "",
    )


def write_member(archive, path, data):
    info = ZipInfo(path)
    info.compress_type = ZIP_DEFLATED
    archive.writestr(info, data, compresslevel=2)


def prepare(root, out):
    revisions = sources(root)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest, summaries, services = {}, [], []
    for split, (folder, count) in SPLITS.items():
        rows = [
            json.loads(s)
            for s in (root / ".runtime" / folder / "metadata.jsonl").read_bytes().splitlines()
        ]
        if len(rows) != count or len({r["instanceId"] for r in rows}) != count:
            raise ValueError(f"Unexpected row count or duplicate run in {split}")
        archive_path = out / f"loghub-3.0-{split}.zip"
        metadata = []
        print("Preparing", split, flush=True)
        with ZipFile(archive_path, "x") as archive:
            for row in rows:
                iid = row["instanceId"]
                if not re.fullmatch("[0-9a-f-]{36}", iid) or not row["cleanupConfirmed"]:
                    raise ValueError("Unexpected run identity or incomplete cleanup")
                if row["comparisonStatus"] != (
                    "chaos-paired" if split == "faults" else "differential-verified"
                ):
                    raise ValueError("Unverified pair")
                record = {k: row[k] for k in FIELDS}
                if split == "faults":
                    record["trueChannel"] = row["trueChannel"]
                    record["chaos"] = {k: row["chaos"][k] for k in ("role", "condition", "fault")}
                files = {}
                for f in row["files"]:
                    name = f["path"]
                    if not MEMBER.fullmatch(name):
                        continue
                    path = root / ".runtime/defect-runs" / iid / name
                    raw = path.read_bytes()
                    if len(raw) != f["bytes"] or hashlib.sha256(raw).hexdigest() != f["sha256"]:
                        raise ValueError(f"Evidence integrity mismatch in {split}: {iid} {name}")
                    files[name] = raw
                    write_member(archive, f"runs/{iid}/{name}", raw)
                profiles = list(service_profiles(row, files))
                stats = summary(row, split, files, revisions, profiles)
                key = {k: stats[k] for k in ("split", "scenario", "round", "role")}
                services.extend({**key, **p} for p in profiles)
                summaries.append(stats)
                record.update(
                    split=split, role=stats["role"], sourceRevision=stats["source_revision"]
                )
                metadata.append(json.dumps(record, sort_keys=True))
            write_member(archive, "metadata.jsonl", ("\n".join(metadata) + "\n").encode())
        with archive_path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        manifest[split] = dict(
            filename=archive_path.name,
            runs=count,
            bytes=archive_path.stat().st_size,
            sha256=digest,
            url=None,
        )
        print(split, count, archive_path.stat().st_size, flush=True)
    for name, table in (("runs", summaries), ("services", services)):
        with (out / f"{name}.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(table[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(table)
    index = {
        "summarySha256": hashlib.sha256((out / "runs.csv").read_bytes()).hexdigest(),
        "servicesSha256": hashlib.sha256((out / "services.csv").read_bytes()).hexdigest(),
        "splits": manifest,
    }
    (out / "manifest.json").write_text(json.dumps(index, indent=2) + "\n")
    print("Prepared private candidates. Review before publication.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1] / "atrium")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.root, args.out)
