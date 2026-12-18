"""Aggregate service logs from private split archives into opaque template counts."""

import argparse
from collections import defaultdict
import csv
from datetime import datetime
from functools import lru_cache
import gzip
import hashlib
import json
from pathlib import Path
import secrets
from zipfile import ZipFile

from benchmark.detection.d1_template_diff import TIMESTAMP_RE, builtin_template


def prepare(out: Path):
    manifest = out / "manifest.json"
    index = json.loads(manifest.read_text())
    # Keep the key in memory only. IDs are consistent across splits within this release.
    key = secrets.token_bytes(32)

    @lru_cache(maxsize=16384)
    def template_id(body):
        template = builtin_template(body).encode()
        return hashlib.blake2b(template, key=key, digest_size=12).hexdigest()

    target = out / "templates.csv.gz"
    with gzip.open(target, "xt", compresslevel=5, newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(
            (
                "split",
                "scenario",
                "round",
                "role",
                "service",
                "template_id",
                "before",
                "trigger",
                "after",
                "untimed",
            )
        )
        for split, entry in index["splits"].items():
            with ZipFile(out / entry["filename"]) as archive:
                by_run = defaultdict(list)
                for path in archive.namelist():
                    if "/evidence/logs/" in path:
                        by_run[path.split("/")[1]].append(path)
                for line in archive.read("metadata.jsonl").splitlines():
                    row = json.loads(line)
                    start, end = (
                        datetime.fromisoformat(row["markers"][k])
                        for k in ("TRIGGER_START", "TRIGGER_END")
                    )
                    for path in sorted(by_run[row["instanceId"]]):
                        counts = defaultdict(lambda: [0, 0, 0, 0])
                        with archive.open(path) as src:
                            for raw in src:
                                text = raw.decode("utf-8", errors="replace")
                                match = TIMESTAMP_RE.match(text)
                                phase = 3
                                if match:
                                    try:
                                        stamp = datetime.fromisoformat(match[1])
                                        phase = 0 if stamp < start else 1 if stamp <= end else 2
                                    except (ValueError, TypeError):
                                        pass
                                    text = text[match.end() :]
                                counts[template_id(text.strip())][phase] += 1
                        for tid, values in sorted(counts.items()):
                            writer.writerow(
                                (
                                    split,
                                    row["scenarioId"],
                                    row["round"],
                                    row["role"],
                                    Path(path).stem,
                                    tid,
                                    *values,
                                )
                            )
            print("Templates complete:", split, flush=True)
    index["templatesSha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(index, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    prepare(parser.parse_args().out)
