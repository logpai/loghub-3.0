"""Build one complete offline kit from five verified telemetry archives. Treat it as private."""

import argparse
import hashlib
from tempfile import TemporaryDirectory
from collections import Counter
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from benchmark.release_data import DATA, iter_templates, load_runs, load_services, manifest

READER_FILES = (
    "LICENSE",
    "LICENSE-CODE",
    "NOTICE",
    "evaluate.py",
    "quickstart.py",
    "benchmark/__init__.py",
    "benchmark/dataset_loader.py",
    "benchmark/detection/__init__.py",
    "benchmark/detection/breakdown.py",
    "benchmark/detection/derive_metrics.py",
    "benchmark/evaluation.py",
    "benchmark/release_data.py",
    "benchmark/prepare_dataset.py",
    "data/README.md",
    "data/runs.csv",
    "data/services.csv",
    "data/templates.csv.gz",
    "data/manifest.json",
)


def verify():
    runs = load_runs()
    services = load_services()
    keys = ("split", "scenario", "round", "role", "service")

    def run(row):
        return tuple(row[k] for k in keys[:4])

    def profile(row):
        return (*run(row), row["service"])

    expected = {run(r): r["log_lines"] for r in runs}
    if len(expected) != len(runs) or Counter(r["split"] for r in runs) != {
        k: v["runs"] for k, v in manifest()["splits"].items()
    }:
        raise ValueError("Unexpected run counts or duplicate run")
    totals = Counter()
    lines = Counter()
    triggers = Counter()
    for row in services:
        totals[run(row)] += row["log_lines"]
        lines[profile(row)] += row["log_lines"]
        triggers[profile(row)] += row["trigger_log_lines"]
    if totals != expected or len(lines) != len(services):
        raise ValueError("Run and service summaries disagree")
    for row in iter_templates():
        tag = profile(row)
        if tag not in lines:
            raise ValueError("Unknown service in template table")
        lines[tag] -= row["before"] + row["trigger"] + row["after"] + row["untimed"]
        triggers[tag] -= row["trigger"]
    if any(lines.values()) or any(triggers.values()):
        raise ValueError("Template and service counts disagree")
    print(f"Verified {len(runs)} runs, {len(services)} profiles, {sum(totals.values())} log lines")


def build(path, archive_dir):
    from benchmark.prepare_dataset import SPLITS

    entries = manifest()["splits"]
    if {k: v["runs"] for k, v in entries.items()} != {k: v[1] for k, v in SPLITS.items()}:
        raise ValueError("A complete five-split manifest is required")
    if path.exists():
        raise FileExistsError(path)
    for entry in entries.values():
        src = archive_dir / entry["filename"]
        with src.open("rb") as stream:
            if (
                src.stat().st_size != entry["bytes"]
                or hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]
            ):
                raise ValueError(f"Size or SHA-256 mismatch: {src}")
    verify()
    prefix = "loghub-3.0/"
    with TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "complete.zip"
        with ZipFile(staged, "x", compression=ZIP_DEFLATED) as archive:
            for name in READER_FILES:
                archive.write(DATA.parent / name, prefix + name)
            for entry in entries.values():
                name = entry["filename"]
                archive.write(
                    archive_dir / name, prefix + "data/archives/" + name, compress_type=ZIP_STORED
                )
            archive.writestr(
                prefix + "README.md",
                """# Loghub-3.0 offline dataset

Extract this entire archive. In the extracted loghub-3.0 directory run
`python3 quickstart.py` with Python 3.11 or newer. No network, Docker, model or
package installation is needed. All five telemetry archives are included.
The script checks and reads all 698 runs, then writes analysis.csv and pairs.csv.
Edit score() in evaluate.py and run `python3 evaluate.py` to score all 698
recordings using their log messages. Results are grouped by condition.
See [the data guide](data/README.md) to read logs, metrics, captures and traces.

Keep the attached dataset license with any copy you share.
""",
            )
        staged.chmod(0o600)
        staged.rename(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--archive-dir", type=Path, required=True)
    args = parser.parse_args()
    build(args.output, args.archive_dir)
