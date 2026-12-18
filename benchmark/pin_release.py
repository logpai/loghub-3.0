"""Check five GitHub release assets against the reader or write a new manifest for review."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

from benchmark.package_reader import verify
from benchmark.prepare_dataset import SPLITS
from benchmark.release_data import load_runs, manifest


def pinned_manifest(archive_dir: Path, tag: str) -> dict:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Use a fixed version tag such as v3.0.0")
    index = manifest()
    url = f"https://github.com/logpai/loghub-3.0/releases/download/{tag}"
    runs = load_runs()
    entries = {}
    for split, (_, count) in SPLITS.items():
        path = archive_dir / f"loghub-3.0-{split}.zip"
        size = path.stat().st_size
        if size >= 2**31:
            raise ValueError(f"Release asset must be smaller than 2 GiB: {path.name}")
        expected = {(r["scenario"], r["round"], r["role"]) for r in runs if r["split"] == split}
        with ZipFile(path) as archive:
            records = [json.loads(line) for line in archive.read("metadata.jsonl").splitlines()]
        keys = {(r["scenarioId"], r["round"], r["role"]) for r in records if r["split"] == split}
        if len(records) != count or len(keys) != count or keys != expected:
            raise ValueError(f"Run identities disagree with runs.csv for {split}")
        with path.open("rb") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
        entries[split] = dict(
            filename=path.name, runs=count, bytes=size, sha256=sha, url=f"{url}/{path.name}"
        )
    return {**index, "splits": entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-dir", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--out", type=Path, help="write a new manifest instead of comparing pins")
    args = parser.parse_args()
    candidate = pinned_manifest(args.archive_dir, args.tag)
    if args.out is None and candidate != manifest():
        parser.error("The archives or tag do not match data/manifest.json")
    verify()
    for item in candidate["splits"].values():
        print(item["sha256"], item["filename"])
    if args.out is not None:
        with args.out.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(candidate, indent=2) + "\n")
        print(f"Wrote {args.out} for review")
    else:
        print(f"Verified all five assets for {args.tag}")


if __name__ == "__main__":
    main()
