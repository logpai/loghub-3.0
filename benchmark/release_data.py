"""Standard-library access to the public run table and recorded telemetry."""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
from http.client import IncompleteRead
import sys
import time
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from zipfile import ZipFile

DATA = Path(__file__).resolve().parents[1] / "data"


def manifest() -> dict:
    return json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))


def load_runs(split: str | None = None) -> list[dict]:
    """Read the small, bundled run summaries. No network, extraction or dependencies."""
    return _read_table("runs.csv", "summarySha256", split)


def load_services(split: str | None = None) -> list[dict]:
    """Return one numeric log and resource profile per run and service."""
    return _read_table("services.csv", "servicesSha256", split)


def iter_templates(split: str | None = None, *, scenario: str | None = None):
    """Stream opaque template counts without loading the expanded CSV into memory."""
    index = manifest()
    if split is not None and split not in index["splits"]:
        raise ValueError(f"Unknown split: {split}")
    path = DATA / "templates.csv.gz"
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != index["templatesSha256"]:
            raise ValueError("Template checksum mismatch. Restore data/ from the same release.")
    with gzip.open(path, "rt", newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            if split is not None and row["split"] != split:
                continue
            if scenario is not None and row["scenario"] != scenario:
                continue
            for key in ("round", "before", "trigger", "after", "untimed"):
                row[key] = int(row[key])
            yield row


def _read_table(filename, digest_key, split):
    index = manifest()
    if split is not None and split not in index["splits"]:
        raise ValueError(f"Unknown split: {split}")
    data = (DATA / filename).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != index[digest_key]:
        raise ValueError(f"{filename} checksum mismatch. Restore data/ from the same release.")
    rows = []
    for row in csv.DictReader(io.StringIO(data.decode("utf-8"))):
        if split is not None and row["split"] != split:
            continue
        for key in (
            "round",
            "log_lines",
            "trigger_log_lines",
            "metric_samples",
            "packets",
            "captured_bytes",
            "agent_spans",
        ):
            if key in row:
                row[key] = int(row[key]) if row[key] else None
        for key in ("duration_s", "memory_range_mib", "memory_peak_mib", "cpu_peak_pct"):
            if key in row:
                row[key] = float(row[key]) if row[key] else None
        rows.append(row)
    return rows


def cache_root(cache_dir=None):
    return Path(cache_dir or os.environ.get("LOGHUB_DATA_DIR") or Path.home() / ".cache/loghub-3.0")


def _target(split, entry, cache_dir):
    return cache_root(cache_dir) / f"{split}-{entry['sha256'][:16]}-v2"


def _source(split, entry, archive_dir, cache_dir):
    # An explicit source must match the requested dataset, even if a cache exists.
    supplied = archive_dir or os.environ.get("LOGHUB_ARCHIVE_DIR")
    if supplied:
        return Path(supplied) / entry["filename"]
    if (_target(split, entry, cache_dir) / "inventory.json").is_file():
        return None
    bundled = DATA / "archives" / entry["filename"]
    return bundled if bundled.is_file() or not entry.get("url") else None


def all_sources(archive_dir=None, cache_dir=None):
    from benchmark.prepare_dataset import SPLITS

    entries = manifest()["splits"]
    if {k: x["runs"] for k, x in entries.items()} != {k: n for k, (_, n) in SPLITS.items()}:
        raise ValueError("Incomplete dataset manifest")
    paths = {s: _source(s, entry, archive_dir, cache_dir) for s, entry in entries.items()}
    missing = [p.name for p in paths.values() if p is not None and not p.is_file()]
    if missing:
        raise ValueError(
            "Missing telemetry: "
            + ", ".join(missing)
            + ". Use the complete offline package or --archive-dir DIR with all five ZIPs. "
            "The run tables alone cannot supply the original telemetry."
        )
    return paths


def _validate_cache(target):
    inventory = json.loads((target / "inventory.json").read_text(encoding="utf-8"))
    if "metadata.jsonl" not in inventory:
        raise ValueError(f"Missing metadata in cache inventory: {target}")
    for name, digest in inventory.items():
        path = target / name
        if not path.is_file() or not path.resolve().is_relative_to(target.resolve()):
            raise ValueError(f"Incomplete cache at {target}. Select a fresh --cache-dir.")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Corrupt cached file {name}. Select a fresh --cache-dir.")
    return target


def _transfer(entry, path):
    """Resume only when the server confirms the exact requested byte range."""
    url, total = entry["url"], entry["bytes"]
    if not url.startswith("https://"):
        raise ValueError("Expected an HTTPS release URL")
    offset = path.stat().st_size if path.exists() else 0
    if offset == total:
        return
    if offset > total:
        path.unlink()
        offset = 0
    headers = {"Accept-Encoding": "identity", "User-Agent": "Loghub-3.0"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    with urlopen(Request(url, headers=headers), timeout=90) as src:
        if not src.geturl().startswith("https://"):
            raise ValueError("Insecure download redirect")
        if src.status == 206:
            expected = f"bytes {offset}-{total - 1}/{total}"
            if src.headers.get("Content-Range") != expected:
                raise ValueError(f"Unexpected byte range for {entry['filename']}")
        elif src.status == 200:
            # Some mirrors ignore Range. Never append a full response to a partial ZIP.
            offset = 0
        else:
            raise ValueError(f"Unexpected download response {src.status}")
        print(
            f"Downloading {entry['filename']} ({total / 1e6:.1f} MB), starting at "
            f"{offset / total:.0%}",
            file=sys.stderr,
            flush=True,
        )
        progress = offset * 10 // total
        with path.open("ab" if offset else "wb") as dst:
            while chunk := src.read(1024 * 1024):
                if offset + len(chunk) > total:
                    raise ValueError(f"Release asset exceeds pinned size: {entry['filename']}")
                dst.write(chunk)
                offset += len(chunk)
                if offset * 10 // total > progress:
                    progress = offset * 10 // total
                    print(
                        f"  {entry['filename']} {offset / total:.0%}", file=sys.stderr, flush=True
                    )
    if offset != total:
        raise IncompleteRead(b"", total - offset)


def _download(entry, base):
    """Keep interrupted bytes across invocations, keyed by the pinned content hash."""
    path = base / (entry["sha256"] + ".part")
    for attempt in range(3):
        try:
            _transfer(entry, path)
            return path
        except HTTPError as exc:
            if exc.code == 404:
                raise ValueError(
                    f"Release asset not available: {entry['url']}. "
                    "Check that the dataset release is public or use --archive-dir DIR."
                ) from exc
            if exc.code == 416 and path.exists():
                path.unlink()
            elif exc.code not in (408, 429, 500, 502, 503, 504):
                raise
        except (IncompleteRead, ConnectionError, TimeoutError, URLError):
            pass
        if attempt < 2:
            time.sleep(2**attempt)
    raise OSError(f"Interrupted download of {entry['filename']}. Rerun to resume.")


def unpack(
    split: str, *, archive: str | Path | None = None, cache_dir: str | Path | None = None
) -> Path:
    """Install only the selected pinned ZIP. A complete installation works offline."""
    entry = manifest()["splits"].get(split)
    if entry is None:
        raise ValueError(f"Unknown split: {split}")
    base = cache_root(cache_dir)
    target = _target(split, entry, cache_dir)
    if archive is None:
        archive = _source(split, entry, None, cache_dir)
    if archive is None and (target / "inventory.json").is_file():
        return _validate_cache(target)
    url = entry.get("url")
    if not url and (archive is None or not Path(archive).is_file()):
        raise ValueError(
            f"No public URL for {split} yet. Supply {entry['filename']} in data/archives/."
        )
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=base) as temp:
        path = _download(entry, base) if archive is None else Path(archive)
        with path.open("rb") as stream:
            valid = (
                path.stat().st_size == entry["bytes"]
                and hashlib.file_digest(stream, "sha256").hexdigest() == entry["sha256"]
            )
        if not valid:
            if archive is None:
                path.unlink(missing_ok=True)
            raise ValueError(f"Size or SHA-256 mismatch. Expected {entry['filename']} for {split}.")
        with path.open("rb") as stream:
            if (target / "inventory.json").is_file():
                return _validate_cache(target)
            staged = Path(temp) / "dataset"
            with ZipFile(stream) as bundle:
                for name in bundle.namelist():
                    if (name != "metadata.jsonl" and not name.startswith("runs/")) or (
                        "\\" in name
                        or ":" in name
                        or any(p in ("", ".", "..") for p in name.split("/"))
                    ):
                        raise ValueError("Unexpected archive member")
                inventory = {}
                for name in bundle.namelist():
                    if name in inventory:
                        raise ValueError(f"Duplicate ZIP member: {name}")
                    digest = hashlib.sha256()
                    dest = staged / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.open(name) as src, dest.open("xb") as dst:
                        while chunk := src.read(1024 * 1024):
                            digest.update(chunk)
                            dst.write(chunk)
                    inventory[name] = digest.hexdigest()
                (staged / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
        with (staged / "metadata.jsonl").open(encoding="utf-8") as metadata:
            rows = [json.loads(line) for line in metadata]
        if len(rows) != entry["runs"] or any(row["split"] != split for row in rows):
            raise ValueError("Unexpected split or number of runs")
        staged.rename(target)
        if archive is None:
            path.unlink(missing_ok=True)
    return target
