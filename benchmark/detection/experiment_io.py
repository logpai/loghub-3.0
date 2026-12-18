"""Experiment artifact IO (benchmark specification).

Append-only experiment directories under `.runtime/experiments/<exp-id>/`
holding everything a derived metric could ever need:

    config.json / environment.json / timings.json / labels.json /
    scores.jsonl / features/ / models/ / metrics/ / logs/ / MANIFEST.json

Design rules (benchmark specification):

- append-only: creating an ExperimentDir over an existing path raises;
- scores.jsonl is the atom; every derived metric must be recomputable from
  scores + config + labels alone (derive_metrics.py enforces this by
  reading nothing else);
- efficiency metrics (wall-clock stages, peak RSS, model sizes) are
  mandatory at run time because they are never derivable later;
- MANIFEST.json hashes every file, written on close().
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
import hashlib
import json
import platform
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]

_TRACKED_PACKAGES = ("numpy", "scipy", "scikit-learn", "pyyaml", "networkx")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_sha256(path: Path) -> str:
    """Public hash helper for corpus pointers (benchmark specification MANIFEST corpus ref)."""
    return _sha256(path)


def _peak_rss_kib() -> int:
    try:
        import resource

        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except Exception:  # pragma: no cover - resource is POSIX-only
        return 0


class ExperimentDir:
    """Append-only experiment directory writer (benchmark specification)."""

    def __init__(self, root: Path, exp_id: str, config: dict[str, Any],
                 corpus_pointer: dict[str, Any] | None = None, allow_reopen: bool = False) -> None:
        self.path = root / exp_id
        reopening = False
        if self.path.exists():
            # crash recovery (benchmark specification resume): a directory without MANIFEST.json
            # is an interrupted run — reopenable with scores.jsonl replayed in
            # full; a closed directory (MANIFEST present) is immutable.
            if not allow_reopen or (self.path / "MANIFEST.json").exists():
                raise FileExistsError(f"experiment directory exists (append-only): {self.path}")
            reopening = True
        if not reopening:
            (self.path / "metrics").mkdir(parents=True)
            (self.path / "logs").mkdir()
        self._config = config
        self._corpus_pointer = corpus_pointer or {}
        self._timings: dict[str, Any] = {"stagesSeconds": {}, "perInstanceSeconds": {}, "methods": {}, "peakRssKibAtClose": 0}
        self._t0 = time.perf_counter()
        (self.path / "config.json").write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # fresh dirs truncate; reopened (crash-recovered) dirs append so the
        # surviving partial rows are preserved and new rows continue after them
        self._scores_handle = (self.path / "scores.jsonl").open(
            "a" if reopening else "w", encoding="utf-8")
        self._scores_count = 0

    # -- stages --------------------------------------------------------------

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        finally:
            self._timings["stagesSeconds"][name] = round(time.perf_counter() - start, 4)

    def note_stage_seconds(self, name: str, seconds: float) -> None:
        self._timings["stagesSeconds"][name] = round(seconds, 4)

    def note_instance_seconds(self, instance_id: str, seconds: float) -> None:
        self._timings["perInstanceSeconds"][instance_id] = round(seconds, 4)

    def note_method_timing(self, method: str, phase: str, seconds: float, model_bytes: int | None = None) -> None:
        entry = self._timings["methods"].setdefault(method, {})
        entry[f"{phase}Seconds"] = round(seconds, 4)
        if model_bytes is not None:
            entry["modelBytes"] = int(model_bytes)

    # -- data files ----------------------------------------------------------

    def write_score_row(self, row: dict[str, Any]) -> None:
        self._scores_handle.write(json.dumps(row, sort_keys=True) + "\n")
        # flush per row so parallel shard processes appending to one reopened
        # dir always land whole lines (each row = one small O_APPEND write,
        # atomic under Linux inode locking)
        self._scores_handle.flush()
        self._scores_count += 1

    def write_labels(self, labels: dict[str, Any]) -> None:
        (self.path / "labels.json").write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def write_features(self, vocabulary: list[str], matrix_csr_arrays: dict[str, Any], meta: dict[str, Any]) -> None:
        """Persist the feature tier: vocabulary + sparse matrix arrays (CSR:
        indptr/indices/data per matrix) + per-window durations/meta."""
        feature_dir = self.path / "features"
        feature_dir.mkdir(exist_ok=True)
        (feature_dir / "vocabulary.json").write_text(json.dumps(vocabulary, ensure_ascii=False) + "\n", encoding="utf-8")
        (feature_dir / "matrix.npz.json").write_text(json.dumps({"csr": matrix_csr_arrays, "meta": meta}, sort_keys=True) + "\n", encoding="utf-8")

    def save_model(self, method: str, blob: bytes) -> int:
        model_path = self.path / "models" / f"{method}.pkl"
        model_path.parent.mkdir(exist_ok=True)
        model_path.write_bytes(blob)
        return model_path.stat().st_size

    def write_metrics(self, full: dict[str, Any], headline_md: str) -> None:
        (self.path / "metrics" / "full.json").write_text(json.dumps(full, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (self.path / "metrics" / "headline.md").write_text(headline_md, encoding="utf-8")

    # -- close ---------------------------------------------------------------

    def close(self) -> Path:
        self._scores_handle.close()
        self._timings["totalSeconds"] = round(time.perf_counter() - self._t0, 4)
        self._timings["peakRssKibAtClose"] = _peak_rss_kib()
        (self.path / "timings.json").write_text(json.dumps(self._timings, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self._write_environment()
        self._write_manifest()
        return self.path

    def _write_environment(self) -> None:
        import importlib.metadata

        packages: dict[str, str] = {}
        for name in _TRACKED_PACKAGES:
            try:
                packages[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                packages[name] = "not-installed"
        commit = "unknown"
        try:
            commit = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
            ).stdout.strip()
        except Exception:
            pass
        environment = {
            "generatedAt": _now(),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "host": socket.gethostname(),
            "repoCommit": commit,
            "packages": packages,
        }
        (self.path / "environment.json").write_text(json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _write_manifest(self) -> None:
        files: dict[str, Any] = {}
        for path in sorted(self.path.rglob("*")):
            if path.is_file():
                stat = path.stat()
                files[str(path.relative_to(self.path))] = {"sha256": _sha256(path), "bytes": stat.st_size}
        manifest = {
            "generatedAt": _now(),
            "expId": self.path.name,
            "scoreRows": self._scores_count,
            "corpusPointer": self._corpus_pointer,
            "files": files,
        }
        (self.path / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
