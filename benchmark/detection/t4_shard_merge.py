"""Merge sharded T4 experiment directories into canonical benchmark specification dirs.

The GoS corpus run executed as case-level shards, each writing its own
benchmark specification pair (``<stem><K>-detect`` / ``<stem><K>-rca``) under the run's
out-root (t4_gos chdirs into out-root, so its relative ``--exp-root``
resolved inside it, not under the repo). This tool folds the shard pair
back into canonical ``<exp-id>-detect`` / ``<exp-id>-rca`` directories
under the repo's experiment root so the standard derive_metrics flow
applies unchanged.

Merge rules (benchmark specification + datasetctl-pack precedent):

- scores.jsonl rows are concatenated; on a duplicate instanceId the row
  from the highest-numbered shard wins (duplicates arise when an
  interrupted shard wave with the pre-fix pairing predicate was
  re-sharded; the policy matches datasetctl pack's last-line-wins);
- labels.json is the union over shards (shards partition the corpus;
  same last-wins tiebreak);
- config.json keeps the shard config verbatim and adds ``shards`` /
  ``shardRowCounts`` / ``mergeNote`` (family/method/tier stay intact so
  derive_metrics dispatches unchanged);
- timings.json unions per-instance seconds via the standard writer; the
  shard-local stage timings are carried in config, not summed;
- trajectory logs stay in the shard dirs (raw evidence is not copied);
  the merged MANIFEST covers scores/labels/config/timings only, which is
  exactly the derive contract (scores + config + labels).

Runs on the lab host:

    python3 /root/t4_shard_merge.py \
        --shard-root /root/gos-full/.runtime/experiments \
        --stem t4-gos-sh --exp-id t4-gos
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

# locate the repo from CWD first (this tool is often scp'd OUTSIDE the repo,
# e.g. /root/t4_shard_merge.py on the lab, and run with cwd=repo root); the
# __file__ fallback covers the in-repo checkout case
_ROOT = Path.cwd()
if not (_ROOT / "benchmark" / "detection" / "experiment_io.py").exists():
    _ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))  # noqa: E402 - script-style entry point
ROOT = _ROOT

from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402

FAMILIES = ("detect", "rca")


def _read_json(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _shard_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rows.append(json.loads(line))
    return rows


def merge_family(shard_root: Path, stem: str, family: str,
                 exp_root: Path, exp_id: str) -> dict[str, Any]:
    """Fold all ``<stem><K>-<family>`` shard dirs into ``<exp-id>-<family>``."""
    pattern = re.compile(rf"^{re.escape(stem)}(\d+)-{re.escape(family)}$")
    shards = sorted(
        ((int(m.group(1)), d) for d in shard_root.iterdir()
         if d.is_dir() and (m := pattern.match(d.name))),
        key=lambda item: item[0])
    if not shards:
        raise SystemExit(f"no shard dirs matching {stem}*-{family} under {shard_root}")

    # last shard wins on duplicate instanceId (deterministic: shard order)
    rows_by_id: dict[str, dict[str, Any]] = {}
    row_order: list[str] = []
    labels: dict[str, Any] = {}
    per_shard_counts: dict[str, int] = {}
    for _, shard in shards:
        score_rows = _shard_rows(shard / "scores.jsonl")
        per_shard_counts[shard.name] = len(score_rows)
        for row in score_rows:
            instance_id = str(row["instanceId"])
            if instance_id not in rows_by_id:
                row_order.append(instance_id)
            rows_by_id[instance_id] = row
        shard_labels = _read_json(shard / "labels.json")
        labels.update(shard_labels)

    first_config = _read_json(shards[0][1] / "config.json")
    first_manifest = _read_json(shards[0][1] / "MANIFEST.json")
    config = dict(first_config)
    config["shards"] = [shard.name for _, shard in shards]
    config["shardRowCounts"] = per_shard_counts
    config["mergeNote"] = (
        "merged from per-shard benchmark specification dirs by t4_shard_merge.py; "
        f"{len(rows_by_id)} unique instanceIds over "
        f"{sum(per_shard_counts.values())} shard rows "
        "(last shard wins on duplicate instanceId); trajectory logs "
        "remain in the shard directories")

    merged = ExperimentDir(exp_root, f"{exp_id}-{family}", config,
                           first_manifest.get("corpusPointer"), allow_reopen=False)
    merged.write_labels(labels)
    for instance_id in row_order:
        merged.write_score_row(rows_by_id[instance_id])
    shard_timings: dict[str, Any] = {}
    for _, shard in shards:
        timing_file = shard / "timings.json"
        if timing_file.exists():
            shard_timings[shard.name] = _read_json(timing_file).get(
                "perInstanceSeconds", {})
    for instance_id, seconds in sorted(
            (kv for timing in shard_timings.values() for kv in timing.items())):
        merged.note_instance_seconds(instance_id, seconds)
    merged.note_stage_seconds("shardMerge", 0.0)
    merged.close()
    return {"merged": str(merged.path), "family": family,
            "shards": len(shards), "uniqueRows": len(rows_by_id),
            "shardRowsTotal": sum(per_shard_counts.values())}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_shard_merge")
    parser.add_argument("--shard-root", required=True,
                        help="directory holding the per-shard experiment dirs")
    parser.add_argument("--stem", required=True,
                        help="shard name stem, e.g. t4-gos-sh")
    parser.add_argument("--exp-id", required=True,
                        help="canonical exp id, e.g. t4-gos")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--families", default=",".join(FAMILIES))
    args = parser.parse_args(argv)
    shard_root = Path(args.shard_root)
    exp_root = Path(args.exp_root)
    for family in [f.strip() for f in args.families.split(",") if f.strip()]:
        print(json.dumps(
            merge_family(shard_root, args.stem, family, exp_root, args.exp_id),
            sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
