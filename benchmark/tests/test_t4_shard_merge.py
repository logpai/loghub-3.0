"""Unit tests for the T4 shard merge tool (benchmark specification merge rules)."""
from __future__ import annotations

from pathlib import Path

from benchmark.detection.experiment_io import ExperimentDir
from benchmark.detection.t4_shard_merge import merge_family

CONFIG = {"family": "t4-detect", "method": "gos", "methods": ["gos"], "tier": "T4"}


def _make_shard(root: Path, name: str, rows: list[dict], label_ids: list[str]) -> None:
    exp = ExperimentDir(root, name, dict(CONFIG), {"runsRoot": "/tmp/runs"})
    exp.write_labels({rid: {"scenarioId": f"s-{rid}"} for rid in label_ids})
    for row in rows:
        exp.write_score_row(row)
    exp.note_instance_seconds(rows[0]["instanceId"], 1.5)
    exp.close()


def _row(instance_id: str, score: float) -> dict:
    return {"instanceId": instance_id, "scores": {"gos": score}}


def test_merge_dedupes_last_shard_wins_and_unions_labels(tmp_path: Path) -> None:
    shard_root = tmp_path / "shards"
    exp_root = tmp_path / "experiments"
    _make_shard(shard_root, "t4-gos-sh1-detect", [_row("w1", 0.1), _row("w2", 0.2)], ["w1", "w2"])
    _make_shard(shard_root, "t4-gos-sh2-detect", [_row("w2", 0.9), _row("w3", 0.3)], ["w3"])

    summary = merge_family(shard_root, "t4-gos-sh", "detect", exp_root, "t4-gos")

    assert summary == {"merged": str(exp_root / "t4-gos-detect"), "family": "detect",
                       "shards": 2, "uniqueRows": 3, "shardRowsTotal": 4}
    merged_rows = [json_row for json_row in
                   (exp_root / "t4-gos-detect" / "scores.jsonl").read_text().splitlines() if json_row]
    assert len(merged_rows) == 3
    # duplicate instanceId across shards: the higher-numbered shard wins
    assert '"gos": 0.9' in merged_rows[1]
    labels = (exp_root / "t4-gos-detect" / "labels.json")
    assert '"w1"' in labels.read_text() and '"w3"' in labels.read_text()
    assert (exp_root / "t4-gos-detect" / "MANIFEST.json").exists()
    config = (exp_root / "t4-gos-detect" / "config.json").read_text()
    assert "shardRowCounts" in config and "mergeNote" in config


def test_merge_requires_shards(tmp_path: Path) -> None:
    shard_root = tmp_path / "empty"
    shard_root.mkdir()
    try:
        merge_family(shard_root, "t4-gos-sh", "detect", tmp_path / "exp", "t4-gos")
    except SystemExit as exc:
        assert "no shard dirs" in str(exc)
    else:
        raise AssertionError("expected SystemExit for missing shards")
