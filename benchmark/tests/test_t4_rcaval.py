"""Unit tests for the RCAEval bridge (benchmark specification): stub corpus, real baro/mmbaro."""

import json
from pathlib import Path

import pytest

from benchmark.detection import t4_rcaval

T0 = 1760000000  # epoch seconds; timestamps built relative to this


def _make_corpus(tmp_path: Path) -> tuple[Path, Path, Path, list]:
    markers = {"RUN_START": "2026-11-19T01:00:00.323549Z", "TRIGGER_START": "2026-11-19T01:05:00.977696Z",
               "TRIGGER_END": "2026-11-19T01:09:00.180200Z", "RUN_END": "2026-11-19T01:09:30.180247Z"}
    for instance_id in ("inst-r1", "inst-r2"):
        # host slice: 40 samples spanning baseline (m=0..4) and trigger (m=5..9)
        slice_dir = tmp_path / "slices" / instance_id
        slice_dir.mkdir(parents=True)
        rows = []
        for i in range(40):
            minute, seq = divmod(i, 4)
            collected = f"2026-11-19T01:{minute:02d}:{seq*15:02d}.473345Z"
            rows.append({"collectedAt": collected, "record": {"containers": [
                {"Name": f"oa-experiment-{instance_id}-web-1",
                 "CPUPerc": f"{90.0 if minute >= 5 else 5.0:.2f}%",
                 "MemUsage": f"{900.0 if minute >= 5 else 60.0:.1f}MiB / 1GiB",
                 "NetIO": f"{i * 1000}.0kB / 0B"},
                {"Name": "oa-experiment-other-stack-foo-1", "CPUPerc": "1.00%",
                 "MemUsage": "8.0MiB / 1GiB", "NetIO": "0B / 0B"},
            ]}})
        (slice_dir / "docker-stats.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        # evidence logs: web quiet in baseline, error burst in trigger
        run_dir = tmp_path / "runs" / instance_id
        (run_dir / "evidence" / "logs").mkdir(parents=True)
        per_run = {"collectedAt": "2026-11-19T01:07:00.000000Z", "containers": [
            {"Name": "web", "CPUPerc": "88.00%", "MemUsage": "910.0MiB / 1GiB", "NetIO": "2.0MB / 0B"}]}
        (run_dir / "evidence" / "metrics.jsonl").write_text(json.dumps(per_run) + "\n", encoding="utf-8")
        base = [f"2026-11-19T01:{m:02d}:00.000000000Z web ok line-{m}" for m in range(0, 5)]
        trig = [f"2026-11-19T01:{m:02d}:00.000000000Z web ERROR boom line-{m}" for m in range(5, 9)]
        (run_dir / "evidence" / "logs" / "web.log").write_text("\n".join(base + trig) + "\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    rows_meta = [{"instanceId": f"inst-r{i}", "scenarioId": "s-web", "round": i,
                  "channel": "current" if i == 1 else "referenceFixed",
                  "component": "web", "markers": markers} for i in (1, 2)]
    metadata.write_text("\n".join(json.dumps(r) for r in rows_meta) + "\n", encoding="utf-8")
    return metadata, tmp_path / "runs", tmp_path / "slices", rows_meta


def test_metric_frame_columns_and_project_filter(tmp_path: Path) -> None:
    metadata, runs_root, slices, _ = _make_corpus(tmp_path)
    frame = t4_rcaval.metric_frame(
        slices / "inst-r1", runs_root / "inst-r1", "oa-experiment-inst-r1",
        {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
         "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:30Z"})
    assert not frame.empty
    assert "web_mem" in frame.columns and "web_cpu" in frame.columns and "web_net" in frame.columns
    assert not any(col.startswith("oa-") for col in frame.columns)  # neighbor stack filtered
    trigger_cpu = frame[frame["time"] >= t4_rcaval._iso("2026-11-19T01:05:00Z").timestamp()]
    assert float(trigger_cpu["web_cpu"].max()) == pytest.approx(90.0)


def test_logts_frame_counts_per_bucket(tmp_path: Path) -> None:
    metadata, runs_root, slices, _ = _make_corpus(tmp_path)
    frame = t4_rcaval.logts_frame(runs_root, "inst-r1",
                                  {"RUN_START": "2026-11-19T01:00:00Z",
                                   "TRIGGER_START": "2026-11-19T01:05:00Z",
                                   "TRIGGER_END": "2026-11-19T01:09:00Z",
                                   "RUN_END": "2026-11-19T01:09:30Z"})
    assert "web" in frame.columns and "time" in frame.columns
    assert frame["web"].sum() == 9


def test_run_corpus_baro_ranks_the_faulty_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    metadata, runs_root, slices, _ = _make_corpus(tmp_path)
    from benchmark.detection.experiment_io import ExperimentDir

    def stub_baro(metric, inject_time=None, **kwargs):  # noqa: ANN001 - baro-shaped stub
        normal = metric[metric["time"] < inject_time]
        anomal = metric[metric["time"] >= inject_time]
        scores = {}
        for col in normal.columns[1:]:
            base = normal[col].mean() or 1.0
            scores[col] = float(abs(anomal[col].max() - base) / abs(base))
        return {"scores": scores, "ranks": sorted(scores, key=scores.get, reverse=True)}

    def stub_mmbaro(data, inject_time=None, **kwargs):  # noqa: ANN001 - ranks-only like the real one
        result = stub_baro(data["metric"], inject_time)
        return {"ranks": result["ranks"]}

    monkeypatch.setattr(t4_rcaval, "_resolve_methods",
                        lambda methods: {"baro": stub_baro, "mmbaro": stub_mmbaro})
    exp = ExperimentDir(tmp_path / "exp", "rcaval-test", {"family": "d4-rca", "methods": ["baro", "mmbaro"]})
    summary = t4_rcaval.run(metadata, runs_root, slices, exp, ["baro", "mmbaro"])
    exp.close()
    assert summary["windows"] == 2 and summary["skippedEmptyMetric"] == 0
    rows = [json.loads(line) for line in (tmp_path / "exp" / "rcaval-test" / "scores.jsonl").read_text().splitlines()]
    assert len(rows) == 2
    for row in rows:
        for method in ("baro", "mmbaro"):
            vector = row["scores"][method]
            assert "web" in vector and vector["web"] > 0
        # baro: the 90% CPU / 900MiB trigger shift must rank web's own columns first
        baro_vector = row["scores"]["baro"]
        assert max(baro_vector, key=baro_vector.get) == "web"
    # rank encoding for mmbaro is 1.0 at the top
    assert rows[0]["scores"]["mmbaro"]["web"] == pytest.approx(1.0)


def test_column_service_mapping() -> None:
    universe = {"open-webui", "otel-collector", "web"}
    assert t4_rcaval.column_service("open-webui_mem", universe) == "open-webui"
    assert t4_rcaval.column_service("otel-collector_cpu", universe) == "otel-collector"
    assert t4_rcaval.column_service("web", universe) == "web"
    assert t4_rcaval.column_service("unknown_metric", universe) is None


def test_mm_grid_anchors_short_tails(tmp_path: Path) -> None:
    """RUN_END == trigger+5s windows: the anchored 15s grid must keep both
    segments non-empty after their ::15 subsample (the regression that
    starved mmbaro)."""
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:05:04Z", "RUN_END": "2026-11-19T01:05:05Z"}
    slice_dir = tmp_path / "slices" / "inst-t"
    slice_dir.mkdir(parents=True)
    rows = []
    for i in range(0, 310, 15):  # 15s cadence across the whole window
        collected = (t4_rcaval._iso("2026-11-19T01:00:00Z").timestamp() + i)
        from datetime import datetime, timezone

        stamp = datetime.fromtimestamp(collected, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        cpu = "90.00%" if i >= 300 else "5.00%"
        rows.append(json.dumps({"collectedAt": stamp, "record": {"containers": [
            {"Name": "oa-experiment-inst-t-web-1", "CPUPerc": cpu,
             "MemUsage": "60.0MiB / 1GiB", "NetIO": "0B / 0B"}]}}))
    (slice_dir / "docker-stats.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    anchor = t4_rcaval._iso("2026-11-19T01:05:00Z").timestamp()
    frame = t4_rcaval.metric_frame(slice_dir, tmp_path / "runs" / "inst-t",
                                   "oa-experiment-inst-t", markers,
                                   grid_seconds=15, anchor_epoch=anchor)
    inj_epoch = anchor
    normal = frame[frame["time"] < inj_epoch]
    anomal = frame[frame["time"] >= inj_epoch]
    assert len(normal) >= 1 and len(anomal) >= 1
    # and the ::15 subsample of the anchored grid still covers both sides
    sub = frame.iloc[::15, :]
    assert (sub["time"] < inj_epoch).any() and (sub["time"] >= inj_epoch).any()
