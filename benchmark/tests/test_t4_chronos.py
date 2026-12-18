"""Unit tests for the Chronos bridge: stub pipeline, real frame plumbing."""

import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from benchmark.detection import t4_chronos
from benchmark.detection.experiment_io import ExperimentDir


def test_series_exceedance_math() -> None:
    # inside the band -> 0
    assert t4_chronos.series_exceedance(np.array([5.0]), np.array([0.0]), np.array([10.0])) == 0.0
    # above the band -> normalized exceedance
    score = t4_chronos.series_exceedance(np.array([15.0]), np.array([0.0]), np.array([10.0]))
    assert score == pytest.approx(0.5)
    # below the band
    below = t4_chronos.series_exceedance(np.array([-5.0]), np.array([0.0]), np.array([10.0]))
    assert below == pytest.approx(0.5)


def test_window_scores_ranks_the_exceeding_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:30:00Z",
               "TRIGGER_END": "2026-11-19T01:59:00Z", "RUN_END": "2026-11-19T01:59:00Z"}
    # build a frame directly: web flat in baseline, spiking in the anomal
    # segment; db constant throughout
    rows = []
    for i in range(60):  # 1-minute cadence, 60 minutes
        minute = i
        t = t4_chronos._epoch(t4_chronos._iso(f"2026-11-19T01:{minute:02d}:00Z"))
        web_mem = 900.0 if minute >= 30 else 60.0
        db_mem = 200.0
        rows.append({"time": t, "web_mem": web_mem, "web_cpu": 5.0, "web_net": 0.0,
                     "db_mem": db_mem, "db_cpu": 1.0, "db_net": 0.0})
    import pandas as pd

    frame = pd.DataFrame(rows)

    def stub_band(pipeline: Any, flavor: str, context: list[float], horizon: int):  # noqa: ANN001
        level = float(np.asarray(context).mean())
        return np.full(horizon, level * 0.9), np.full(horizon, level * 1.1)

    monkeypatch.setattr(t4_chronos, "forecast_band", stub_band)
    detection, per_service = t4_chronos.window_scores(
        frame, object(), "bolt", markers)
    assert detection == per_service["web"]  # web carries the max
    assert per_service["web"] > per_service["db"]
    assert per_service["db"] == 0.0


def test_run_writes_both_families(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:30Z"}
    for instance_id in ("inst-a", "inst-b"):
        slice_dir = tmp_path / "slices" / instance_id
        slice_dir.mkdir(parents=True)
        rows = []
        for i in range(40):
            minute, seq = divmod(i, 4)
            collected = f"2026-11-19T01:{minute:02d}:{seq * 15:02d}.000000Z"
            level = 900.0 if (minute >= 5 and instance_id == "inst-a") else 60.0
            rows.append({"collectedAt": collected, "record": {"containers": [
                {"Name": f"oa-experiment-{instance_id}-web-1", "CPUPerc": "5.00%",
                 "MemUsage": f"{level:.1f}MiB / 1GiB", "NetIO": f"{i * 100}kB / 0B"}]}})
        (slice_dir / "docker-stats.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        run_dir = tmp_path / "runs" / instance_id
        (run_dir / "evidence" / "logs").mkdir(parents=True)
        (run_dir / "evidence" / "logs" / "web.log").write_text("2026-11-19T01:06:00.000000000Z x\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    rows_meta = [{"instanceId": f"inst-{c}", "scenarioId": "s", "round": i,
                  "channel": "current" if i == 1 else "referenceFixed",
                  "component": "web", "markers": markers} for i, c in ((1, "a"), (2, "b"))]
    metadata.write_text("\n".join(json.dumps(r) for r in rows_meta) + "\n", encoding="utf-8")

    class StubPipeline:
        def predict_quantiles(self, context, prediction_length, quantiles):  # noqa: ANN001
            import torch

            level = float(np.asarray(context)[-8:].mean())
            horizon = prediction_length
            band = np.zeros((1, horizon, len(quantiles)))
            band[:, :, 0] = level * 0.9
            band[:, :, 1] = level
            band[:, :, 2] = level * 1.1
            return (torch.tensor(band),)

    import benchmark.detection.t4_chronos as mod

    captured = {}

    def fake_window_scores(frame, pipeline, flavor, markers_):  # noqa: ANN001
        captured["frame_rows"] = len(frame)
        return 0.9, {"web": 0.9}

    monkeypatch.setattr(mod, "window_scores", fake_window_scores)
    monkeypatch.setattr(mod, "load_pipeline", lambda model_id: (StubPipeline(), "bolt"))
    exp_detect = ExperimentDir(tmp_path / "exp", "chronos-test-detect",
                               {"family": "t4-detect", "methods": ["t4_chronos"]})
    exp_rca = ExperimentDir(tmp_path / "exp", "chronos-test-rca",
                            {"family": "d4-rca", "methods": ["t4_chronos"]})
    summary = mod.run(metadata, tmp_path / "runs", tmp_path / "slices",
                      exp_detect, exp_rca, StubPipeline(), "bolt")
    exp_detect.close()
    exp_rca.close()
    assert summary["windows"] == 2 and summary["skipped"] == 0
    assert captured["frame_rows"] >= 12
    detect_scores = [json.loads(line) for line in
                     (tmp_path / "exp" / "chronos-test-detect" / "scores.jsonl").read_text().splitlines()]
    assert detect_scores[0]["scores"]["t4_chronos"] == pytest.approx(0.9)
    rca_scores = [json.loads(line) for line in
                  (tmp_path / "exp" / "chronos-test-rca" / "scores.jsonl").read_text().splitlines()]
    assert rca_scores[0]["scores"]["t4_chronos"] == {"web": 0.9}
