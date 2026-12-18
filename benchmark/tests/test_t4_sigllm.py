"""Unit tests for the SigLLM bridge: stubbed framework, real plumbing."""

import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from benchmark.detection import t4_sigllm
from benchmark.detection.experiment_io import ExperimentDir


def test_apply_shims_sets_env_and_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = {"key": "k", "base_url": "https://llm.example/v1", "model": "deepseek-test-001"}
    monkeypatch.setenv("OA_LLM_MODEL", cfg["model"])
    t4_sigllm.apply_shims(cfg)
    import os

    assert os.environ["OPENAI_API_KEY"] == "k"
    assert os.environ["OPENAI_BASE_URL"] == cfg["base_url"]


def test_window_scores_feeds_whole_run_and_counts_trigger_overlap(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:00Z"}
    rows = []
    for i in range(60):
        t = t4_sigllm._iso("2026-11-19T01:00:00Z").timestamp() + i * 10
        web_mem = 900.0 if i >= 30 else 60.0
        rows.append({"time": t, "web_mem": web_mem, "web_cpu": 5.0,
                     "db_mem": 200.0, "db_cpu": 1.0})
    frame = pd.DataFrame(rows)
    calls = {"n": 0}
    pre_trigger = t4_sigllm._iso("2026-11-19T01:02:00Z").timestamp()
    in_trigger = t4_sigllm._iso("2026-11-19T01:06:00Z").timestamp()

    def fake_run(series: Any, pipeline_json: str, cfg: dict[str, str], interval: int) -> Any:
        calls["n"] += 1
        assert list(series.columns) == ["timestamp", "value"]
        # whole-run series (not the trigger-only slice)
        assert float(series["timestamp"].iloc[0]) <= pre_trigger
        value = float(series["value"].max())
        anomalous = value > 500.0  # the spiking series
        if not anomalous:
            return pd.DataFrame(columns=["start", "end", "score"])
        # a higher-scored pre-trigger event must be ignored; the in-trigger
        # event wins
        return pd.DataFrame([
            {"start": pre_trigger, "end": pre_trigger, "score": 0.9},
            {"start": in_trigger, "end": in_trigger, "score": 0.8},
        ])

    monkeypatch.setattr(t4_sigllm, "run_sigllm_series", fake_run)
    scores = t4_sigllm.window_service_scores(frame, markers, "pipeline.json",
                                             {"model": "m", "key": "k", "base_url": "u"},
                                             ["mem"], 10, None)
    assert calls["n"] == 2  # one per service (mem only)
    assert scores["web"] == pytest.approx(0.8)
    assert scores["db"] == 0.0


def test_run_writes_both_families(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:30Z"}
    for instance_id in ("inst-a", "inst-b"):
        run_dir = tmp_path / "runs" / instance_id
        (run_dir / "evidence" / "logs").mkdir(parents=True)
        (run_dir / "evidence" / "logs" / "web.log").write_text("2026-11-19T01:06:00.000000000Z x\n",
                                                               encoding="utf-8")
        per_run_lines = []
        for i in range(6):
            per_run_lines.append(json.dumps({
                "collectedAt": f"2026-11-19T01:06:{i * 10:02d}.000000Z", "containers": [
                    {"Name": "web", "CPUPerc": "5.00%", "MemUsage": "60.0MiB / 1GiB", "NetIO": "0B / 0B"}]}))
        (run_dir / "evidence" / "metrics.jsonl").write_text("\n".join(per_run_lines) + "\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    rows_meta = [{"instanceId": f"inst-{c}", "scenarioId": "s", "round": i,
                  "channel": "current" if i == 1 else "referenceFixed",
                  "component": "web", "markers": markers} for i, c in ((1, "a"), (2, "b"))]
    metadata.write_text("\n".join(json.dumps(r) for r in rows_meta) + "\n", encoding="utf-8")
    monkeypatch.setattr(t4_sigllm, "resolve_pipeline_json", lambda model: "pipeline.json")
    monkeypatch.setattr(t4_sigllm, "window_service_scores",
                        lambda frame, markers_, pj, cfg, stats, interval, log: {"web": 0.7})
    exp_detect = ExperimentDir(tmp_path / "exp", "sigllm-test-detect",
                               {"family": "t4-detect", "methods": [t4_sigllm.METHOD]})
    exp_rca = ExperimentDir(tmp_path / "exp", "sigllm-test-rca",
                            {"family": "d4-rca", "methods": [t4_sigllm.METHOD]})
    summary = t4_sigllm.run(metadata, tmp_path / "runs", tmp_path / "slices",
                            exp_detect, exp_rca, {"model": "m", "key": "k", "base_url": "u"},
                            ["mem"])
    exp_detect.close()
    exp_rca.close()
    assert summary["windows"] == 2
    detect_scores = [json.loads(line) for line in
                     (tmp_path / "exp" / "sigllm-test-detect" / "scores.jsonl").read_text().splitlines()]
    assert detect_scores[0]["scores"]["t4_sigllm"] == pytest.approx(0.7)
    rca_scores = [json.loads(line) for line in
                  (tmp_path / "exp" / "sigllm-test-rca" / "scores.jsonl").read_text().splitlines()]
    assert rca_scores[0]["scores"]["t4_sigllm"] == {"web": 0.7}
