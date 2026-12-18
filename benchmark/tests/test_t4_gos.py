"""Unit tests for the GoS bridge: export shape and prediction parsing
(their framework classes are lab-side; the score flow's LLM is stubbed)."""


import json
from pathlib import Path

import pytest

from benchmark.detection import t4_gos


def _make_metadata(tmp_path: Path) -> Path:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:30Z"}
    run_dir = tmp_path / "runs" / "inst-a"
    (run_dir / "evidence" / "logs").mkdir(parents=True)
    (run_dir / "evidence" / "logs" / "web.log").write_text(
        "2026-11-19T01:06:00.000000000Z web ERROR boom\n", encoding="utf-8")
    host = tmp_path / "slices" / "inst-a"
    host.mkdir(parents=True)
    (host / "docker-stats.jsonl").write_text(json.dumps({
        "collectedAt": "2026-11-19T01:06:00.000000Z", "containers": [
            {"Name": "oa-experiment-inst-a-web-1", "CPUPerc": "5.00%",
             "MemUsage": "60.0MiB / 1GiB", "NetIO": "0B / 0B"}]}) + "\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    metadata.write_text(json.dumps({"instanceId": "inst-a", "scenarioId": "s-web", "round": 1,
                                    "channel": "current", "component": "web",
                                    "markers": markers}) + "\n", encoding="utf-8")
    return metadata


def test_export_builds_their_case_shape(tmp_path: Path) -> None:
    metadata = _make_metadata(tmp_path)
    exported = t4_gos.export_cases(metadata, tmp_path / "runs", tmp_path / "slices",
                                   tmp_path / "out")
    assert len(exported) == 1
    case_dir = tmp_path / "out" / "datasets" / "Mirco" / "data" / "case_0000"
    assert (case_dir / "alarm.json").exists()
    assert (case_dir / "answer.txt").read_text().strip() == "web"
    assert (case_dir / "telemetry" / "logs" / "web.log").exists()
    metric_csvs = list((case_dir / "telemetry" / "metrics").glob("*.csv"))
    assert any("web_mem" in p.name for p in metric_csvs)
    assert exported[0]["instanceId"] == "inst-a"


def test_parse_prediction_prefers_exact_and_specific() -> None:
    services = {"open-webui", "web", "otel-collector"}
    hit = t4_gos.parse_prediction("the root cause is open-webui due to X", services)
    assert hit["suspect_services"] == ["open-webui"]
    miss = t4_gos.parse_prediction("nothing in this window", services)
    assert miss["suspect_services"] == [] and miss["confidence"] == pytest.approx(0.5)
