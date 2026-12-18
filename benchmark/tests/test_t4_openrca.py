"""Unit tests for the OpenRCA bridge: export shape and prediction parsing."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from benchmark.detection import t4_openrca


@pytest.fixture()
def openrca_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "openrca_tree"
    (root / "dataset").mkdir(parents=True)
    monkeypatch.setenv("OA_T4_OPENRCA_ROOT", str(root))
    return root


def _make_corpus(tmp_path: Path) -> Path:
    markers = {
        "RUN_START": "2026-11-19T01:00:00Z",
        "TRIGGER_START": "2026-11-19T01:05:00Z",
        "TRIGGER_END": "2026-11-19T01:09:00Z",
        "RUN_END": "2026-11-19T01:09:30Z",
    }
    run_dir = tmp_path / "runs" / "inst-a"
    (run_dir / "evidence" / "logs").mkdir(parents=True)
    (run_dir / "evidence" / "logs" / "web.log").write_text(
        "2026-11-19T01:06:00.000000000Z web ERROR boom\n", encoding="utf-8"
    )
    host = tmp_path / "slices" / "inst-a"
    host.mkdir(parents=True)
    (host / "docker-stats.jsonl").write_text(
        json.dumps(
            {
                "collectedAt": "2026-11-19T01:06:00.000000Z",
                "containers": [
                    {
                        "Name": "oa-experiment-inst-a-web-1",
                        "CPUPerc": "5.00%",
                        "MemUsage": "60.0MiB / 1GiB",
                        "NetIO": "0B / 0B",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    metadata = tmp_path / "metadata.jsonl"
    metadata.write_text(
        json.dumps(
            {
                "instanceId": "inst-a",
                "scenarioId": "s-web",
                "round": 1,
                "channel": "current",
                "component": "web",
                "markers": markers,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return metadata


def test_export_writes_telemetry_into_dataset_layout(
    tmp_path: Path, openrca_env: Path
) -> None:
    metadata = _make_corpus(tmp_path)
    args = argparse.Namespace(
        metadata=str(metadata),
        runs_root=str(tmp_path / "runs"),
        host_slices=str(tmp_path / "slices"),
        out_root=str(tmp_path / "out"),
        limit=None,
        scenarios=None,
    )
    t4_openrca.cmd_export(args)
    telemetry = openrca_env / "dataset" / "Loghub-3.0" / "telemetry"
    assert (telemetry / "logs" / "web.log").exists()
    metrics = list((telemetry / "metrics").glob("*.csv"))
    assert any("web_mem" in p.name for p in metrics)
    cases = json.loads((tmp_path / "out" / "cases.json").read_text(encoding="utf-8"))
    assert len(cases) == 1
    assert "web" in cases[0]["services"]
    assert "Loghub-3.0/telemetry" in cases[0]["instruction"]


def test_parse_prediction_resolves_containment() -> None:
    services = {"open-webui", "otel-collector"}
    hit = t4_openrca.parse_prediction("Root cause: the Open-WebUI service leaked", services)
    assert hit["suspect_services"] == ["open-webui"]
    assert hit["fault_detected"] is True
