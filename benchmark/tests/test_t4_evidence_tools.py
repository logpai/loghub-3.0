"""Unit tests for the T4 evidence replay tools (benchmark specification)."""

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from benchmark.detection.evidence_tools import (
    MAX_CALL_CHARS,
    MAX_TOTAL_OBS_CHARS,
    RunEvidence,
    ToolBudgetExhausted,
)

T = "2026-11-19T01:{m:02d}:00.000000000Z"
MARKERS = {"RUN_START": T.format(m=0), "TRIGGER_START": T.format(m=5), "TRIGGER_END": T.format(m=9)}


def _log(path: Path, service: str, minutes: list[int], extra: str = "") -> None:
    lines = [f"{T.format(m=m)} {service} line-{m} {extra}" for m in minutes]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture()
def run_dir(tmp_path: Path) -> Path:
    (tmp_path / "evidence" / "logs").mkdir(parents=True)
    _log(tmp_path / "evidence" / "logs" / "web.log", "web", [1, 2, 6, 7], "GET /api 200")
    _log(tmp_path / "evidence" / "logs" / "open-webui.log", "open-webui", [6], "ERROR boom")
    _log(tmp_path / "evidence" / "logs" / "otel-collector.log", "otel-collector", [1, 6], "export batch")
    stats = []
    for minute in (1, 2, 6, 7):
        stats.append({
            "collectedAt": T.format(m=minute),
            "containers": [
                {"Name": "oa-experiment-inst-web-1", "CPUPerc": "5.00%", "MemUsage": "64.0MiB / 1GiB", "NetIO": "1.0MB / 2.0MB"},
                {"Name": "oa-experiment-inst-open-webui-1", "CPUPerc": "95.50%", "MemUsage": "512.0MiB / 1GiB", "NetIO": "8.0kB / 1.0kB"},
                {"Name": "unrelated-stack-foo-1", "CPUPerc": "1.00%", "MemUsage": "8.0MiB / 1GiB", "NetIO": "0B / 0B"},
            ],
        })
    (tmp_path / "evidence" / "metrics.jsonl").write_text(
        "\n".join(__import__("json").dumps(row) for row in stats) + "\n", encoding="utf-8")
    events = [
        {"Time": int(datetime(2026, 11, 19, 1, 6, tzinfo=timezone.utc).timestamp()),
         "Type": "container", "Action": "die",
         "Actor": {"Attributes": {"com.docker.compose.service": "open-webui"}}},
        {"Time": int(datetime(2026, 11, 19, 1, 8, tzinfo=timezone.utc).timestamp()),
         "Type": "container", "Action": "health_status: healthy",
         "Actor": {"Attributes": {"com.docker.compose.service": "web"}}},
    ]
    (tmp_path / "evidence" / "docker-events.jsonl").write_text(
        "\n".join(__import__("json").dumps(e) for e in events) + "\n", encoding="utf-8")
    compose = tmp_path / "stack.yaml"
    compose.write_text(yaml.safe_dump({
        "services": {
            "web": {"image": "x", "depends_on": {"open-webui": {"condition": "service_healthy"}, "otel-collector": {"condition": "service_started"}}},
            "open-webui": {"image": "y", "depends_on": ["otel-collector"]},
            "otel-collector": {"image": "z", "!reset": None},
        }
    }), encoding="utf-8")
    return tmp_path


def _ev(run_dir: Path) -> RunEvidence:
    return RunEvidence(run_dir, MARKERS, "inst", compose_paths=[run_dir / "stack.yaml"])


def test_list_services_maps_counts_and_excludes_infra(run_dir: Path) -> None:
    text = _ev(run_dir).list_services()
    assert "web: baseline_lines=2 trigger_lines=2" in text
    assert "open-webui: baseline_lines=0 trigger_lines=1" in text
    assert "metric_samples=4" in text
    assert "otel-collector" not in text  # infra service excluded from the map


def test_read_logs_phase_slicing_and_grep(run_dir: Path) -> None:
    ev = _ev(run_dir)
    trigger = ev.read_logs("web", phase="trigger")
    assert "01:06:00" in trigger and "01:01:00" not in trigger
    baseline = ev.read_logs("web", phase="baseline")
    assert "01:01:00" in baseline and "01:06:00" not in baseline
    grepped = ev.read_logs("web", phase="trigger", grep="200")
    assert "matched=2" in grepped  # grep runs on raw lines; output is template-masked
    missing = ev.read_logs("nope", phase="trigger")
    assert "unknown service" in missing and "web" in missing


def test_read_metrics_parses_and_maps_containers(run_dir: Path) -> None:
    ev = _ev(run_dir)
    mem = ev.read_metrics("open-webui", stat="mem")
    assert "512.0" in mem and "64.0" not in mem  # neighbor container not mixed in
    cpu = ev.read_metrics("open-webui", stat="cpu")
    assert "95.5" in cpu
    assert "unknown stat" in ev.read_metrics("web", stat="disk")


def test_read_events_and_topology(run_dir: Path) -> None:
    ev = _ev(run_dir)
    events = ev.read_events()
    assert "die open-webui" in events
    topo = ev.read_topology()
    assert "web -> open-webui" in topo and "open-webui -> otel-collector" in topo


def test_dispatch_budget_and_unknown_tool(run_dir: Path) -> None:
    ev = _ev(run_dir)
    assert "unknown tool" in ev.dispatch("rm -rf", {})
    ev.obs_chars = MAX_TOTAL_OBS_CHARS
    with pytest.raises(ToolBudgetExhausted):
        ev.dispatch("read_topology", {})
    fresh = _ev(run_dir)
    for _ in range(20):
        out = fresh.dispatch("read_topology", {})
        assert len(out) <= MAX_CALL_CHARS
