"""Unit tests for the fail-open multi-modal run collector (dataset phase).

Docker and tcpdump are stubbed via a PATH-injected fake, so no daemon is
required. Under test is the collector contract: it never raises, records
errors instead of failing the channel, produces the documented evidence
files, redacts log lines through the runner's redaction, and stops cleanly
and idempotently.
"""
from __future__ import annotations

from functools import partial
from pathlib import Path
import json
import os
import stat
import textwrap
import time

from tools.defect_lab import collector as collector_module
from tools.defect_lab.collector import RunCollector, iter_collected_files
from tools.defect_lab.runner import _redact


FAKE_DOCKER = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import sys

    args = sys.argv[1:]
    command = args[0] if args else ""
    if command == "ps":
        print(json.dumps({
            "Names": "proj-api-1",
            "Labels": "com.docker.compose.service=api,com.docker.compose.project=proj",
        }))
        print(json.dumps({
            "Names": "proj-sidecar-1",
            "Labels": "com.docker.compose.project=proj",
        }))
    elif command == "logs":
        if len(args) > 3 and args[3].endswith("sidecar-1"):
            sys.exit(0)  # silent container: must still get an eager empty log file
        print("2026-11-09T00:00:00Z api line one")
        print("2026-11-09T00:00:01Z sk-supersecret123 token leak")
    elif command == "events":
        print(json.dumps({"Type": "container", "Action": "start"}))
    elif command == "stats":
        print(json.dumps({"Name": "proj-api-1", "CPUPerc": "0.01%"}))
    elif command == "network" and args[1:2] == ["ls"]:
        print("aaaaaaaaaaaa1 proj_default")
    sys.exit(0)
    """
)

FAKE_TCPDUMP = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import sys
    import time

    args = sys.argv[1:]
    if "-w" in args:
        with open(args[args.index("-w") + 1], "wb") as handle:
            handle.write(b"\\xd4\\xc3\\xb2\\xa1")  # pcap magic, kept as escapes
    time.sleep(30)
    """
)

BROKEN_DOCKER = "#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n"


def _write_executable(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_collector(tmp_path: Path, monkeypatch, docker_body: str, with_tcpdump: bool) -> RunCollector:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_executable(bin_dir, "docker", docker_body)
    if with_tcpdump:
        _write_executable(bin_dir, "tcpdump", FAKE_TCPDUMP)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return RunCollector(
        project="proj",
        run_dir=tmp_path / "run",
        redact=partial(_redact, manifest={"spec": {"redaction": {"patterns": []}}}),
    )


def _wait_for(path: Path, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)
    return False


def test_collector_full_cycle_produces_all_modalities(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OA_COLLECT_STATS_INTERVAL", "0.05")
    monkeypatch.setattr(collector_module, "_bridge_exists", lambda bridge: True)
    monkeypatch.setattr(collector_module, "PCAP_STAGE_ROOT", tmp_path / "pcap-stage")
    collector = _make_collector(tmp_path, monkeypatch, FAKE_DOCKER, with_tcpdump=True)

    collector.start()
    evidence = tmp_path / "run" / "evidence"
    assert _wait_for(evidence / "logs" / "api.log")

    collector.mark_trigger("start")
    assert _wait_for(evidence / "metrics.jsonl")
    staged = tmp_path / "pcap-stage" / "run" / "net-proj_default.pcap"
    assert _wait_for(staged)
    collector.mark_trigger("end")
    assert (evidence / "net-proj_default.pcap").exists()
    collector.stop()
    collector.stop()  # idempotent

    api_log = (evidence / "logs" / "api.log").read_text(encoding="utf-8")
    assert "api line one" in api_log
    assert "sk-supersecret123" not in api_log
    assert "[REDACTED]" in api_log
    assert (evidence / "logs" / "unnamed.log").exists()
    assert (evidence / "logs" / "unnamed.log").read_text(encoding="utf-8") == ""

    events = [json.loads(line) for line in (evidence / "docker-events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert events == [{"Type": "container", "Action": "start"}]

    metrics = [json.loads(line) for line in (evidence / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
    assert metrics and metrics[0]["containers"][0]["Name"] == "proj-api-1"
    assert "collectedAt" in metrics[0]

    files = collector.collected_files()
    paths = {entry["path"] for entry in files}
    assert {
        "evidence/logs/api.log",
        "evidence/logs/unnamed.log",
        "evidence/docker-events.jsonl",
        "evidence/metrics.jsonl",
        "evidence/net-proj_default.pcap",
    } <= paths
    assert all(len(entry["sha256"]) == 64 for entry in files)
    assert {entry["path"] for entry in files} == {
        path.relative_to(tmp_path / "run").as_posix() for path in iter_collected_files(tmp_path / "run")
    }
    assert collector.degraded_notes() == []


def test_collector_is_fail_open_when_docker_is_broken(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OA_COLLECT_STATS_INTERVAL", "0.05")
    monkeypatch.setattr(collector_module.shutil, "which", lambda name: None)
    collector = _make_collector(tmp_path, monkeypatch, BROKEN_DOCKER, with_tcpdump=False)

    collector.start()  # must not raise
    collector.mark_trigger("start")  # tcpdump absent: recorded, not raised
    collector.mark_trigger("end")
    collector.stop()

    evidence = tmp_path / "run" / "evidence"
    errors = (evidence / "collector-errors.log").read_text(encoding="utf-8")
    assert "tcpdump not found" in errors
    notes = collector.degraded_notes()
    assert notes and notes[0].startswith("collector-degraded:")
    files = {entry["path"] for entry in collector.collected_files()}
    assert "evidence/collector-errors.log" in files
