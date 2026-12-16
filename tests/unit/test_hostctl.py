"""Unit tests for the resident host-level evidence collector (benchmark specification step 9).

journalctl and docker are stubbed via a PATH-injected fake, so no daemon or
system journal is required. Under test is the collector contract: envelope
format with redaction, fail-open when a source binary is missing, automatic
restart of a dead source stream, and the pidfile/status CLI surface.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
import shutil
import stat
import textwrap
import time

from tools.defect_lab.host_collector import HostCollector, main


FAKE_DOCKER = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import sys
    import time

    args = sys.argv[1:]
    if args[:1] == ["events"]:
        print(json.dumps({"Type": "container", "Action": "die", "Actor": {"ID": "abc"}}), flush=True)
        time.sleep(30)
    elif args[:1] == ["stats"]:
        print(json.dumps({"Name": "oa-api-1", "CPUPerc": "0.02%", "MemUsage": "10MiB / 1GiB"}), flush=True)
        print(json.dumps({"Name": "oa-db-1", "CPUPerc": "0.00%", "MemUsage": "50MiB / 1GiB"}), flush=True)
    sys.exit(0)
    """
)

FAKE_JOURNALCTL = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import time

    print(json.dumps({"MESSAGE": "dockerd pull sk-supersecret123 layer", "__REALTIME_TIMESTAMP": "1"}), flush=True)
    print("not json at all", flush=True)
    time.sleep(30)
    """
)

DEAD_JOURNALCTL = "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"


def _write_executable(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_path(tmp_path: Path, with_journal: bool = True) -> Path:
    """A hermetic PATH: the fake bin dir is the ONLY entry, so source
    availability is fully controlled by what it contains. The fakes run via
    ``#!/usr/bin/env python3``, so python3 is symlinked in."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    python3 = shutil.which("python3")
    assert python3 is not None
    os.symlink(python3, bin_dir / "python3")
    _write_executable(bin_dir, "docker", FAKE_DOCKER)
    if with_journal:
        _write_executable(bin_dir, "journalctl", FAKE_JOURNALCTL)
    return bin_dir


def _wait_for(predicate, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_collects_envelopes_redacts_and_stops(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(_make_path(tmp_path)))
    root = tmp_path / "collect"
    collector = HostCollector(root, stats_interval=1.0, restart_delay=0.2)

    collector.start()
    assert _wait_for(lambda: list(root.glob("host-journald-*.jsonl")))
    assert _wait_for(lambda: any(p.stat().st_size > 0 for p in root.glob("host-journald-*.jsonl")))
    assert _wait_for(lambda: any(p.stat().st_size > 0 for p in root.glob("host-docker-stats-*.jsonl")))
    collector.stop()
    collector.stop()  # idempotent

    rows = _read_jsonl(next(iter(root.glob("host-journald-*.jsonl"))))
    assert rows and all(set(r) >= {"collectedAt", "source", "record"} for r in rows)
    assert rows[0]["source"] == "journald"
    assert rows[0]["record"]["MESSAGE"].endswith("[REDACTED] layer")
    assert "sk-supersecret123" not in json.dumps(rows)
    assert rows[1]["record"] == "not json at all"  # non-JSON lines kept verbatim

    stats = _read_jsonl(list(root.glob("host-docker-stats-*.jsonl"))[0])
    assert stats[0]["source"] == "docker-stats"
    assert [c["Name"] for c in stats[0]["record"]["containers"]] == ["oa-api-1", "oa-db-1"]

    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["sources"] == ["journald", "docker-events", "docker-stats"]
    assert manifest["running"] is True
    assert not (root / "host-collector-errors.log").exists()


def test_missing_journalctl_fails_open(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(_make_path(tmp_path, with_journal=False)))
    root = tmp_path / "collect"
    collector = HostCollector(root, stats_interval=1.0, restart_delay=0.2)

    collector.start()
    assert _wait_for(lambda: list(root.glob("host-docker-events-*.jsonl")))
    collector.stop()

    errors = (root / "host-collector-errors.log").read_text(encoding="utf-8")
    assert "journald: journalctl not found" in errors
    events = _read_jsonl(list(root.glob("host-docker-events-*.jsonl"))[0])
    assert events[0]["record"]["Action"] == "die"


def test_restarts_dead_source_stream(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _write_executable(bin_dir, "docker", FAKE_DOCKER)
    _write_executable(bin_dir, "journalctl", DEAD_JOURNALCTL)
    monkeypatch.setenv("PATH", str(bin_dir))
    root = tmp_path / "collect"
    collector = HostCollector(root, stats_interval=1.0, restart_delay=0.2)

    collector.start()
    assert _wait_for(lambda: (root / "host-collector-errors.log").exists())
    assert _wait_for(lambda: (root / "host-collector-errors.log").read_text(encoding="utf-8").count("restarting") >= 2)
    collector.stop()


def test_status_and_stop_cli_without_daemon(tmp_path: Path, capsys) -> None:
    root = tmp_path / "collect"
    assert main(["status", "--root", str(root)]) == 0
    assert json.loads(capsys.readouterr().out)["running"] is False
    assert main(["stop", "--root", str(root)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "not-running"
