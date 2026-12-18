"""Resident host-level evidence collector (ADR-019 / plan §8 step 9, item 2).

Runs continuously on the lab host, independent of any experiment run, so the
system-level operating noise around every compare lands on disk once and is
sliced per instance later (``datasetctl pack --host-collect``) instead of
widening per-run collection. Sources (each optional, auto-restarting):

- ``journald``:      ``journalctl -f -o json`` — system + dockerd lines;
- ``docker-events``: ``docker events`` for ALL containers (no compose-project
                     filter — this is the cross-run noise by design);
- ``docker-stats``:  ``docker stats --no-stream`` polled on an interval
                     (all containers).

Output layout under the collect root:

- ``host-<source>-YYYYMMDD.jsonl``  append-only daily files; every line is an
  envelope ``{"collectedAt", "source", "record"}`` so pack-time slicing can
  window by the runner's post-provision markers (ADR-19 anti-leakage rule:
  provisioning — image pulls, version banners — never enters a scored window);
- ``manifest.json``                 host, pid, enabled sources, intervals;
- ``host-collector-errors.log``     fail-open error record;
- ``pid``                           pidfile for ``hostctl stop/status``.

Fail-open by contract: a source that dies is recorded and restarted with a
delay; the collector never exits because one source failed. Built-in
redaction (the runner's private-key/bearer/sk- patterns) is applied to every
line before it touches disk. Docker and journalctl are always invoked as bare
names so tests can inject fakes via PATH.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

from .runner import ROOT, _BUILTIN_REDACTIONS, _REDACTED

DEFAULT_COLLECT_ROOT = ROOT / ".runtime" / "host-collect"
DEFAULT_STATS_INTERVAL = 15.0
DEFAULT_RESTART_DELAY = 5.0
STATS_INTERVAL_ENV = "OA_HOST_STATS_INTERVAL"
PID_FILE = "pid"
ERROR_LOG = "host-collector-errors.log"
MANIFEST_FILE = "manifest.json"
HOST_FILE_PREFIX = "host-"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d")


def redact_line(text: str) -> str:
    """Apply the runner's builtin secret redaction to a raw line."""
    for pattern in _BUILTIN_REDACTIONS:
        text = pattern.sub(_REDACTED, text)
    return text


class HostCollector:
    """Collect system-level evidence continuously. Every public method is
    fail-open: source failures are recorded, never raised."""

    def __init__(
        self,
        root: Path,
        *,
        stats_interval: float = DEFAULT_STATS_INTERVAL,
        restart_delay: float = DEFAULT_RESTART_DELAY,
    ) -> None:
        self._root = root
        self._stats_interval = max(1.0, stats_interval)
        self._restart_delay = max(0.1, restart_delay)
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._procs: list[subprocess.Popen[Any]] = []
        self._handles: dict[tuple[str, str], Any] = {}
        self._handle_lock = threading.Lock()
        self._error_lock = threading.Lock()
        self._started_at = _now()

    # ------------------------------------------------------------------ API

    def start(self) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        self._write_manifest(running=True)
        self._spawn_follow("journald", ["journalctl", "-f", "-o", "json"])
        self._spawn_follow("docker-events", ["docker", "events", "--format", "{{json .}}"])
        self._spawn_stats()

    def stop(self) -> None:
        self._stop_event.set()
        for thread in self._threads:
            thread.join(timeout=5)
        for proc in list(self._procs):
            self._terminate(proc)
        with self._handle_lock:
            for handle in self._handles.values():
                try:
                    handle.close()
                except OSError:
                    pass
            self._handles.clear()

    # ------------------------------------------------------------- internals

    def _error(self, message: str) -> None:
        line = f"{_now()} {message}"
        try:
            with (self._root / ERROR_LOG).open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass

    def _write_manifest(self, *, running: bool) -> None:
        manifest = {
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "startedAt": self._started_at,
            "running": running,
            "statsIntervalSeconds": self._stats_interval,
            "sources": ["journald", "docker-events", "docker-stats"],
            "note": "sliced per instance at pack time by datasetctl pack --host-collect",
        }
        try:
            payload = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            (self._root / MANIFEST_FILE).write_text(payload, encoding="utf-8")
        except OSError as exc:
            self._error(f"manifest write failed: {exc}")

    def _handle_for_locked(self, source: str) -> tuple[Any, Path]:
        """Return the current daily handle for a source. The handle lock must
        already be held (threading.Lock is not reentrant)."""
        key = (source, _today())
        handle = self._handles.get(key)
        if handle is not None:
            path = self._root / f"{HOST_FILE_PREFIX}{source}-{key[1]}.jsonl"
            return handle, path
        # daily rotation: close every handle from an older bucket
        for (old_source, old_day), old in list(self._handles.items()):
            if old_source == source and old_day != key[1]:
                try:
                    old.close()
                except OSError:
                    pass
                del self._handles[(old_source, old_day)]
        path = self._root / f"{HOST_FILE_PREFIX}{source}-{key[1]}.jsonl"
        handle = path.open("a", encoding="utf-8")
        self._handles[key] = handle
        return handle, path

    def _write_envelope(self, source: str, raw: str, *, record: Any = None) -> None:
        payload = record if record is not None else _decode_or_keep(redact_line(raw.rstrip("\r\n")))
        envelope = json.dumps({"collectedAt": _now(), "source": source, "record": payload}, sort_keys=True) + "\n"
        try:
            with self._handle_lock:
                handle, _ = self._handle_for_locked(source)
                handle.write(envelope)
                handle.flush()
        except (OSError, ValueError, TypeError) as exc:
            self._error(f"{source} write failed: {exc}")

    def _spawn_follow(self, source: str, args: list[str]) -> None:
        if shutil.which(args[0]) is None:
            self._error(f"{source}: {args[0]} not found on host; source disabled")
            return

        def supervise() -> None:
            while not self._stop_event.is_set():
                try:
                    proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                        args,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                except OSError as exc:
                    self._error(f"{source}: spawn failed: {exc}")
                    return
                self._procs.append(proc)
                stream = proc.stdout
                if stream is not None:
                    for line in stream:
                        self._write_envelope(source, line)
                        if self._stop_event.is_set():
                            break
                rc = proc.wait()
                if self._stop_event.is_set():
                    return
                self._error(f"{source}: stream ended (rc={rc}); restarting in {self._restart_delay:.0f}s")
                if self._stop_event.wait(self._restart_delay):
                    return

        thread = threading.Thread(target=supervise, name=f"hostctl-{source}", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _spawn_stats(self) -> None:
        if shutil.which("docker") is None:
            self._error("docker-stats: docker not found on host; source disabled")
            return

        def sample_once() -> None:
            try:
                result = subprocess.run(  # noqa: S603 - fixed argv, no shell
                    ["docker", "stats", "--no-stream", "--format", "{{json .}}"],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._error(f"docker-stats poll failed: {exc}")
                return
            rows = []
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if rows:
                self._write_envelope("docker-stats", "", record={"containers": rows})

        def poll() -> None:
            while True:
                sample_once()
                if self._stop_event.wait(self._stats_interval):
                    return

        thread = threading.Thread(target=poll, name="hostctl-docker-stats", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _terminate(self, proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.kill()
            except OSError:
                pass


def _decode_or_keep(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


# --------------------------------------------------------------------- CLI


def _read_pid(root: Path) -> int | None:
    try:
        return int((root / PID_FILE).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _cmd_run(args: argparse.Namespace) -> int:
    collector = HostCollector(Path(args.root), stats_interval=float(args.stats_interval))
    def _handle_signal(signum: int, _frame: Any) -> None:
        collector.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    collector.start()
    print(f"oa-host-collector running, root={args.root}, pid={os.getpid()}", flush=True)
    while True:
        time.sleep(3600)


def _cmd_start(args: argparse.Namespace) -> int:
    root = Path(args.root)
    pid = _read_pid(root)
    if pid is not None and _pid_alive(pid):
        print(json.dumps({"status": "already-running", "pid": pid}))
        return 0
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "hostctl.log"
    with log_path.open("a", encoding="utf-8") as log:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            [sys.executable, str(Path(__file__).resolve().parents[2] / "tools" / "hostctl"),
             "run", "--root", str(root), "--stats-interval", str(args.stats_interval)],
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    (root / PID_FILE).write_text(f"{proc.pid}\n", encoding="utf-8")
    print(json.dumps({"status": "started", "pid": proc.pid, "root": str(root), "log": str(log_path)}))
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    root = Path(args.root)
    pid = _read_pid(root)
    if pid is None:
        print(json.dumps({"status": "not-running"}))
        return 0
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(20):
                if not _pid_alive(pid):
                    break
                time.sleep(0.2)
            else:
                os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    (root / PID_FILE).unlink(missing_ok=True)
    print(json.dumps({"status": "stopped", "pid": pid}))
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    root = Path(args.root)
    pid = _read_pid(root)
    running = pid is not None and _pid_alive(pid)
    latest: dict[str, str] = {}
    for path in sorted(root.glob(f"{HOST_FILE_PREFIX}*-????????.jsonl")):
        source = path.name[len(HOST_FILE_PREFIX):].rsplit("-", 1)[0]
        try:
            with path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(size - 4096, 0))
                tail = handle.read().decode("utf-8", errors="replace").strip().splitlines()
            if tail:
                collected_at = str(json.loads(tail[-1]).get("collectedAt") or "")
                if source not in latest or collected_at > latest[source]:
                    latest[source] = collected_at
        except (OSError, json.JSONDecodeError):
            continue
    print(json.dumps({"pid": pid, "running": running, "root": str(root), "latest": latest}))
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks = {
        "journalctl": shutil.which("journalctl") is not None,
        "docker": shutil.which("docker") is not None,
        "rootWritable": True,
    }
    root = Path(args.root)
    try:
        root.mkdir(parents=True, exist_ok=True)
        probe = root / ".doctor-probe"
        probe.write_text("ok\n", encoding="utf-8")
        probe.unlink()
    except OSError:
        checks["rootWritable"] = False
    print(json.dumps({"root": str(root), "checks": checks, "ok": all(checks.values())}))
    return 0 if all(checks.values()) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hostctl", description="resident host-level evidence collector")
    commands = parser.add_subparsers(dest="command", required=True)

    def add_root(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument("--root", default=str(DEFAULT_COLLECT_ROOT), help="collect root (default .runtime/host-collect)")

    run_cmd = commands.add_parser("run", help="run in the foreground (nohup/systemd)")
    add_root(run_cmd)
    run_cmd.add_argument("--stats-interval", default=os.environ.get(STATS_INTERVAL_ENV, str(DEFAULT_STATS_INTERVAL)))
    start_cmd = commands.add_parser("start", help="daemonize (writes pidfile, logs to <root>/hostctl.log)")
    add_root(start_cmd)
    start_cmd.add_argument("--stats-interval", default=os.environ.get(STATS_INTERVAL_ENV, str(DEFAULT_STATS_INTERVAL)))
    stop_cmd = commands.add_parser("stop", help="stop the daemon")
    add_root(stop_cmd)
    status_cmd = commands.add_parser("status", help="pid + last collectedAt per source")
    add_root(status_cmd)
    doctor_cmd = commands.add_parser("doctor", help="check journalctl/docker/writability")
    add_root(doctor_cmd)
    args = parser.parse_args(argv)
    handlers = {"run": _cmd_run, "start": _cmd_start, "stop": _cmd_stop, "status": _cmd_status, "doctor": _cmd_doctor}
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
