"""Optional multi-modal evidence collector for defect compare runs.

Enabled per run with OA_DEFECT_COLLECT=1 on single-target-profile runs.
Fail-open by contract: collection problems are recorded to
evidence/collector-errors.log plus one short degraded note; they never
change a channel's status or the comparison verdict. Truth markers
(RUN_START, TRIGGER_START/TRIGGER_END, RUN_END) are emitted by the runner
itself, so marker integrity never depends on this module surviving.

Modalities:

- M1 logs:    ``docker logs -f --timestamps`` per compose container of the
              run's project, line-redacted before it touches disk;
- M2 events:  ``docker events`` filtered to the run's compose project
              (start/die/oom/health_status ≈ the k8s events modality);
- M3 metrics: ``docker stats --no-stream`` polled on an interval;
- M4 pcap:    ``tcpdump`` on the run's bridge networks, active only inside
              the TRIGGER window. All traffic on those bridges is synthetic
              probe traffic, which keeps this inside the lab's harmlessness
              rules (no host or external network capture).

Docker is always invoked as ``docker`` so tests can inject a fake via PATH.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time


COLLECT_ENV = "OA_DEFECT_COLLECT"
COLLECT_V2_ENV = "OA_DEFECT_COLLECT_V2"
# Decision-plane invariant hook (tools/defect_lab/invariant_hook.py) for Python targets.
INVARIANTS_ENV = "OA_DEFECT_INVARIANTS"
INVARIANT_ALERTS_FILE = "invariant-alerts.jsonl"
COLLECT_BENIGN_PCAP_ENV = "OA_DEFECT_COLLECT_BENIGN_PCAP"
BENIGN_WARMUP_SECONDS_ENV = "OA_DEFECT_BENIGN_WARMUP_SECONDS"
STATS_INTERVAL_ENV = "OA_COLLECT_STATS_INTERVAL"
DEFAULT_STATS_INTERVAL_SECONDS = 5.0
_PROJECT_LABEL = "com.docker.compose.project"
_SERVICE_LABEL = "com.docker.compose.service"
PCAP_STAGE_ROOT = Path("/var/tmp/oa-collector")

EVIDENCE_GLOBS = (
    "logs/*.log",
    "docker-events.jsonl",
    "metrics.jsonl",
    "net-*.pcap",
    "pretrigger-net-*.pcap",
    "agent-traces.jsonl",
    "invariant-alerts.jsonl",
    "build-resolution.log",
    "distractors.jsonl",
    "chaos.jsonl",
    "chaos-workload.jsonl",
    "benign-window.json",
    "collector-errors.log",
)

_MAX_RECORDED_ERRORS = 20


def iter_collected_files(run_dir: Path) -> list[Path]:
    """Return every collector evidence file that exists under a run dir."""
    evidence_dir = run_dir / "evidence"
    if not evidence_dir.is_dir():
        return []
    found: list[Path] = []
    for pattern in EVIDENCE_GLOBS:
        found.extend(evidence_dir.glob(pattern))
    return sorted(set(found))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value).strip("_") or "unnamed"


def _bridge_exists(bridge: str) -> bool:
    return Path("/sys/class/net", bridge).exists()


class RunCollector:
    """Collect multi-modal evidence for one channel run.

    Every public method swallows all exceptions into the error log: the
    differential verdict must never depend on collection succeeding.
    """

    def __init__(
        self,
        *,
        project: str,
        run_dir: Path,
        redact: Callable[[str], str],
        component: str = "",
    ) -> None:
        self._project = project
        self._component = component
        self._evidence = run_dir / "evidence"
        self._redact = redact
        self._v2_enabled = os.environ.get(COLLECT_V2_ENV) == "1"
        self._invariants_enabled = os.environ.get(INVARIANTS_ENV) == "1"
        self._py_hooks_enabled = self._v2_enabled or self._invariants_enabled
        self._distractors_enabled = os.environ.get("OA_DEFECT_DISTRACTORS") == "1"
        self._pre_pcap_enabled = (
            self._v2_enabled
            or self._distractors_enabled
            or os.environ.get(COLLECT_BENIGN_PCAP_ENV) == "1"
        )
        raw_warmup = os.environ.get(BENIGN_WARMUP_SECONDS_ENV, "0")
        try:
            self._benign_warmup_seconds = max(0.0, float(raw_warmup))
        except ValueError:
            self._benign_warmup_seconds = 0.0
        raw_interval = os.environ.get(STATS_INTERVAL_ENV, str(DEFAULT_STATS_INTERVAL_SECONDS))
        try:
            self._stats_interval = max(0.05, float(raw_interval))
        except ValueError:
            self._stats_interval = DEFAULT_STATS_INTERVAL_SECONDS
        self._errors: list[str] = []
        self._error_counts: dict[str, int] = {}
        self._degraded = False
        self._stopped = False
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._followers: list[subprocess.Popen[str]] = []
        self._pcap_procs: list[tuple[subprocess.Popen[bytes], Path, str]] = []
        self._pre_pcap_procs: list[tuple[subprocess.Popen[bytes], Path, str]] = []
        self._log_files: dict[str, Any] = {}
        self._log_locks: dict[str, threading.Lock] = {}
        self._error_lock = threading.Lock()
        self._container_names: set[str] = set()
        self._service_containers: dict[str, str] = {}
        self._traced_containers: list[tuple[str, str]] = []
        self._distractor_ctrl: Any = None
        # tcpdump drops to the "tcpdump" user, which cannot traverse /root to
        # reach the 0700 run dir; capture into a traversable staging dir and
        # move the files into evidence when the window closes.
        self._pcap_stage = PCAP_STAGE_ROOT / run_dir.name

    # ------------------------------------------------------------------ API

    def start(self) -> None:
        """Begin log/event/stats collection. Never raises."""
        try:
            self._start()
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._error(f"collector start failed: {exc}")

    def mark_trigger(self, phase: str) -> None:
        """Open (start) or close (end) the trigger-window pcap capture."""
        try:
            if phase == "start":
                if self._pre_pcap_enabled:
                    self._stop_pcap_list(self._pre_pcap_procs)
                self._start_pcap()
                if self._v2_enabled:
                    self._start_loopback_pcap()
                if self._distractor_ctrl is not None:
                    self._distractor_ctrl.notify_trigger_start()
            elif phase == "end":
                self._sample_stats()
                self._stop_pcap()
                if self._py_hooks_enabled:
                    self._collect_v2_artifacts()
            else:
                self._error(f"unknown trigger phase: {phase!r}")
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._error(f"trigger mark {phase!r} failed: {exc}")

    def stop(self) -> None:
        """Flush and terminate every collector subprocess. Never raises."""
        if self._stopped:
            return
        self._stopped = True
        try:
            if self._distractor_ctrl is not None:
                self._distractor_ctrl.stop()
            if self._py_hooks_enabled:
                self._collect_v2_artifacts()
            if self._pre_pcap_enabled:
                self._stop_pcap_list(self._pre_pcap_procs)
            self._stop_event.set()
            for thread in self._threads:
                thread.join(timeout=5)
            for proc in self._followers:
                self._terminate(proc)
            self._stop_pcap()  # also moves staged captures into evidence
            for handle in self._log_files.values():
                try:
                    handle.close()
                except OSError:
                    pass
            self._log_files.clear()
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._error(f"collector stop failed: {exc}")

    def degraded_notes(self) -> list[str]:
        """Short notes for the run manifest; empty when fully healthy."""
        if not self._degraded:
            return []
        first = self._errors[0] if self._errors else "see evidence/collector-errors.log"
        return [f"collector-degraded: {first}"]

    def collected_files(self) -> list[dict[str, str]]:
        """Hashed evidence file list for the run-manifest evidence array."""
        run_dir = self._evidence.parent
        files: list[dict[str, str]] = []
        for path in iter_collected_files(run_dir):
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
            files.append({"path": path.relative_to(run_dir).as_posix(), "sha256": digest})
        return files

    # -------------------------------------------------------------- internals

    def _error(self, message: str) -> None:
        with self._error_lock:
            self._degraded = True
            source = message.split(":", 1)[0]
            self._error_counts[source] = self._error_counts.get(source, 0) + 1
            if len(self._errors) >= _MAX_RECORDED_ERRORS:
                return
            line = f"{_now()} {message}"
            self._errors.append(line)
            try:
                self._evidence.mkdir(parents=True, exist_ok=True)
                with (self._evidence / "collector-errors.log").open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError:
                pass

    def _run(self, args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )

    def _list_containers(self) -> list[tuple[str, str]]:
        result = self._run(
            ["docker", "ps", "--filter", f"label={_PROJECT_LABEL}={self._project}", "--format", "{{json .}}"],
            timeout=30,
        )
        containers: list[tuple[str, str]] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            name = str(payload.get("Names") or "").strip()
            labels = str(payload.get("Labels") or "")
            service = ""
            for item in labels.split(","):
                if item.startswith(f"{_SERVICE_LABEL}="):
                    service = item.split("=", 1)[1]
                    break
            if name:
                containers.append((_safe_name(service or "unnamed"), name))
        return containers

    def _start(self) -> None:
        self._evidence.mkdir(parents=True, exist_ok=True)
        containers = self._list_containers()
        if not containers:
            self._error("no compose containers found; logs modality empty for now")
        for service, name in containers:
            self._container_names.add(name)
            self._service_containers[service] = name
            self._follow_logs(service, name)
        self._follow_events()
        self._poll_stats()
        if self._pre_pcap_enabled:
            self._start_pretrigger_pcap()
        if self._py_hooks_enabled:
            self._install_v2_agent_tracers()
        if self._distractors_enabled and self._service_containers:
            try:
                from .distractors import LiveDistractorController

                root_dir = Path(__file__).resolve().parents[2]
                self._distractor_ctrl = LiveDistractorController(
                    project=self._project,
                    component=self._component,
                    evidence_dir=self._evidence,
                    running_services=self._service_containers,
                    root_dir=root_dir,
                )
                self._distractor_ctrl.start()
            except Exception as exc:  # noqa: BLE001 - fail-open by contract
                self._error(f"distractor start failed: {exc}")
        if self._benign_warmup_seconds > 0.0:
            benign_start = _now()
            self._stop_event.wait(self._benign_warmup_seconds)
            self._sample_stats()
            benign_end = _now()
            if self._distractor_ctrl is not None:
                self._distractor_ctrl.log_benign_window(benign_start, benign_end)
            try:
                (self._evidence / "benign-window.json").write_text(
                    json.dumps(
                        {
                            "benignStart": benign_start,
                            "benignEnd": benign_end,
                            "warmupSeconds": self._benign_warmup_seconds,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            except OSError as exc:
                self._error(f"benign-window.json write failed: {exc}")

    def _log_handle(self, service: str) -> Any:
        handle = self._log_files.get(service)
        if handle is None:
            log_dir = self._evidence / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            handle = (log_dir / f"{service}.log").open("a", encoding="utf-8")
            self._log_files[service] = handle
            self._log_locks[service] = threading.Lock()
        return handle

    def _follow_logs(self, service: str, container: str) -> None:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            ["docker", "logs", "-f", "--timestamps", container],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._followers.append(proc)
        try:
            self._log_handle(service)  # eager: silent containers still get their file
        except OSError as exc:
            self._error(f"log file open failed: {exc}")
            return

        def pump(proc: subprocess.Popen[str] = proc, service: str = service) -> None:
            stream = proc.stdout
            if stream is None:
                return
            for line in stream:
                try:
                    handle = self._log_handle(service)
                except OSError as exc:
                    self._error(f"log file open failed: {exc}")
                    return
                lock = self._log_locks[service]
                try:
                    with lock:
                        handle.write(self._redact(line.rstrip("\r\n")) + "\n")
                        handle.flush()
                except (OSError, ValueError) as exc:
                    self._error(f"log write failed: {exc}")
                    return

        thread = threading.Thread(target=pump, name=f"collector-logs-{service}", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _append_events(self, lines: list[str]) -> None:
        if not lines:
            return
        with self._error_lock:
            path = self._evidence / "docker-events.jsonl"
        try:
            with path.open("a", encoding="utf-8") as handle:
                for line in lines:
                    handle.write(line + "\n")
                handle.flush()
        except OSError as exc:
            self._error(f"events write failed: {exc}")

    def _follow_events(self) -> None:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            ["docker", "events", "--filter", f"label={_PROJECT_LABEL}={self._project}", "--format", "{{json .}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self._followers.append(proc)
        buffer: list[str] = []

        def pump(proc: subprocess.Popen[str] = proc) -> None:
            stream = proc.stdout
            if stream is None:
                return
            for line in stream:
                buffer.append(line.rstrip("\r\n"))
                if len(buffer) >= 50:
                    self._append_events(buffer)
                    buffer.clear()
            self._append_events(buffer)
            buffer.clear()

        thread = threading.Thread(target=pump, name="collector-events", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _sample_stats(self) -> None:
        """Take one docker-stats sample of the run's containers."""
        try:
            result = self._run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._error(f"stats poll failed: {exc}")
            return
        rows = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if str(payload.get("Name") or "") in self._container_names:
                rows.append(payload)
        if not rows:
            return
        record = {"collectedAt": _now(), "containers": rows}
        try:
            with (self._evidence / "metrics.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError as exc:
            self._error(f"metrics write failed: {exc}")

    def _poll_stats(self) -> None:
        def poll() -> None:
            # First sample immediately so short trigger windows still capture;
            # then wait the interval between samples.
            while True:
                self._sample_stats()
                if self._stop_event.wait(self._stats_interval):
                    return

        thread = threading.Thread(target=poll, name="collector-stats", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _list_networks(self) -> list[tuple[str, str]]:
        result = self._run(
            ["docker", "network", "ls", "--filter", f"label={_PROJECT_LABEL}={self._project}", "--format", "{{.ID}} {{.Name}}"],
            timeout=30,
        )
        networks: list[tuple[str, str]] = []
        for line in result.stdout.splitlines():
            parts = line.strip().split(maxsplit=1)
            if len(parts) == 2:
                networks.append((parts[0], parts[1]))
        return networks

    def _start_pcap(self) -> None:
        if shutil.which("tcpdump") is None:
            self._error("tcpdump not found on host; network modality disabled")
            return
        try:
            self._pcap_stage.mkdir(parents=True, exist_ok=True)
            self._pcap_stage.chmod(0o711)
        except OSError as exc:
            self._error(f"pcap staging dir create failed: {exc}")
            return
        for network_id, network_name in self._list_networks():
            bridge = f"br-{network_id[:12]}"
            if not _bridge_exists(bridge):
                self._error(f"bridge interface missing: {bridge}")
                continue
            staged = self._pcap_stage / f"net-{_safe_name(network_name)}.pcap"
            # Distro tcpdump drops to the "tcpdump" user (-Z) before opening the
            # savefile; -Z root segfaults tcpdump 4.99.4/libpcap 1.10.4 and the
            # tcpdump user cannot traverse /root to reach the 0700 run dir.
            # Pre-create a world-writable savefile inside a traversable staging
            # dir; _stop_pcap moves finished captures into the evidence dir.
            try:
                staged.touch(exist_ok=True)
                staged.chmod(0o666)  # touch() mode is umask-masked; chmod is not
            except OSError as exc:
                self._error(f"pcap file create failed: {exc}")
                continue
            proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                ["tcpdump", "-i", bridge, "-U", "-s0", "-C", "200", "-W", "1", "-n", "-w", str(staged)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._pcap_procs.append((proc, staged, bridge))
            time.sleep(0.3)
            if proc.poll() is not None:
                self._error(f"tcpdump exited immediately on {bridge} (rc={proc.returncode}); see host logs")

    def _stop_pcap_list(self, bucket: list[tuple[subprocess.Popen[bytes], Path, str]]) -> None:
        procs = list(bucket)
        bucket.clear()
        for dump, staged, bridge in procs:
            self._terminate(dump)
            try:
                if staged.exists() and staged.stat().st_size > 0:
                    shutil.move(str(staged), str(self._evidence / staged.name))
            except OSError as exc:
                self._error(f"pcap move failed for {bridge}: {exc}")

    def _stop_pcap(self) -> None:
        self._stop_pcap_list(self._pcap_procs)

    # ---------------------------------------------------- Collection v2 hooks

    def _target_services(self) -> set[str]:
        if not self._service_containers:
            return set()
        if not self._component:
            return {s for s in self._service_containers if s != "integration"}
        try:
            import sys

            repo_root = str(Path(__file__).resolve().parents[2])
            if repo_root not in sys.path:
                sys.path.insert(0, repo_root)
            from tools.detection.d4_rca import resolve_target

            resolved = resolve_target(sorted(self._service_containers), self._component)
            if resolved:
                return resolved - {"integration"}
        except Exception:
            pass
        return {s for s in self._service_containers if s != "integration" and self._component.split("-")[0] in s}

    def _start_pretrigger_pcap(self) -> None:
        """v2 widened pcap: capture post-provision pre-trigger bridge traffic
        (e.g. librechat-oidc Set-Cookie exchange) into net-pretrigger-*.pcap."""
        if shutil.which("tcpdump") is None:
            return
        try:
            self._pcap_stage.mkdir(parents=True, exist_ok=True)
            self._pcap_stage.chmod(0o711)
        except OSError:
            return
        for network_id, network_name in self._list_networks():
            bridge = f"br-{network_id[:12]}"
            if not _bridge_exists(bridge):
                continue
            staged = self._pcap_stage / f"pretrigger-net-{_safe_name(network_name)}.pcap"
            try:
                staged.touch(exist_ok=True)
                staged.chmod(0o666)
            except OSError:
                continue
            proc = subprocess.Popen(  # noqa: S603
                ["tcpdump", "-i", bridge, "-U", "-s0", "-C", "100", "-W", "1", "-n", "-w", str(staged)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._pre_pcap_procs.append((proc, staged, f"pre:{bridge}"))

    def _start_loopback_pcap(self) -> None:
        """v2 netns loopback capture: capture 127.0.0.1 traffic inside target
        container(s) (e.g. etcd :12380, praisonai MCP :8765) via nsenter."""
        if shutil.which("tcpdump") is None or shutil.which("nsenter") is None:
            return
        try:
            self._pcap_stage.mkdir(parents=True, exist_ok=True)
            self._pcap_stage.chmod(0o711)
        except OSError:
            return
        for svc in sorted(self._target_services()):
            container = self._service_containers.get(svc)
            if not container:
                continue
            insp = self._run(["docker", "inspect", "--format", "{{.State.Pid}}", container], timeout=10)
            pid = insp.stdout.strip()
            if not pid.isdigit() or int(pid) <= 0:
                continue
            staged = self._pcap_stage / f"net-lo-{_safe_name(svc)}.pcap"
            try:
                staged.touch(exist_ok=True)
                staged.chmod(0o666)
            except OSError:
                continue
            proc = subprocess.Popen(  # noqa: S603
                ["nsenter", "-t", pid, "-n", "tcpdump", "-i", "lo", "-U", "-s0", "-C", "100", "-W", "1", "-n", "-w", str(staged)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._pcap_procs.append((proc, staged, f"lo:{svc}"))

    def _install_v2_agent_tracers(self) -> None:
        """v2 Agent Traces: inject zero-dependency OTel-GenAI + PEP-578 tracer
        into target Python containers via site-packages .pth hook."""
        from .agent_tracer import (
            AGENT_TRACER_SOURCE,
            TRACER_CONTAINER_DIR,
            TRACER_PTH_NAME,
            TRACER_SPANS_FILE,
        )

        targets = sorted(self._target_services())
        if not targets:
            return
        local_tracer = self._pcap_stage / "oa_agent_tracer.py"
        source = AGENT_TRACER_SOURCE if self._v2_enabled else '"""OA lab runtime hooks."""\n'
        if self._invariants_enabled:
            from .invariant_hook import INVARIANT_HOOK_SOURCE

            source += "\n" + INVARIANT_HOOK_SOURCE
        try:
            self._pcap_stage.mkdir(parents=True, exist_ok=True)
            local_tracer.write_text(source, encoding="utf-8")
        except OSError as exc:
            self._error(f"v2 tracer staging failed: {exc}")
            return

        for svc in targets:
            container = self._service_containers.get(svc)
            if not container:
                continue
            # Discover Python site-packages inside the target container (fail-open for non-Python)
            probe_cmd = (
                "for py in python python3; do "
                "command -v $py >/dev/null 2>&1 && "
                "$py -c 'import site; print(site.getsitepackages()[0])' 2>/dev/null; "
                "done | sort -u"
            )
            res = self._run(["docker", "exec", "-u", "0", container, "sh", "-c", probe_cmd], timeout=15)
            site_dirs = [d.strip() for d in res.stdout.splitlines() if d.strip().startswith("/")]
            if not site_dirs:
                continue
            self._run(
                [
                    "docker", "exec", "-u", "0", container, "sh", "-c",
                    f"mkdir -p {TRACER_CONTAINER_DIR} && chmod 777 {TRACER_CONTAINER_DIR} && "
                    f": > {TRACER_SPANS_FILE} && chmod 666 {TRACER_SPANS_FILE} && "
                    f": > {TRACER_CONTAINER_DIR}/invariants.jsonl && chmod 666 {TRACER_CONTAINER_DIR}/invariants.jsonl",
                ],
                timeout=10,
            )
            self._run(["docker", "cp", str(local_tracer), f"{container}:{TRACER_CONTAINER_DIR}/oa_agent_tracer.py"], timeout=10)
            pth_line = (
                f"import os, sys; "
                f"os.environ.setdefault('OA_AGENT_TRACE_SERVICE', {svc!r}); "
                f"sys.path.insert(0, {TRACER_CONTAINER_DIR!r}) if {TRACER_CONTAINER_DIR!r} not in sys.path else None; "
                f"import oa_agent_tracer\n"
            )
            local_pth = self._pcap_stage / f"{_safe_name(svc)}-{TRACER_PTH_NAME}"
            try:
                local_pth.write_text(pth_line, encoding="utf-8")
            except OSError:
                continue
            for sdir in site_dirs:
                self._run(["docker", "cp", str(local_pth), f"{container}:{sdir}/{TRACER_PTH_NAME}"], timeout=10)
            self._traced_containers.append((svc, container))

    def _collect_v2_artifacts(self) -> None:
        """Pull collected agent-traces.jsonl and run behavioral build-resolution audit."""
        from .agent_tracer import BUILD_RESOLUTION_AUDIT_SOURCE, TRACER_CONTAINER_DIR, TRACER_SPANS_FILE

        traced, self._traced_containers = self._traced_containers, []
        if not traced:
            return
        out_traces = self._evidence / "agent-traces.jsonl"
        out_alerts = self._evidence / INVARIANT_ALERTS_FILE
        for svc, container in traced:
            if self._invariants_enabled:
                staged_inv = self._pcap_stage / f"invariants-{_safe_name(svc)}.jsonl"
                cp = self._run(["docker", "cp", f"{container}:{TRACER_CONTAINER_DIR}/invariants.jsonl", str(staged_inv)],
                               timeout=15)
                if cp.returncode == 0 and staged_inv.exists() and staged_inv.stat().st_size > 0:
                    try:
                        with out_alerts.open("a", encoding="utf-8") as fh:
                            for line in staged_inv.read_text(encoding="utf-8", errors="replace").splitlines():
                                if line.strip():
                                    fh.write(self._redact(line) + "\n")
                    except OSError as exc:
                        self._error(f"invariant alert copy failed for {svc}: {exc}")
            if not self._v2_enabled:
                continue
            staged_spans = self._pcap_stage / f"spans-{_safe_name(svc)}.jsonl"
            cp = self._run(["docker", "cp", f"{container}:{TRACER_SPANS_FILE}", str(staged_spans)], timeout=15)
            if cp.returncode == 0 and staged_spans.exists() and staged_spans.stat().st_size > 0:
                try:
                    raw = staged_spans.read_text(encoding="utf-8", errors="replace")
                    with out_traces.open("a", encoding="utf-8") as fh:
                        for line in raw.splitlines():
                            if line.strip():
                                fh.write(self._redact(line) + "\n")
                except OSError as exc:
                    self._error(f"v2 trace copy failed for {svc}: {exc}")
            # Generic behavioral dependency-resolution check (recovers build-time defects like autogen-studio)
            audit_res = self._run(
                [
                    "docker", "exec", container, "sh", "-c",
                    "for py in python3 python; do command -v $py >/dev/null 2>&1 && exec $py -c \"$1\"; done",
                    "sh",
                    BUILD_RESOLUTION_AUDIT_SOURCE,
                ],
                timeout=20,
            )
            if audit_res.returncode == 0 and audit_res.stdout.strip():
                try:
                    with (self._evidence / "build-resolution.log").open("a", encoding="utf-8") as fh:
                        fh.write(self._redact(audit_res.stdout.strip()) + "\n")
                except OSError as exc:
                    self._error(f"v2 build-resolution write failed for {svc}: {exc}")

    def _terminate(self, proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                pass
        except OSError:
            pass
