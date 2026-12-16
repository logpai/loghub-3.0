"""Chaos positive-control track: standard fault injection on the target service.

Enabled per run via ``OA_DEFECT_CHAOS`` (JSON spec) together with
``OA_DEFECT_COLLECT=1`` on a single ``referenceFixed`` channel run
(``defectctl run <scenario> --channel referenceFixed``). It never takes part in
a vulnerable/fixed differential: the security verdicts of the 40 scenarios are
untouched and the chaos corpus is packed separately (``datasetctl pack-chaos``).

Run shape (one fault or sham run):

1. TRIGGER_START — a 1 Hz benign workload against the target service starts
   from the ``integration`` container (identical for fault and sham runs);
2. the scenario's own fixed-channel probe runs unchanged (blocked attack);
3. FAULT_START — one standard fault is applied to the target container (or
   nothing, for a sham run), held ``holdSeconds``, then reverted — FAULT_END;
4. the workload stops, TRIGGER_END.

Fault set (aligned with the standard RCAEval/AIOpsLab fault types, injected
from the host with zero upstream modification):

- ``cpu``     — N self-terminating POSIX-sh busy loops inside the container;
- ``mem``     — one bounded, self-terminating memory hog inside the container;
- ``delay``   — ``tc netem`` egress delay on every non-loopback interface of
                the container network namespace (``nsenter`` from the host);
- ``pause``   — ``docker pause`` / ``docker unpause``;
- ``restart`` — ``docker restart -t 0`` (crash + immediate recovery).

Invariants: strictly fail-open (never raises into the runner); every action
and revert is appended with a UTC timestamp to ``evidence/chaos.jsonl``;
reverts run in ``finally`` and every in-container hog self-terminates, so
nothing outlives the hold even if a revert fails; the target never changes
beyond the per-run isolated compose project.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import subprocess
import threading
import time

CHAOS_ENV = "OA_DEFECT_CHAOS"
# Benign 1 Hz workload only (no fault, no hold): used by the matched-collection
# real-defect reference compares so both corpora carry the identical workload.
WORKLOAD_ENV = "OA_DEFECT_WORKLOAD"
WORKLOAD_MARK = "oa-lab-chaos-workload"
_PROJECT_LABEL = "com.docker.compose.project"
_SERVICE_LABEL = "com.docker.compose.service"

FAULTS = ("cpu", "mem", "delay", "pause", "restart")
LEVELS = ("low", "base", "high")
CPU_WORKERS = {"low": 1, "base": 2, "high": 4}
DELAY_MS = {"low": 50, "base": 200, "high": 800}
MEM_MIB = {"low": 128, "base": 384, "high": 768}
DEFAULT_HOLD_SECONDS = 30.0

# Condition index = the packed ``round`` (see docs/dataset/chaos-control/PREREGISTRATION.md).
CONDITIONS: tuple[tuple[str, str], ...] = (
    ("cpu", "base"),
    ("mem", "base"),
    ("delay", "base"),
    ("pause", "base"),
    ("restart", "base"),
    ("cpu", "low"),
    ("cpu", "high"),
    ("delay", "low"),
    ("delay", "high"),
)

# Target compose service per component (explicit for the chaos scenario set;
# other components fall back to the RCA ground-truth resolver).
TARGET_SERVICES: dict[str, str] = {
    "n8n": "n8n",
    "librechat": "librechat",
    "anythingllm": "anythingllm",
    "open-webui": "open-webui",
    "ragflow": "ragflow",
    "onyx": "onyx",
    "prometheus": "prometheus",
    "grafana": "grafana",
    "redis": "redis",
    "opensearch": "opensearch",
    "rabbitmq": "rabbitmq",
    "apache-apisix": "apisix",
}

# Benign 1 Hz workload per target service: ("http", url, opts) or ("tcp", host, port, payload).
WORKLOAD_TARGETS: dict[str, dict[str, Any]] = {
    "n8n": {"kind": "http", "url": "http://n8n:5678/healthz"},
    "librechat": {"kind": "http", "url": "http://librechat:3080/"},
    "anythingllm": {"kind": "http", "url": "http://anythingllm:3001/api/ping"},
    "open-webui": {"kind": "http", "url": "http://open-webui:8080/health"},
    "ragflow": {"kind": "http", "url": "http://ragflow:9380/v1/user/info"},
    "onyx": {"kind": "http", "url": "http://onyx:8080/openapi.json"},
    "prometheus": {"kind": "http", "url": "http://prometheus:9090/-/healthy"},
    "grafana": {"kind": "http", "url": "http://grafana:3000/api/health"},
    "opensearch": {
        "kind": "http",
        "url": "https://opensearch:9200/_cluster/health",
        "basicAuth": "admin:admin",
        "insecureTls": True,
    },
    "apisix": {"kind": "http", "url": "http://apisix:9080/"},
    "redis": {"kind": "tcp", "host": "redis", "port": 6379, "payload": "PING\r\n"},
    "rabbitmq": {"kind": "tcp", "host": "rabbitmq", "port": 5672, "payload": ""},
}

# Runs inside the integration container; one JSON line per request on stdout.
WORKLOAD_SOURCE = r"""
import base64, json, socket, ssl, sys, time, urllib.error, urllib.request
cfg = json.loads(sys.argv[1])
deadline = time.time() + float(cfg["maxSeconds"])
ctx = ssl.create_default_context()
if cfg.get("insecureTls"):
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
def now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
while time.time() < deadline:
    t0 = time.monotonic()
    rec = {"t": now(), "service": cfg["service"], "ok": False, "status": None, "err": None}
    try:
        if cfg["kind"] == "http":
            req = urllib.request.Request(cfg["url"], method="GET")
            if cfg.get("basicAuth"):
                tok = base64.b64encode(cfg["basicAuth"].encode()).decode()
                req.add_header("Authorization", "Basic " + tok)
            try:
                with urllib.request.urlopen(req, timeout=2.0, context=ctx) as resp:
                    resp.read(65536)
                    rec["status"] = resp.status
            except urllib.error.HTTPError as exc:
                rec["status"] = exc.code
            rec["ok"] = rec["status"] is not None and rec["status"] < 500
        else:
            with socket.create_connection((cfg["host"], int(cfg["port"])), timeout=2.0) as sock:
                if cfg.get("payload"):
                    sock.sendall(cfg["payload"].encode())
                    sock.settimeout(2.0)
                    sock.recv(256)
            rec["ok"] = True
    except Exception as exc:
        rec["err"] = type(exc).__name__
    rec["ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    print(json.dumps(rec, sort_keys=True), flush=True)
    time.sleep(max(0.0, 1.0 - (time.monotonic() - t0)))
"""

# Kills the in-container workload by its argv marker (integration has python, maybe no pkill).
WORKLOAD_KILL_SOURCE = (
    "import os,signal\n"
    "for p in os.listdir('/proc'):\n"
    "    if not p.isdigit() or int(p) == os.getpid():\n"
    "        continue\n"
    "    try:\n"
    "        cmd = open('/proc/%s/cmdline' % p, 'rb').read().decode('utf-8', 'replace')\n"
    "    except OSError:\n"
    "        continue\n"
    f"    if {WORKLOAD_MARK!r} in cmd:\n"
    "        try:\n"
    "            os.kill(int(p), signal.SIGTERM)\n"
    "        except OSError:\n"
    "            pass\n"
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ChaosSpecError(ValueError):
    """Raised for a malformed ``OA_DEFECT_CHAOS`` spec (before any run starts)."""


def parse_spec(raw: str) -> dict[str, Any]:
    """Validate the env spec: {"fault": <fault|"sham">, "level": <level>, "holdSeconds": float}.

    A sham carries the fault/level of the condition it is paired with
    (``{"role": "sham", "fault": "cpu", "level": "base"}``) and injects nothing.
    """
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ChaosSpecError(f"{CHAOS_ENV} is not JSON: {exc}") from exc
    if not isinstance(spec, dict):
        raise ChaosSpecError(f"{CHAOS_ENV} must be a JSON object")
    role = str(spec.get("role", "fault"))
    fault = str(spec.get("fault", ""))
    level = str(spec.get("level", "base"))
    if role not in {"fault", "sham"}:
        raise ChaosSpecError(f"unknown chaos role: {role!r}")
    if fault not in FAULTS:
        raise ChaosSpecError(f"unknown chaos fault: {fault!r}")
    if level not in LEVELS:
        raise ChaosSpecError(f"unknown chaos level: {level!r}")
    if (fault, level) not in CONDITIONS:
        raise ChaosSpecError(f"condition {fault}-{level} is not in the pre-registered set")
    try:
        hold = float(spec.get("holdSeconds", DEFAULT_HOLD_SECONDS))
    except (TypeError, ValueError) as exc:
        raise ChaosSpecError("holdSeconds must be a number") from exc
    if not 1.0 <= hold <= 300.0:
        raise ChaosSpecError("holdSeconds must be within [1, 300]")
    return {
        "role": role,
        "fault": fault,
        "level": level,
        "condition": f"{fault}-{level}",
        "conditionIndex": CONDITIONS.index((fault, level)) + 1,
        "holdSeconds": hold,
    }


def cpu_hog_command(seconds: float) -> list[str]:
    """POSIX-sh busy loop that stops by itself after ``seconds`` (no ``timeout`` needed)."""
    script = (
        f"end=$(( $(date +%s) + {int(round(seconds))} )); "
        "while [ $(date +%s) -lt $end ]; do i=0; "
        "while [ $i -lt 20000 ]; do i=$((i+1)); done; done"
    )
    return ["sh", "-c", script]


def mem_hog_command(mib: int, seconds: float) -> list[str]:
    """Bounded memory hog: tail buffers one newline-free line of ``mib`` MiB until EOF."""
    script = (
        f"{{ head -c {int(mib) * 1024 * 1024} /dev/zero; sleep {int(round(seconds))}; }} "
        "| tail > /dev/null"
    )
    return ["sh", "-c", script]


class ChaosController:
    """Owns the workload and the fault for one chaos (or sham) channel run."""

    def __init__(
        self,
        *,
        project: str,
        component: str,
        evidence_dir: Path,
        spec: dict[str, Any] | None,
    ) -> None:
        """``spec`` None = workload-only mode (no fault window is ever run)."""
        self._project = project
        self._component = component
        self._evidence = evidence_dir
        self._spec = dict(spec) if spec is not None else {"role": "workload"}
        self._lock = threading.Lock()
        self._services: dict[str, str] = {}
        self._target_service: str | None = None
        self._target_container: str | None = None
        self._integration: str | None = None
        self._workload_proc: subprocess.Popen[str] | None = None
        self._workload_thread: threading.Thread | None = None
        self._hog_procs: list[subprocess.Popen[str]] = []
        self._reverts: list[tuple[str, list[str]]] = []
        self._applied = False
        self._stopped = False

    # ------------------------------------------------------------------ API

    @property
    def applied(self) -> bool:
        return self._applied

    def start(self) -> None:
        """Resolve the target and start the benign workload. Never raises."""
        try:
            self._services = self._list_services()
            self._target_service = self._resolve_target_service()
            self._target_container = (
                self._services.get(self._target_service) if self._target_service else None
            )
            self._integration = self._services.get("integration")
            self._log(
                "init",
                {
                    **self._spec,
                    "component": self._component,
                    "targetService": self._target_service,
                    "targetContainer": self._target_container,
                    "integrationContainer": self._integration,
                },
            )
            if self._target_container is None:
                self._log("error", {"stage": "init", "error": "target container not found"})
                return
            self._start_workload()
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._log("error", {"stage": "start", "error": str(exc)[:200]})

    def run_fault_window(self) -> tuple[str, str]:
        """Apply the fault (or nothing for a sham), hold, revert. Returns (start, end) ISO.

        Never raises; the window boundaries are always returned so the runner
        can emit FAULT_START/FAULT_END markers around the hold.
        """
        if self._spec.get("role") == "workload":
            raise RuntimeError("run_fault_window called on a workload-only controller")
        hold = float(self._spec["holdSeconds"])
        start = _now()
        t0 = time.monotonic()
        try:
            if self._spec["role"] == "fault" and self._target_container is not None:
                self._apply()
            else:
                self._log("sham_hold_start", {"holdSeconds": hold})
            remaining = hold - (time.monotonic() - t0)
            if remaining > 0:
                time.sleep(remaining)
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._log("error", {"stage": "apply", "error": str(exc)[:200]})
        finally:
            self._revert()
        end = _now()
        self._log("fault_window", {"faultStart": start, "faultEnd": end, "applied": self._applied})
        return start, end

    def stop(self) -> None:
        """Stop the workload and make sure every revert ran. Never raises."""
        if self._stopped:
            return
        self._stopped = True
        try:
            self._revert()
            self._stop_workload()
        except Exception as exc:  # noqa: BLE001 - fail-open by contract
            self._log("error", {"stage": "stop", "error": str(exc)[:200]})

    # -------------------------------------------------------------- internals

    def _log(self, kind: str, detail: dict[str, Any]) -> None:
        record = {"timestamp": _now(), "kind": kind, **detail}
        with self._lock:
            try:
                self._evidence.mkdir(parents=True, exist_ok=True)
                with (self._evidence / "chaos.jsonl").open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
            except OSError:
                pass

    def _run(self, args: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False,
        )

    def _list_services(self) -> dict[str, str]:
        result = self._run(
            [
                "docker", "ps", "--filter", f"label={_PROJECT_LABEL}={self._project}",
                "--format", "{{.Label \"" + _SERVICE_LABEL + "\"}}\t{{.Names}}",
            ]
        )
        services: dict[str, str] = {}
        for line in result.stdout.splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[0] and parts[1]:
                services[parts[0]] = parts[1]
        return services

    def _resolve_target_service(self) -> str | None:
        explicit = TARGET_SERVICES.get(self._component)
        if explicit and explicit in self._services:
            return explicit
        try:
            from tools.detection.d4_rca import resolve_target

            hits = sorted(resolve_target(self._services.keys(), self._component), key=len)
        except Exception:  # noqa: BLE001 - resolver is optional at runtime
            hits = []
        return hits[0] if hits else None

    def _start_workload(self) -> None:
        target = WORKLOAD_TARGETS.get(self._target_service or "")
        if target is None or self._integration is None:
            self._log("workload_skipped", {"reason": "no workload target or integration container"})
            return
        cfg = {**target, "service": self._target_service, "maxSeconds": 600}
        proc = subprocess.Popen(
            [
                "docker", "exec", self._integration, "python3", "-c", WORKLOAD_SOURCE,
                json.dumps(cfg), WORKLOAD_MARK,
            ],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        self._workload_proc = proc
        out_path = self._evidence / "chaos-workload.jsonl"

        def pump() -> None:
            assert proc.stdout is not None
            try:
                with out_path.open("a", encoding="utf-8") as handle:
                    for line in proc.stdout:
                        if line.strip():
                            handle.write(line if line.endswith("\n") else line + "\n")
                            handle.flush()
            except OSError:
                pass

        self._workload_thread = threading.Thread(target=pump, name="chaos-workload", daemon=True)
        self._workload_thread.start()
        self._log("workload_start", {"target": cfg})

    def _stop_workload(self) -> None:
        if self._integration is not None and self._workload_proc is not None:
            try:
                self._run(["docker", "exec", self._integration, "python3", "-c",
                           WORKLOAD_KILL_SOURCE], timeout=20)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if self._workload_proc is not None:
            try:
                self._workload_proc.terminate()
                self._workload_proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self._workload_proc.kill()
        if self._workload_thread is not None:
            self._workload_thread.join(timeout=5)
        self._log("workload_stop", {})

    def _container_pid(self) -> str:
        result = self._run(["docker", "inspect", "-f", "{{.State.Pid}}", str(self._target_container)])
        pid = result.stdout.strip()
        if result.returncode != 0 or not pid.isdigit() or pid == "0":
            raise RuntimeError(f"cannot resolve container pid: {result.stderr.strip()[:120]}")
        return pid

    def _interfaces(self, pid: str) -> list[str]:
        result = self._run(["nsenter", "-t", pid, "-n", "ip", "-o", "link", "show"])
        names: list[str] = []
        for line in result.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip().split("@", 1)[0]
                if name and name != "lo":
                    names.append(name)
        return names

    def _apply(self) -> None:
        fault, level = str(self._spec["fault"]), str(self._spec["level"])
        hold = float(self._spec["holdSeconds"])
        container = str(self._target_container)
        if fault == "cpu":
            workers = CPU_WORKERS[level]
            for _ in range(workers):
                self._hog_procs.append(
                    subprocess.Popen(
                        ["docker", "exec", container, *cpu_hog_command(hold)],
                        text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    )
                )
            time.sleep(1.0)
            alive = [p for p in self._hog_procs if self._hog_ok(p)]
            self._applied = bool(alive)
            self._log("fault_applied" if alive else "fault_failed",
                      {"fault": fault, "workers": workers, "alive": len(alive)})
        elif fault == "mem":
            mib = MEM_MIB[level]
            proc = subprocess.Popen(
                ["docker", "exec", container, *mem_hog_command(mib, hold)],
                text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            self._hog_procs.append(proc)
            time.sleep(1.0)
            self._applied = self._hog_ok(proc)
            self._log("fault_applied" if self._applied else "fault_failed",
                      {"fault": fault, "mib": mib})
        elif fault == "delay":
            pid = self._container_pid()
            delay = DELAY_MS[level]
            ok_ifaces: list[str] = []
            for iface in self._interfaces(pid):
                res = self._run(["nsenter", "-t", pid, "-n", "tc", "qdisc", "replace", "dev",
                                 iface, "root", "netem", "delay", f"{delay}ms"])
                if res.returncode == 0:
                    ok_ifaces.append(iface)
                    self._reverts.append(
                        ("tc", ["nsenter", "-t", pid, "-n", "tc", "qdisc", "del", "dev",
                                iface, "root"])
                    )
                else:
                    self._log("fault_iface_failed", {"iface": iface, "error": res.stderr[:160]})
            self._applied = bool(ok_ifaces)
            self._log("fault_applied" if ok_ifaces else "fault_failed",
                      {"fault": fault, "delayMs": delay, "interfaces": ok_ifaces})
        elif fault == "pause":
            res = self._run(["docker", "pause", container])
            self._applied = res.returncode == 0
            if self._applied:
                self._reverts.append(("unpause", ["docker", "unpause", container]))
            self._log("fault_applied" if self._applied else "fault_failed",
                      {"fault": fault, "error": res.stderr[:160]})
        elif fault == "restart":
            t0 = time.monotonic()
            res = self._run(["docker", "restart", "-t", "0", container], timeout=60)
            self._applied = res.returncode == 0
            self._log("fault_applied" if self._applied else "fault_failed",
                      {"fault": fault, "elapsedSeconds": round(time.monotonic() - t0, 2),
                       "error": res.stderr[:160]})

    @staticmethod
    def _hog_ok(proc: subprocess.Popen[str]) -> bool:
        """A hog counts as applied if it is still running or already exited cleanly."""
        code = proc.poll()
        return code is None or code == 0

    def _revert(self) -> None:
        while self._reverts:
            label, args = self._reverts.pop()
            try:
                res = self._run(args)
                self._log("revert", {"action": label, "rc": res.returncode})
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._log("revert_error", {"action": label, "error": str(exc)[:160]})
        for proc in self._hog_procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        if self._hog_procs:
            self._log("hogs_finished", {"count": len(self._hog_procs)})
        self._hog_procs = []
