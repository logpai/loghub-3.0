"""Phase B Live Benign Background Load & Real Distractor Controller (ADR-019 ④).

Enabled optionally via ``OA_DEFECT_DISTRACTORS=1`` alongside ``OA_DEFECT_COLLECT=1``.
Injects authentic, counted, verdict-neutral operational noise into the running
per-run compose stack while the scenario executes:

1. Continuous benign read-only HTTP/API background traffic against safe
   non-target neighbor services (Prometheus /-/healthy + /api/v1/query?query=up,
   Grafana /api/health, OTel collector /health, RabbitMQ/APISIX benign GETs),
   producing genuine ambient logs, container metric fluctuations, and bridge
   pcap background traffic.
2. One scheduled real container restart on a safe non-target, non-dependency
   neighbor service during the trigger window, producing real docker lifecycle
   events (kill/die/start), reconnect log bursts, and metric spikes.

Safety invariants (ADR-019):
- Strictly fail-open: never raises or alters channel assertions/verdicts.
- Protected-service exclusion: NEVER restarts the target component's service(s),
  ``integration``, or any service in the target's transitive ``depends_on`` set.
- Full auditability: every distractor action + UTC timestamp is appended to
  ``evidence/distractors.jsonl``.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import subprocess
import sys
import threading
import time

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tools.detection.d4_rca import COMPOSE_FILES_DEFAULT, compose_edges, resolve_target  # noqa: E402

DISTRACTORS_ENV = "OA_DEFECT_DISTRACTORS"

# Strictly verified read-only HTTP 200-OK benign endpoints inside the compose stack.
# Every endpoint matches its container healthcheck / public read-only route in
# deploy/compose/stack.yaml (no plaintext HTTP against HTTPS ports, no unauth 401s,
# no unrouted 404s). Enforced live by the burst-1 HTTP-200 gate below.
BENIGN_ENDPOINTS: dict[str, tuple[str, ...]] = {
    "prometheus": ("http://prometheus:9090/-/healthy", "http://prometheus:9090/api/v1/query?query=up"),
    "grafana": ("http://grafana:3000/api/health",),
    "otel-collector": ("http://otel-collector:13133/",),
    "ollama": ("http://ollama:11434/api/tags",),
    "keycloak": ("http://keycloak:8080/realms/oa/.well-known/openid-configuration",),
    "frappe": ("http://frappe:8000/api/method/ping",),
    "nextcloud": ("http://nextcloud:80/status.php",),
    "opensearch": ("https://opensearch:9200/_cluster/health",),
}

# Per-URL transport/auth options matching deploy/compose/stack.yaml healthchecks
ENDPOINT_REQUEST_OPTS: dict[str, dict[str, Any]] = {
    "http://frappe:8000/api/method/ping": {"headers": {"Host": "oa.localhost"}},
    "https://opensearch:9200/_cluster/health": {
        "basicAuth": "admin:admin",
        "insecureTls": True,
    },
}

# Preferred restart candidates (leaf monitoring/auxiliary services unlikely to break target probes)
RESTART_PREFERENCE: tuple[str, ...] = (
    "grafana",
    "prometheus",
    "otel-collector",
    "rabbitmq",
    "ollama",
    "apisix",
    "opensearch",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def transitive_dependencies(
    target_services: set[str],
    edges: dict[str, list[str]],
) -> set[str]:
    """Return every service reachable downstream from target_services via depends_on."""
    seen: set[str] = set(target_services)
    frontier = list(target_services)
    while frontier:
        cur = frontier.pop()
        for dep in edges.get(cur, ()):
            if dep not in seen:
                seen.add(dep)
                frontier.append(dep)
    return seen


def select_safe_distractors(
    running_services: dict[str, str],
    component: str,
    edges: dict[str, list[str]],
) -> tuple[list[tuple[str, str]], tuple[str, str] | None]:
    """Select safe benign-traffic URLs and at most one safe restartable neighbor.

    ``running_services`` maps compose service name -> docker container name.
    Never touches target services, their transitive dependencies, or ``integration``.
    """
    target_svcs = resolve_target(sorted(running_services), component)
    protected = transitive_dependencies(target_svcs, edges) | {"integration"}

    # Restart candidate: must NOT be target, dependency of target, or integration
    restart_candidate: tuple[str, str] | None = None
    for svc in RESTART_PREFERENCE:
        if svc in running_services and svc not in protected:
            restart_candidate = (svc, running_services[svc])
            break
    if restart_candidate is None:
        for svc in sorted(running_services):
            if svc not in protected:
                restart_candidate = (svc, running_services[svc])
                break

    # Benign read-only HTTP traffic targets (strictly non-target, non-restarted services
    # so the benign HTTP axis and neighbor-restart axis stay cleanly decoupled and 200-OK)
    restart_svc = restart_candidate[0] if restart_candidate else ""
    traffic_targets: list[tuple[str, str]] = []
    for svc, urls in BENIGN_ENDPOINTS.items():
        if svc in running_services and svc not in target_svcs and svc != restart_svc:
            for url in urls:
                traffic_targets.append((svc, url))

    return traffic_targets, restart_candidate


class LiveDistractorController:
    """Manages live Phase B benign traffic + neighbor restart for one channel run."""

    def __init__(
        self,
        *,
        project: str,
        component: str,
        evidence_dir: Path,
        running_services: dict[str, str],
        root_dir: Path,
    ) -> None:
        self._project = project
        self._component = component
        self._evidence = evidence_dir
        self._running = dict(running_services)
        compose_paths = [root_dir / p for p in COMPOSE_FILES_DEFAULT if (root_dir / p).exists()]
        self._edges = compose_edges(compose_paths)
        self._traffic_targets, self._restart_target = select_safe_distractors(
            self._running, self._component, self._edges
        )
        self._stop_event = threading.Event()
        self._trigger_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._stopped = False

    def _log(self, kind: str, detail: dict[str, Any]) -> None:
        rec = {"timestamp": _now(), "kind": kind, **detail}
        with self._lock:
            try:
                self._evidence.mkdir(parents=True, exist_ok=True)
                with (self._evidence / "distractors.jsonl").open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")
            except OSError:
                pass

    def start(self) -> None:
        """Start benign background traffic thread + standby trigger-flap thread."""
        self._log(
            "init",
            {
                "component": self._component,
                "trafficTargets": [u for _s, u in self._traffic_targets],
                "restartTarget": self._restart_target[0] if self._restart_target else None,
            },
        )
        if self._traffic_targets and "integration" in self._running:
            t_load = threading.Thread(target=self._run_benign_traffic, name="distractor-traffic", daemon=True)
            self._threads.append(t_load)
            t_load.start()
        if self._restart_target is not None:
            t_flap = threading.Thread(target=self._run_neighbor_restart, name="distractor-restart", daemon=True)
            self._threads.append(t_flap)
            t_flap.start()

    def notify_trigger_start(self) -> None:
        self._trigger_event.set()

    def log_benign_window(self, start_iso: str, end_iso: str) -> None:
        self._log("benign_window", {"benignStart": start_iso, "benignEnd": end_iso})

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._stop_event.set()
        self._trigger_event.set()
        for t in self._threads:
            t.join(timeout=8)

    def _run_benign_traffic(self) -> None:
        container = self._running["integration"]
        active_specs: list[dict[str, Any]] = [
            {"service": svc, "url": url, **ENDPOINT_REQUEST_OPTS.get(url, {})}
            for svc, url in self._traffic_targets
        ]
        probe = (
            "import base64, json, ssl, sys, urllib.request\n"
            "specs = json.loads(sys.argv[1])\n"
            "ctx_insec = ssl._create_unverified_context()\n"
            "out = []\n"
            "for sp in specs:\n"
            "    u = sp['url']\n"
            "    hdrs = dict(sp.get('headers') or {})\n"
            "    if sp.get('basicAuth'):\n"
            "        tok = base64.b64encode(sp['basicAuth'].encode()).decode()\n"
            "        hdrs['Authorization'] = 'Basic ' + tok\n"
            "    req = urllib.request.Request(u, headers=hdrs)\n"
            "    try:\n"
            "        kw = {'timeout': 3}\n"
            "        if sp.get('insecureTls'):\n"
            "            kw['context'] = ctx_insec\n"
            "        with urllib.request.urlopen(req, **kw) as r:\n"
            "            out.append([u, int(r.status)])\n"
            "    except Exception as e:\n"
            "        out.append([u, type(e).__name__])\n"
            "print(json.dumps(out))\n"
        )
        burst_no = 0
        gated = False
        while not self._stop_event.is_set():
            if not active_specs:
                return
            burst_no += 1
            try:
                res = subprocess.run(
                    ["docker", "exec", container, "python3", "-c", probe, json.dumps(active_specs)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=12,
                    check=False,
                )
                parsed: list[list[Any]] = []
                try:
                    parsed = json.loads(res.stdout.strip() or "[]")
                except json.JSONDecodeError:
                    parsed = []
                ok_200 = [pair[0] for pair in parsed if len(pair) == 2 and isinstance(pair[1], int) and 200 <= pair[1] < 300]
                non_200 = [pair for pair in parsed if not (len(pair) == 2 and isinstance(pair[1], int) and 200 <= pair[1] < 300)]

                # Burst-1 HTTP-200 gate: permanently prune any endpoint that does not return 2xx
                # so the stack NEVER receives accidental 401/404/TLS error storms.
                if not gated and parsed:
                    gated = True
                    ok_set = set(ok_200)
                    active_specs = [sp for sp in active_specs if sp["url"] in ok_set]
                    self._log(
                        "http200_gate",
                        {
                            "verifiedTargets": [sp["url"] for sp in active_specs],
                            "verifiedServices": sorted({sp["service"] for sp in active_specs}),
                            "prunedTargets": non_200,
                        },
                    )

                self._log(
                    "benign_http_burst",
                    {
                        "burst": burst_no,
                        "rc": res.returncode,
                        "ok200Count": len(ok_200),
                        "non200Count": len(non_200),
                        "sample": res.stdout.strip()[:280],
                    },
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._log("benign_http_error", {"burst": burst_no, "error": str(exc)[:160]})
            if self._stop_event.wait(2.0):
                return

    def _run_neighbor_restart(self) -> None:
        assert self._restart_target is not None
        svc, container = self._restart_target
        # Wait until trigger starts, then wait 1.5s so the restart lands cleanly inside trigger window
        self._trigger_event.wait(timeout=300)
        if self._stop_event.wait(1.5):
            return
        t0 = time.monotonic()
        self._log("neighbor_restart_start", {"service": svc, "container": container})
        try:
            res = subprocess.run(
                ["docker", "restart", "-t", "2", container],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=25,
                check=False,
            )
            self._log(
                "neighbor_restart_done",
                {
                    "service": svc,
                    "container": container,
                    "rc": res.returncode,
                    "elapsedSeconds": round(time.monotonic() - t0, 2),
                },
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._log("neighbor_restart_error", {"service": svc, "error": str(exc)[:160]})
