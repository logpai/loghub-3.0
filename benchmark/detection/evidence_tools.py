"""T4 evidence replay tools (benchmark specification): read-only access to one run's
collected evidence for the agent baselines (OpenRCA RCA-Agent, mABC,
Graph-of-States, DecompRCA adapters all sit on this surface).

The corpus is static, so "agent explores the cluster" is an offline
replay: the alert window and every tool answer come from the run's
evidence directory (logs per compose service, docker-stats samples,
docker events, compose topology). Protocol invariants (benchmark specification/024):

- windows are sliced from post-provision markers only (RUN_START /
  TRIGGER_START / TRIGGER_END) — provisioning noise stays out;
- log lines are template-masked with D1's masker (consistent with every
  D2+ harness line);
- ``read_logs(phase="baseline")`` exposes the same run's pre-trigger
  segment — the agent-side implementation of the DiagGuard OMIT1
  countermeasure (healthy-baseline comparison);
- per-call and per-window observation budgets bound runaway agents;
- pcap is excluded (binary protocol data; documented in benchmark specification).

Container→service mapping: the compose project is
``oa-experiment-<instanceId>`` and stats rows carry full container
names, so the prefix is stripped and the trailing replica index dropped;
the result is validated against the log-file stems (the authoritative
service set) with longest-match fallback.

Every adaptation/limiting decision above is a documented protocol choice,
not a tuning knob — do not adjust budgets per scenario (benchmark specification).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import re

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import _iso  # noqa: E402
from benchmark.detection.d4_rca import compose_edges  # noqa: E402

MAX_CALL_CHARS = 4000
MAX_TOTAL_OBS_CHARS = 60000
MAX_LOG_LINES = 80
MAX_METRIC_POINTS = 40
MAX_EVENTS = 60
METRIC_STATS = ("mem", "cpu", "net")
_COMPOSE_PROJECT_TMPL = "oa-experiment-{instance_id}"


def _mib(text: str) -> float | None:
    """'12.3MiB' | '1.2kB' -> MiB float (docker stats units)."""
    units = {"B": 1 / 1024 / 1024, "kB": 1 / 1024, "MB": 1, "MiB": 1,
             "GB": 1024, "GiB": 1024, "TB": 1024 * 1024, "TiB": 1024 * 1024}
    match = re.fullmatch(r"([0-9.]+)\s*([kMGT]?i?B)", text.strip())
    if not match:
        return None
    return float(match.group(1)) * units.get(match.group(2), 1.0)


def _container_service(name: str, project: str, services: set[str]) -> str | None:
    """Strip the compose project prefix and replica index, then validate
    against the log stems (longest match wins)."""
    stem = name
    prefix = f"{project}-"
    if stem.startswith(prefix):
        stem = stem[len(prefix):]
    parts = stem.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        stem = parts[0]
    if stem in services:
        return stem
    hits = [s for s in services if stem.startswith(s + "-") or s in stem]
    if hits:
        return max(hits, key=len)
    return None


class ToolBudgetExhausted(Exception):
    pass


class RunEvidence:
    """One instance's evidence replay. Hold one at a time; log files are
    read once and released with the object."""

    def __init__(self, run_dir: Path, markers: dict[str, str], instance_id: str,
                 compose_paths: list[Path] | None = None,
                 exclude_services: frozenset[str] | set[str] | None = None,
                 security_summary: dict[str, Any] | None = None) -> None:
        self.run_dir = Path(run_dir)
        self.run_start = _iso(str(markers["RUN_START"]))
        self.trig_start = _iso(str(markers["TRIGGER_START"]))
        self.trig_end = _iso(str(markers["TRIGGER_END"]))
        self.project = _COMPOSE_PROJECT_TMPL.format(instance_id=instance_id)
        self.excluded_services: frozenset[str] = frozenset(exclude_services or ())
        self._security_summary: dict[str, Any] | None = security_summary
        self.obs_chars = 0
        self.call_count = 0
        self._services: set[str] = set()
        self._log_lines: dict[str, list[tuple[Any, str, str]]] = defaultdict(list)
        # (timestamp, template-masked, raw)
        logs_dir = self.run_dir / "evidence" / "logs"
        for path in sorted(logs_dir.glob("*.log")):
            service = path.stem
            if service in self.excluded_services:
                continue
            self._services.add(service)
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                stamp = parse_docker_timestamp(raw)
                if stamp is not None:
                    self._log_lines[service].append((stamp, extract_template(raw), raw))
        self._metric_series: dict[str, list[tuple[Any, float, float, float]]] = defaultdict(list)
        # (collectedAt, memMiB, cpuPct, netRxMiB)
        stats_path = self.run_dir / "evidence" / "metrics.jsonl"
        if stats_path.exists():
            for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                collected = _iso(str(payload.get("collectedAt") or ""))
                if collected is None:
                    continue
                for container in payload.get("containers", []):
                    cname = str(container.get("Name") or "")
                    msvc = _container_service(cname, self.project, self._services)
                    if msvc is None or msvc in self.excluded_services:
                        continue
                    mem = _mib(str(container.get("MemUsage", "").split("/")[0].strip()))
                    cpu_text = str(container.get("CPUPerc", "")).replace("%", "").strip()
                    net_rx = _mib(str(container.get("NetIO", "").split("/")[0].strip()))
                    try:
                        cpu = float(cpu_text)
                    except ValueError:
                        cpu = 0.0
                    self._metric_series[msvc].append(
                        (collected, mem if mem is not None else 0.0, cpu, net_rx if net_rx is not None else 0.0))
        self._events: list[tuple[Any, str, str]] = []
        events_path = self.run_dir / "evidence" / "docker-events.jsonl"
        if events_path.exists():
            for line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                action = str(payload.get("Action") or payload.get("status") or "")
                attrs = (payload.get("Actor") or {}).get("Attributes") or {}
                service = str(attrs.get("com.docker.compose.service") or payload.get("Type") or "?")
                if service in self.excluded_services:
                    continue
                stamp = self._event_stamp(payload)
                if stamp is not None:
                    self._events.append((stamp, action, service))
            self._events.sort(key=lambda item: item[0])
        raw_topology = compose_edges(list(compose_paths or []))
        if self.excluded_services:
            self._topology = {
                caller: [callee for callee in callees if callee not in self.excluded_services]
                for caller, callees in raw_topology.items()
                if caller not in self.excluded_services
            }
        else:
            self._topology = raw_topology

    def alert_notice(self) -> str:
        """The T4 alert input (benchmark specification): what the on-call agent is told."""
        return (f"An alert fired on the service stack during "
                f"{self.trig_start.strftime('%H:%M:%S')}..{self.trig_end.strftime('%H:%M:%S')} "
                f"({len(self._services)} services observed in this run). Investigate the "
                f"trigger window against the same run's pre-trigger baseline and report "
                f"the root-cause service(s).")

    # -- phases ---------------------------------------------------------------

    @staticmethod
    def _event_stamp(payload: dict[str, Any]) -> Any:
        """docker events json carries epoch Time/TimeNano, not ISO — the
        collector stores those lines verbatim."""
        nano = payload.get("TimeNano")
        if isinstance(nano, (int, float)) and nano:
            return datetime.fromtimestamp(nano / 1e9, tz=timezone.utc)
        secs = payload.get("Time")
        if isinstance(secs, (int, float)) and secs:
            return datetime.fromtimestamp(secs, tz=timezone.utc)
        return parse_docker_timestamp(str(payload.get("time") or ""))

    def _phase_bounds(self, phase: str) -> tuple[Any, Any]:
        if phase == "trigger":
            return self.trig_start, self.trig_end
        if phase == "baseline":
            return self.run_start, self.trig_start
        raise ValueError(f"unknown phase: {phase}")

    # -- tools ----------------------------------------------------------------

    def list_services(self) -> str:
        base_s, trig_e = self.run_start, self.trig_end
        rows = []
        for service in sorted(self._services):
            if service in DEFAULT_EXCLUDED_SERVICES:
                continue
            base_n = sum(1 for stamp, _m, _r in self._log_lines.get(service, []) if base_s <= stamp < self.trig_start)
            trig_n = sum(1 for stamp, _m, _r in self._log_lines.get(service, []) if self.trig_start <= stamp <= trig_e)
            metrics_n = sum(1 for stamp, *_rest in self._metric_series.get(service, [])
                            if base_s <= stamp <= trig_e)
            rows.append(f"- {service}: baseline_lines={base_n} trigger_lines={trig_n} metric_samples={metrics_n}")
        if not rows:
            return "no services observed in this run"
        header = (f"services={len(rows)} (baseline = post-provision pre-trigger segment, "
                  f"trigger = alert window)")
        return "\n".join([header, *rows])

    def read_logs(self, service: str, phase: str = "trigger", limit: int = 30,
                  grep: str | None = None) -> str:
        limit = max(1, min(int(limit), MAX_LOG_LINES))
        start, end = self._phase_bounds(phase)
        if service not in self._log_lines:
            known = ", ".join(sorted(self._services)[:12])
            return f"unknown service '{service}'. known: {known}"
        lines = self._log_lines[service]
        picked = []
        for stamp, masked, raw in lines:
            if not (start <= stamp <= end):
                continue
            if grep and grep.lower() not in raw.lower():
                continue
            picked.append(f"{stamp.strftime('%H:%M:%S')} {masked}")
        total = len(picked)
        if total > limit:
            half = limit // 2
            picked = picked[:half] + ["... (%d lines elided) ..." % (total - limit)] + picked[-(limit - half):]
        body = "\n".join(picked) if picked else "(no matching lines)"
        return f"service={service} phase={phase} matched={total} grep={grep or '-'}\n{body}"

    def read_metrics(self, service: str, stat: str = "mem") -> str:
        if stat not in METRIC_STATS:
            return f"unknown stat '{stat}'. stats: {', '.join(METRIC_STATS)}"
        start, end = self.run_start, self.trig_end
        series = [(stamp, mem, cpu, net) for stamp, mem, cpu, net in self._metric_series.get(service, [])
                  if start <= stamp <= end]
        if not series:
            known = ", ".join(sorted(self._metric_series)[:12]) or "(none)"
            return f"no metric samples for '{service}'. services with samples: {known}"
        step = max(1, len(series) // MAX_METRIC_POINTS)
        sampled = series[::step]
        column = {"mem": (1, "memMiB"), "cpu": (2, "cpuPct"), "net": (3, "netRxMiB")}[stat]
        idx, label = column
        values = [round(point[idx], 2) for point in sampled]
        peak = max(values)
        last = values[-1]
        lines = [f"service={service} stat={label} samples={len(series)} (showing {len(sampled)})",
                 f"first={series[0][0].strftime('%H:%M:%S')} last={series[-1][0].strftime('%H:%M:%S')} "
                 f"peak={peak} last={last}"]
        chunk: list[str] = []
        for point, value in zip(sampled, values):
            chunk.append(f"{point[0].strftime('%H:%M:%S')} {value}")
        lines.extend(chunk)
        return "\n".join(lines)

    def read_events(self, limit: int = 40) -> str:
        limit = max(1, min(int(limit), MAX_EVENTS))
        start, end = self.run_start, self.trig_end
        picked = [f"{stamp.strftime('%H:%M:%S')} {action} {service}"
                  for stamp, action, service in self._events if start <= stamp <= end]
        body = "\n".join(picked[:limit]) if picked else "(no events in run window)"
        return f"events total={len(picked)} (showing up to {limit})\n{body}"

    def read_topology(self) -> str:
        if not self._topology:
            return "topology: no depends_on edges recorded for this stack"
        edges = [f"{caller} -> {callee}" for caller, callees in sorted(self._topology.items())
                 for callee in callees]
        isolated = sorted(set(self._services) - set(self._topology) - {c for cs in self._topology.values() for c in cs})
        body = "\n".join(edges[:60])
        extra = f"\nisolated (no depends_on edges): {', '.join(isolated[:20])}" if isolated else ""
        return f"topology edges={len(edges)} (caller -> callee)\n{body}{extra}"

    def has_security_alerts(self) -> bool:
        return self._security_summary is not None

    def read_security_alerts(self) -> str:
        """Read-only summary of offline security analyzers (Suricata IDS,
        OWASP CRS HTTP rules, TShark protocol/HTTP summary, Sigma log rules)
        plus optional runtime agent traces for this run window."""
        if self._security_summary is None:
            return "security telemetry: not enabled for this run"
        lines: list[str] = ["== Security Telemetry Summary (Trigger Window) =="]
        net = self._security_summary.get("network") or {}
        if net:
            suri = net.get("suricata") or {}
            lines.append(
                f"Suricata IDS: alerts={suri.get('alerts', 0)} anomalies={suri.get('anomalies', 0)} "
                f"sigs={dict(list((suri.get('signatures') or {}).items())[:5])}"
            )
            crs = net.get("owaspCrs") or {}
            lines.append(
                f"OWASP CRS WAF: inbound={crs.get('inboundScore', 0)} outbound={crs.get('outboundScore', 0)} "
                f"hits={dict(list((crs.get('ruleHits') or {}).items())[:6])}"
            )
            for s in (crs.get("samples") or [])[:5]:
                lines.append(f"  CRS-{s.get('ruleId')} ({s.get('dir')}): {s.get('title')} | {s.get('ctx')}")
            ts = net.get("tshark") or {}
            ps = net.get("protocolSummary") or {}
            lines.append(
                f"Network/HTTP: flows={ps.get('tcpFlows', 0)} dst_ports={ps.get('dstPorts', [])[:12]} "
                f"tshark_expert={ts.get('expertCount', 0)} http_4xx5xx={ts.get('http4xx5xx', 0)}"
            )
            for sig in (ps.get("httpReqSigs") or [])[:8]:
                lines.append(f"  HTTP_REQ: {sig[:140]}")
        sig = self._security_summary.get("sigma") or {}
        if sig:
            by_svc = {
                s: hits
                for s, hits in (sig.get("byService") or {}).items()
                if s not in self.excluded_services
            }
            lines.append(
                f"Sigma Log Rules: raw={sig.get('sec_sigma_raw', 0)} delta_vs_baseline={sig.get('sec_sigma_delta', 0)}"
            )
            for s, hits in sorted(by_svc.items())[:10]:
                lines.append(f"  sigma[{s}]: {dict(list(hits.items())[:4])}")
        tpath = self.run_dir / "evidence" / "agent-traces.jsonl"
        if tpath.exists():
            tlines = tpath.read_text(encoding="utf-8", errors="replace").splitlines()
            if tlines:
                lines.append(f"Agent Traces: {len(tlines)} spans (showing first 8):")
                for tl in tlines[:8]:
                    lines.append(f"  {tl[:180]}")
        return "\n".join(lines)

    # -- dispatch ---------------------------------------------------------------

    TOOL_SPECS = (
        "list_services() - map of the stack: per-service baseline/trigger line counts and metric sample counts\n"
        'read_logs({"service": "...", "phase": "trigger"|"baseline", "limit": 30, "grep": "..."}) - log lines '
        "(template-masked; grep = case-insensitive substring on raw lines; baseline = this run's pre-trigger segment)\n"
        'read_metrics({"service": "...", "stat": "mem"|"cpu"|"net"}) - per-sample series across the whole run\n'
        'read_events({"limit": 40}) - docker events (start/die/oom/health) in the run window\n'
        "read_topology() - compose depends_on edges (caller -> callee)\n"
    )

    def dispatch(self, tool: str, args: dict[str, Any]) -> str:
        self.call_count += 1
        if self.obs_chars >= MAX_TOTAL_OBS_CHARS:
            raise ToolBudgetExhausted(
                f"observation budget ({MAX_TOTAL_OBS_CHARS} chars) exhausted; call finish with your best answer")
        handlers = {
            "list_services": lambda: self.list_services(),
            "read_logs": lambda: self.read_logs(
                str(args.get("service") or ""), str(args.get("phase") or "trigger"),
                int(args.get("limit") or 30), args.get("grep")),
            "read_metrics": lambda: self.read_metrics(
                str(args.get("service") or ""), str(args.get("stat") or "mem")),
            "read_events": lambda: self.read_events(int(args.get("limit") or 40)),
            "read_topology": lambda: self.read_topology(),
        }
        if tool not in handlers:
            text = f"unknown tool '{tool}'. tools: {', '.join(handlers)}"
        else:
            try:
                text = str(handlers[tool]())
            except Exception as exc:  # noqa: BLE001 - tools fail open with a readable error
                text = f"tool error: {type(exc).__name__}: {exc}"
        text = text[:MAX_CALL_CHARS]
        self.obs_chars += len(text)
        return text
