"""Live mode of the wire monitor: attach to every run's service bridge as it appears.

For each Docker network whose name ends in ``_oa-internal``, the monitor maps
container IPs to compose services from the orchestrator (``docker network
inspect``), starts a line-buffered ``tshark`` on the bridge, rebuilds HTTP
transactions as responses arrive and feeds them to a per-network Monitor.
Each alert records the wall-clock time at which it was raised and the capture
time of the response that completed the violating transaction, so the
difference is the monitor's end-to-end detection lag.

Usage: python3 -m invmon.live <repo> <out-dir> [--suffix _oa-internal] [--poll 1.0]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import threading
import time
from pathlib import Path

from .invariants import WRITE, Monitor
from .policy import build_policy
from .wire import FIELDS, Txn, _body, _first, _headers

_LOCK = threading.Lock()


def _networks(suffix: str) -> list[str]:
    out = subprocess.run(["docker", "network", "ls", "--format", "{{.Name}}"], capture_output=True, text=True).stdout
    return [n for n in out.split() if n.endswith(suffix)]


def _inspect(net: str, tries: int = 10) -> tuple[str, dict[str, str]]:
    info: dict = {}
    for _ in range(tries):
        raw = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True).stdout
        try:
            lst = json.loads(raw or "[]")
        except ValueError:
            lst = []
        if lst:
            info = lst[0]
            break
        time.sleep(1.0)
    if not info:
        raise RuntimeError(f"network {net} not inspectable")
    bridge = (info.get("Options") or {}).get("com.docker.network.bridge.name") or "br-" + info.get("Id", "")[:12]
    names: dict[str, str] = {}
    for c in (info.get("Containers") or {}).values():
        ip = (c.get("IPv4Address") or "").split("/")[0]
        cname = c.get("Name") or ""
        if ip and cname:
            names[ip] = cname
    return bridge, names


def _service_of(container: str, project: str) -> str:
    """Compose container name <project>-<service>-<n> -> service."""
    base = container[len(project) + 1:] if container.startswith(project + "-") else container
    parts = base.rsplit("-", 1)
    return parts[0] if len(parts) == 2 and parts[1].isdigit() else base


class NetWatch(threading.Thread):
    def __init__(self, net: str, suffix: str, policy_root: Path, out_dir: Path):
        super().__init__(daemon=True)
        self.net, self.out = net, out_dir / f"{net}.alerts.jsonl"
        self.project = net[: -len(suffix)]
        self.mon = Monitor(build_policy(policy_root))
        self.names: dict[str, str] = {}
        self.pending: dict[str, Txn] = {}
        # service egress held while a client configuration write that names it is in flight;
        # it is judged when that write's outcome is known (same semantics as replay)
        self.deferred: dict[str, list[Txn]] = {}
        self.n_txn = 0
        self.lags: list[float] = []

    def _refresh_names(self) -> None:
        _, raw = _inspect(self.net)
        self.names = {ip: _service_of(c, self.project) for ip, c in raw.items()}

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:  # recorded; the supervisor re-attaches while the network exists
            with _LOCK, (self.out.parent / "errors.jsonl").open("a") as fh:
                fh.write(json.dumps({"network": self.net, "error": repr(exc)[:300], "wall_t": time.time()}) + "\n")

    def _run(self) -> None:
        bridge, _ = _inspect(self.net)
        self._refresh_names()
        cmd = ["tshark", "-l", "-n", "-i", bridge, "-Y", "http", "-T", "ek",
               "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "http.desegment_body:TRUE"]
        for f in FIELDS:
            cmd += ["-e", f]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        last_refresh = time.time()
        assert proc.stdout is not None
        for line in proc.stdout:
            if not line.startswith('{"timestamp"') and '"layers"' not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            L = {k.replace("_", "."): v for k, v in (rec.get("layers") or {}).items()}
            if time.time() - last_refresh > 5:
                self._refresh_names()
                last_refresh = time.time()
            self._handle(L)
        proc.wait()

    def _handle(self, L: dict) -> None:
        num = _first(L.get("frame.number"))
        t = float(_first(L.get("frame.time.epoch") or L.get("frame.time_epoch")) or 0)
        if L.get("http.request.method"):
            self.pending[num] = Txn(
                t_req=t, t_resp=None, stream=_first(L.get("tcp.stream")), src=_first(L.get("ip.src")),
                dst=_first(L.get("ip.dst")), dport=int(_first(L.get("tcp.dstport")) or 0),
                method=_first(L.get("http.request.method")), uri=_first(L.get("http.request.uri")),
                host=_first(L.get("http.host")), req_headers=_headers(L.get("http.request.line")),
                req_body=_body(L.get("http.file.data")))
            if len(self.pending) > 5000:
                for k in list(self.pending)[:1000]:
                    del self.pending[k]
        elif L.get("http.response.code"):
            tx = self.pending.pop(_first(L.get("http.request.in")), None)
            if tx is None:
                return
            tx.t_resp = t
            tx.status = int(_first(L.get("http.response.code")) or 0)
            tx.resp_headers = _headers(L.get("http.response.line"))
            tx.resp_body = _body(L.get("http.file.data"))
            req_num = _first(L.get("http.request.in"))
            hold = self._inflight_write_for(tx)
            if hold is not None:
                self.deferred.setdefault(hold, []).append(tx)
                return
            self._feed(tx)
            for later in self.deferred.pop(req_num, []):
                self._feed(later)

    def _is_client(self, ip: str) -> bool:
        n = self.names.get(ip)
        return n is None or n in self.mon.P.clients

    def _inflight_write_for(self, tx: Txn) -> str | None:
        if self._is_client(tx.src):
            return None
        host = tx.host.split(":")[0]
        cands = {host, self.names.get(tx.dst, ""), tx.dst} - {""}
        for num, w in self.pending.items():
            if w.method in WRITE and self._is_client(w.src) and w.t_req <= tx.t_req and \
                    any(f"{c}:{tx.dport}" in w.req_body or f"//{c}/" in w.req_body for c in cands):
                return num
        return None

    def _feed(self, tx: Txn) -> None:
        before = len(self.mon.alerts)
        self.mon.feed(tx, self.names)
        self.n_txn += 1
        now = time.time()
        for a in self.mon.alerts[before:]:
            rec = {"network": self.net, "inv": a.invariant, "svc": a.service, "detail": a.detail,
                   "ctx": a.context, "violating_resp_capture_t": tx.t_resp, "alert_wall_t": now,
                   "lag_s": now - (tx.t_resp or now)}
            with _LOCK, self.out.open("a") as fh:
                fh.write(json.dumps(rec) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("out")
    ap.add_argument("--suffix", default="_oa-internal")
    ap.add_argument("--poll", type=float, default=1.0)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    seen: dict[str, NetWatch] = {}
    done: set[str] = set()
    while True:
        for net in _networks(a.suffix):
            if net not in seen and net not in done:
                w = NetWatch(net, a.suffix, Path(a.repo), out)
                seen[net] = w
                w.start()
                with (out / "attached.jsonl").open("a") as fh:
                    fh.write(json.dumps({"network": net, "attached_wall_t": time.time()}) + "\n")
        present = set(_networks(a.suffix))
        for net, w in list(seen.items()):
            if not w.is_alive():
                with (out / "finished.jsonl").open("a") as fh:
                    fh.write(json.dumps({"network": net, "txn": w.n_txn, "finished_wall_t": time.time(),
                                         "still_present": net in present}) + "\n")
                del seen[net]
                if net not in present:
                    done.add(net)        # otherwise re-attached on the next poll
        time.sleep(a.poll)


if __name__ == "__main__":
    raise SystemExit(main())
