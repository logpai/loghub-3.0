"""Uniform isolated Docker bridge + tcpdump + frozen PEP 578 harness for held-out evaluation."""
import json
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
HOOK_DIR = BASE / "hook"
SINK_SCRIPT = BASE / "sink_server.py"
SINK_SCRIPT.write_text("""import http.server, json, os
LOG = os.environ.get("SINK_LOG", "/sink/hits.jsonl")
class H(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        rec = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body[:200]}
        with open(LOG, "a") as fh:
            fh.write(json.dumps(rec) + "\\n")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"HELD_OUT_SINK_MARKER")
    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    def log_message(self, *a): pass
http.server.HTTPServer(("0.0.0.0", 9999), H).serve_forever()
""")

def iso_now():
    return datetime.now(timezone.utc).isoformat()

def run_cmd(cmd, check=True, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)

class IsolatedRun:
    def __init__(self, scenario_id: str, channel: str, round_idx: int):
        self.scenario_id = scenario_id
        self.channel = channel
        self.round_idx = round_idx
        self.run_id = f"{scenario_id}__{channel}__r{round_idx}"
        self.run_dir = BASE / "runs" / scenario_id / f"{channel}_r{round_idx}"
        if self.run_dir.exists():
            shutil.rmtree(self.run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.net_name = f"ho-{scenario_id[:16]}-{channel[0]}{round_idx}"
        self.net_id = None
        self.bridge = None
        self.tcpdump = None
        self.containers = []
        self.markers = {"RUN_START": iso_now()}

    def start_network_and_capture(self):
        run_cmd(["docker", "network", "rm", self.net_name], check=False)
        res = run_cmd(["docker", "network", "create", self.net_name])
        self.net_id = res.stdout.strip()
        self.bridge = f"br-{self.net_id[:12]}"
        pcap = self.run_dir / "net-bridge.pcap"
        self.tcpdump = subprocess.Popen(
            ["tcpdump", "-i", self.bridge, "-s", "0", "-U", "-w", str(pcap)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(0.5)

    def start_sink(self):
        cname = f"{self.net_name}-sink"
        run_cmd(["docker", "rm", "-f", cname], check=False)
        (self.run_dir / "sink_hits.jsonl").write_text("")
        run_cmd([
            "docker", "run", "-d", "--rm", "--name", cname,
            "--network", self.net_name, "--network-alias", "sink",
            "-v", f"{SINK_SCRIPT}:/app/sink.py:ro",
            "-v", f"{self.run_dir}:/sink",
            "-e", "SINK_LOG=/sink/sink_hits.jsonl",
            "python:3.12-slim", "python3", "/app/sink.py"
        ])
        self.containers.append(cname)
        time.sleep(0.5)
        return cname

    def hook_mounts(self, service_name: str, py_ver: str = "3.12"):
        inv_file = self.run_dir / "invariants.jsonl"
        inv_file.write_text("")
        sp = f"/usr/local/lib/python{py_ver}/site-packages"
        return [
            "-v", f"{HOOK_DIR / '_oa_invariant_hook.py'}:{sp}/_oa_invariant_hook.py:ro",
            "-v", f"{HOOK_DIR / 'zz_oa_invariant_hook.pth'}:{sp}/zz_oa_invariant_hook.pth:ro",
            "-v", f"{self.run_dir}:/oa_out",
            "-e", "OA_INVARIANT_FILE=/oa_out/invariants.jsonl",
            "-e", f"OA_AGENT_TRACE_SERVICE={service_name}",
        ]

    def container_ip(self, cname: str) -> str:
        res = run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cname])
        return res.stdout.strip()

    def mark_trigger_start(self):
        time.sleep(1.0)
        self.markers["TRIGGER_START"] = iso_now()

    def mark_trigger_end(self):
        self.markers["TRIGGER_END"] = iso_now()
        time.sleep(1.5)

    def finish(self, meta_extra: dict):
        ip_map = {}
        for c in self.containers:
            try:
                ip = self.container_ip(c)
                if ip:
                    ip_map[ip] = c
            except Exception:
                pass
        if self.tcpdump:
            self.tcpdump.terminate()
            try:
                self.tcpdump.wait(timeout=5)
            except Exception:
                self.tcpdump.kill()
        for c in reversed(self.containers):
            run_cmd(["docker", "rm", "-f", c], check=False)
        if self.net_name:
            run_cmd(["docker", "network", "rm", self.net_name], check=False)
        meta = {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "channel": self.channel,
            "round": self.round_idx,
            "markers": self.markers,
            "container_ips": ip_map,
        }
        meta.update(meta_extra)
        (self.run_dir / "meta.json").write_text(json.dumps(meta, indent=2))
        return meta
