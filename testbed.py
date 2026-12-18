#!/usr/bin/env python3
"""Start or inspect an isolated Atrium reference deployment with Dify and local Ollama."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent
ATRIUM = ROOT / "atrium"
RUNTIME = ROOT / ".runtime" / "testbed"
PROJECT = "loghub3-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
PROFILE = "k8s-lab-llm-reference"
MODEL = "qwen2.5-0.5b-instruct-q4-k-m"
FIRST_PARTY = ("integration", "agent-control", "llm-gateway")
OVERLAYS = ("stack.yaml", "testbed.override.yaml")


def environment():
    # Do not inherit an experiment target, Compose override, image or external provider.
    for name in list(os.environ):
        if name.startswith(("OA_", "COMPOSE_")) or name.endswith("_IMAGE"):
            del os.environ[name]
    os.environ.update(
        OA_STACK_PROJECT=PROJECT,
        OA_STACK_PROFILE=PROFILE,
        OA_STACK_RUNTIME=str(RUNTIME),
        OA_STACK_ENV=str(RUNTIME / "stack.env"),
        OA_STACK_IMAGE_ENV=str(RUNTIME / "images.env"),
        OA_STACK_LOCK=str(RUNTIME / "reference.yaml"),
        OA_STACK_COMPOSE_FILES=os.pathsep.join(str(ATRIUM / "deploy/compose" / f) for f in OVERLAYS),
        OA_LLM_ENV=str(RUNTIME / "model.env"),
    )


def mirror_host():
    mirror = os.environ.get("LOGHUB_PYPI_MIRROR")
    if mirror and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", mirror):
        raise ValueError("Use a hostname without a scheme or path for LOGHUB_PYPI_MIRROR.")
    return mirror


def ensure_yaml():
    """Keep the interactive dependency out of the reader and the system Python."""
    if importlib.util.find_spec("yaml") is not None:
        return
    python = RUNTIME / "venv/bin/python"
    if Path(sys.prefix) == RUNTIME / "venv":
        raise SystemExit("PyYAML is missing from the testbed environment.")
    if (
        not python.exists()
        or subprocess.run([str(python), "-c", "import yaml"], stderr=subprocess.DEVNULL).returncode
    ):
        mirror = mirror_host()
        index = ["--index-url", f"https://{mirror}/simple"] if mirror else []
        if importlib.util.find_spec("ensurepip") is not None:
            subprocess.run([sys.executable, "-m", "venv", str(RUNTIME / "venv")], check=True)
            install = [str(python), "-m", "pip", "install"]
        elif shutil.which("uv"):
            if not python.exists():
                subprocess.run(
                    ["uv", "venv", "--python", sys.executable, str(RUNTIME / "venv")], check=True
                )
            install = ["uv", "pip", "install", "--python", str(python)]
        else:
            raise RuntimeError("Install Python's venv support, uv or PyYAML and retry.")
        subprocess.run([*install, *index, "--only-binary=:all:", "PyYAML==6.0.3"], check=True)
    os.execv(str(python), [str(python), str(ROOT / "testbed.py"), *sys.argv[1:]])


def prepare():
    # The release runs catalogued images. No upstream source checkout is built or mounted.
    profiles = runpy.run_path(str(ATRIUM / "tools/profilectl"))
    run_id = str(uuid.uuid5(uuid.NAMESPACE_URL, PROJECT))
    path, lock = profiles["render"](
        PROFILE, target=None, fault_type=None, run_id=run_id, output=RUNTIME / "reference.yaml"
    )
    spec = lock["spec"]
    if lock["metadata"]["status"] != "ready" or spec["target"] or spec["fault"]:
        raise ValueError("Reference profile unavailable. " + " ".join(spec["blockers"]))
    for name, record in spec["components"].items():
        if (
            record["channel"] != "referenceFixed"
            or not record["image"]
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", record["digest"] or "")
        ):
            raise ValueError(f"Expected a pinned reference image for {name}")
    path.chmod(0o644)
    profiles["render_image_environment"](lock, RUNTIME / "images.env")
    stack = runpy.run_path(str(ATRIUM / "tools/stackctl"))
    model = stack["read_env"](ATRIUM / ".env.llm.example")
    model.update(
        OA_LLM_ACTIVE_APPLICATION="dify",
        OA_LLM_DEFAULT_APPLICATION="dify",
        OA_LLM_PROVIDER="ollama",
        OA_LLM_API_BASE_URL="http://ollama:11434",
        OA_LLM_API_KEY="",
        OA_MGMT_SUBNET=profiles["run_management_subnet"](run_id),
    )
    stack["write_private"](RUNTIME / "model.env", "".join(f"{k}={v}\n" for k, v in model.items()))
    values = stack["configure_runtime"]()
    prefix = stack["compose_prefix"]()
    for profile in stack["enabled_compose_profiles"]():
        prefix.extend(["--profile", profile])
    config = json.loads(subprocess.check_output([*prefix, "config", "--format", "json"]))
    validate_services(config["services"])
    return stack, values, prefix


def validate_services(services):
    if not {"dify", "ollama", *FIRST_PARTY} <= services.keys():
        raise ValueError("Incomplete interactive deployment")
    for name, service in services.items():
        if (
            service.get("ports")
            or service.get("network_mode") == "host"
            or service.get("privileged")
            or any(
                str(mount.get("source", "")).endswith("/docker.sock")
                for mount in service.get("volumes", [])
            )
        ):
            raise ValueError(f"Unexpected host access for {name}")
        image = service["image"]
        if name in FIRST_PARTY or name in {"agent-control-data-init", "llm-gateway-data-init"}:
            if image != f"{PROJECT}-{name.removesuffix('-data-init')}:local":
                raise ValueError(f"Unexpected local image for {name}")
        elif not re.search(r"@sha256:[0-9a-f]{64}$", image):
            raise ValueError(f"Unpinned image for {name}")


def build_args():
    mirror = mirror_host()
    if not mirror:
        return []
    return [
        "--build-arg",
        f"LOGHUB_PYPI_MIRROR={mirror}",
        "--build-arg",
        f"UV_DEFAULT_INDEX=https://{mirror}/simple",
    ]


def start():
    from atrium.tools.modelctl_lib.core import ModelLockManager

    print("Preparing the Atrium reference deployment...", flush=True)
    stack, values, prefix = prepare()
    print("Checking Qwen2.5 0.5B and downloading missing files (up to 398 MB)...", flush=True)
    models = ModelLockManager(ATRIUM)
    errors = models.acquire(MODEL) or models.validate()
    if errors:
        raise ValueError("; ".join(errors))
    subprocess.run([*prefix, "build", *build_args(), *FIRST_PARTY], check=True)
    print("Starting the core services and Dify...", flush=True)
    subprocess.run(
        [*prefix, "up", "--detach", "--no-build", "--wait", "--wait-timeout", "900"], check=True
    )
    try:
        stack["initialize"](values)
    except SystemExit:
        # Admin requests can include credentials in the subprocess arguments.
        raise RuntimeError(
            "Initialization failed. Check the Nextcloud and APISIX logs and retry."
        ) from None
    stack["verify"]()
    health()
    print("Ready. Use python3 testbed.py status or python3 testbed.py down.")


def containers():
    data = subprocess.check_output(
        [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={PROJECT}",
            "--format",
            '{{.Label "com.docker.compose.service"}}\t{{.ID}}\t{{.Status}}',
        ],
        text=True,
    )
    return {
        name: (cid, status)
        for name, cid, status in (line.split("\t", 2) for line in data.splitlines())
    }


def container(service):
    active = containers()
    if service not in active:
        raise ValueError(f"{service} is not running. Check python3 testbed.py status.")
    return active[service][0]


def stats():
    """Return a single CPU and memory snapshot for this checkout's services."""
    names = {cid: name for name, (cid, _) in containers().items()}
    if not names:
        # With no IDs Docker would report unrelated containers on the host.
        return {}
    output = subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *names], text=True
    )
    return {
        names[row["ID"]]: {"cpu": row["CPUPerc"], "memory": row["MemUsage"]}
        for row in map(json.loads, output.splitlines())
        if row["ID"] in names
    }


# These calls stay on the internal Compose network. No arbitrary URL or shell is accepted.
CHECK = """
import json, urllib.error, urllib.request
checks = {
    "dify": "http://dify:5001/health",
    "integration": "http://integration:8080/health/live",
    "llm-gateway": "http://llm-gateway:8080/health/live",
    "agent-control": "http://agent-control:8080/health/ready",
    "ollama": "http://ollama:11434/api/tags",
    "prometheus": "http://prometheus:9090/-/ready",
}
result = {}
for name, url in checks.items():
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            result[name] = r.status
    except urllib.error.HTTPError as error:
        result[name] = error.code
    except OSError:
        result[name] = None
print(json.dumps(result, sort_keys=True))
"""
ASK = """
import json, sys, urllib.request
body = json.dumps(dict(model="qwen2.5:0.5b-instruct-q4_K_M", prompt=sys.stdin.read(),
                       stream=False, options={"num_predict":128})).encode()
req = urllib.request.Request("http://ollama:11434/api/generate", body, {"Content-Type":"application/json"})
with urllib.request.urlopen(req, timeout=180) as r:
    print(json.load(r)["response"])
"""


def request(code, payload=""):
    return subprocess.check_output(
        ["docker", "exec", "-i", container("integration"), "python", "-c", code],
        input=payload,
        text=True,
        timeout=210,
    )


def health():
    result = json.loads(request(CHECK))
    print(json.dumps(result, sort_keys=True))
    if not all(status == 200 for status in result.values()):
        raise ValueError("Some services are not ready. Check python3 testbed.py status.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("up", help="Start the interactive deployment")
    sub.add_parser("status", help="Show live services as JSON")
    sub.add_parser("stats", help="Show live CPU and memory usage as JSON")
    sub.add_parser("check", help="Query service health over the internal network")
    sub.add_parser("ask", help="Send a prompt to local Ollama").add_argument("prompt")
    sub.add_parser("logs", help="Read the last 50 log lines").add_argument("service")
    sub.add_parser("down", help="Stop this deployment and preserve its data volumes")
    args = parser.parse_args()
    environment()
    os.chdir(ATRIUM)
    try:
        if args.command == "up":
            subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(["docker", "compose", "version"], check=True)
            RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
            ensure_yaml()
            start()
        elif args.command == "status":
            print(
                json.dumps(
                    {name: status for name, (_, status) in containers().items()}, sort_keys=True
                )
            )
        elif args.command == "stats":
            print(json.dumps(stats(), sort_keys=True))
        elif args.command == "check":
            health()
        elif args.command == "ask":
            print(request(ASK, args.prompt).strip())
        elif args.command == "logs":
            subprocess.run(["docker", "logs", "--tail", "50", container(args.service)], check=True)
        elif args.command == "down":
            if not (RUNTIME / "stack.env").exists():
                print("No deployment in this checkout.")
                return
            ensure_yaml()
            stack = runpy.run_path(str(ATRIUM / "tools/stackctl"))
            subprocess.run(
                [*stack["compose_prefix"](), "--profile", "*", "down", "--remove-orphans"],
                check=True,
            )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, SystemExit) as e:
        message = str(e)
        if isinstance(e, subprocess.CalledProcessError):
            message = f"{e.cmd[0]} exited with status {e.returncode}. See the output above."
        if args.command == "up":
            message += (
                "\nInspect with python3 testbed.py status or clean up with python3 testbed.py down."
            )
        parser.exit(1, f"Testbed error: {message}\n")


if __name__ == "__main__":
    main()
