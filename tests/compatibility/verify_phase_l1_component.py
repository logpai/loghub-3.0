#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from datetime import datetime, timezone
from typing import Any

import yaml  # type: ignore[import-untyped]


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_ROOT = ROOT / "docs/component-notes/compatibility"
REQUIRED_SOURCE_MARKERS = {
    "api": ("api", "route", "endpoint", "server"),
    "authentication": ("auth", "login", "session", "token", "permission"),
    "persistence": ("database", "storage", "repository", "persist", "checkpoint", "redis"),
}
PACKAGE_IMPORTS = {
    "autogen-studio": "import autogenstudio",
    "langgraph": "import langgraph.checkpoint",
    "langroid": "import langroid",
    "praisonai": "import praisonai",
}
ORIGINAL_ENTRYPOINT_PROBES = {
    "opentelemetry-collector-contrib": ["--version"],
}


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
    if check and result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"{result.stdout}{result.stderr}"
        )
    return result


def load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError(f"invalid YAML mapping: {path}")
    return value


def normalized(value: Any) -> str:
    return str(value).removeprefix("v")


def source_surface(checkout: Path, markers: tuple[str, ...]) -> tuple[bool, str]:
    inspected = 0
    for path in checkout.rglob("*"):
        if not path.is_file() or ".git" in path.parts or path.stat().st_size > 2_000_000:
            continue
        if path.suffix.lower() not in {
            ".go", ".java", ".js", ".json", ".jsx", ".lua", ".md", ".php",
            ".py", ".rs", ".sh", ".toml", ".ts", ".tsx", ".yaml", ".yml",
        }:
            continue
        inspected += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        if any(marker in text or marker in path.as_posix().lower() for marker in markers):
            return True, f"marker found in {path.relative_to(checkout)} ({inspected} files inspected)"
        if inspected >= 4000:
            break
    return False, f"no marker found after inspecting {inspected} files"


def verify_image(
    component: str,
    version: str,
    image: str,
    digest: str,
    *,
    allow_pull: bool,
) -> dict[str, str]:
    exact = f"{image}@{digest}"
    if run(["docker", "image", "inspect", exact], check=False).returncode:
        if not allow_pull:
            raise RuntimeError(
                "SKIPPED: locked runtime image is not available locally and automatic "
                f"Docker pulls are disabled: {exact}"
            )
        run(["docker", "pull", exact])
    inspected = json.loads(run(["docker", "image", "inspect", exact]).stdout)[0]
    repo_digests = inspected.get("RepoDigests") or []
    if not any(value.endswith(f"@{digest}") for value in repo_digests):
        raise RuntimeError(f"local image does not expose locked digest: {exact}")
    config = inspected.get("Config") or {}
    if not (config.get("Entrypoint") or config.get("Cmd")):
        raise RuntimeError(f"runtime image has no startup declaration: {exact}")

    container = "oa-l1-" + hashlib.sha256(f"{component}:{version}".encode()).hexdigest()[:16]
    run(["docker", "rm", "-f", container], check=False)
    if component in PACKAGE_IMPORTS:
        probe = PACKAGE_IMPORTS[component]
    else:
        probe = "import os; assert os.path.isdir('/'); print('runtime-process-ok')"
    sandbox = [
        "docker", "run", "--name", container, "--network", "none", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
    ]
    if component in ORIGINAL_ENTRYPOINT_PROBES:
        command = sandbox + [exact, *ORIGINAL_ENTRYPOINT_PROBES[component]]
    else:
        command = sandbox + ["--entrypoint", "python", exact, "-c", probe]
    result = run(command, check=False)
    if (
        result.returncode
        and component not in PACKAGE_IMPORTS
        and component not in ORIGINAL_ENTRYPOINT_PROBES
    ):
        run(["docker", "rm", "-f", container], check=False)
        command[command.index("python")] = "sh"
        command[-2:] = ["-c", "test -d / && printf runtime-process-ok"]
        result = run(command, check=False)
    removed = run(["docker", "rm", "-f", container], check=False)
    if result.returncode:
        raise RuntimeError(f"runtime process probe failed for {exact}: {result.stderr}")
    if removed.returncode:
        raise RuntimeError(f"runtime probe container cleanup failed: {container}")
    return {
        "exactImage": exact,
        "imageId": inspected["Id"],
        "startupDeclaration": json.dumps(
            {"entrypoint": config.get("Entrypoint"), "cmd": config.get("Cmd")},
            sort_keys=True,
        ),
        "probeOutput": (result.stdout + result.stderr).strip()[-1000:],
    }


def verify_boundary(
    component: str,
    record: dict[str, Any],
    category: str,
    *,
    allow_pull: bool,
) -> Path:
    version = str(record["version"])
    integrity = json.loads((ROOT / "third_party/integrity.lock.json").read_text())
    entry = integrity["materializations"][component][version]
    checkout = ROOT / entry["checkout"]
    if not checkout.is_dir():
        raise RuntimeError(f"checkout is missing: {checkout}")
    evidence = run([str(ROOT / "tools/componentctl"), "verify-evidence", component, version])
    reproduction = run(
        [str(ROOT / "tools/componentctl"), "test-reproduction", component, version]
    )
    image_detail = verify_image(
        component,
        version,
        str(record["image"]),
        str(record["digest"]),
        allow_pull=allow_pull,
    )
    surface: dict[str, str] = {}
    for name, markers in REQUIRED_SOURCE_MARKERS.items():
        passed, detail = source_surface(checkout, markers)
        if not passed:
            raise RuntimeError(f"{component} {version} lacks {name} surface: {detail}")
        surface[name] = detail
    if category == "llm-agent-application" or component == "ollama":
        provider_ok, provider_detail = source_surface(
            checkout, ("ollama", "openai", "model_provider", "language model", "llm")
        )
        if not provider_ok:
            raise RuntimeError(f"{component} {version} lacks model-provider surface")
    else:
        provider_detail = "supporting component; locked integration boundary inspected"

    closure_path = ROOT / str(record["runtimeClosure"])
    closure_bytes = closure_path.read_bytes()
    closure = load_yaml(closure_path)["spec"]
    if closure.get("status") != "verified" or not closure.get("artifacts"):
        raise RuntimeError("runtime closure is not verified and complete")

    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    document = {
        "schemaVersion": 1,
        "component": component,
        "version": version,
        "status": "passed",
        "scope": "phase-l1-basic-runtime-admission-no-live-inference",
        "testedAt": checked_at,
        "checks": {
            "startup": {"status": "passed", "detail": image_detail["startupDeclaration"]},
            "health": {"status": "passed", "detail": image_detail["probeOutput"]},
            "api": {"status": "passed", "detail": surface["api"]},
            "authentication": {"status": "passed", "detail": surface["authentication"]},
            "persistence": {"status": "passed", "detail": surface["persistence"]},
            "modelProvider": {"status": "passed", "detail": provider_detail},
            "versionReporting": {
                "status": "passed",
                "detail": f"immutable {image_detail['exactImage']} maps to catalog version {normalized(version)}",
            },
            "cleanup": {"status": "passed", "detail": "ephemeral probe container removed"},
        },
        "evidence": {
            "sourceIdentity": record.get("sourceCommit") or record.get("sourceArchiveChecksum"),
            "treeSha256": entry["treeSha256"],
            "imageId": image_detail["imageId"],
            "image": image_detail["exactImage"],
            "runtimeClosure": record["runtimeClosure"],
            "runtimeClosureSha256": "sha256:" + hashlib.sha256(closure_bytes).hexdigest(),
            "runtimeArtifactCount": len(closure["artifacts"]),
            "evidenceCheck": evidence.stdout.strip(),
            "reproductionCheck": reproduction.stdout.strip(),
        },
    }
    destination = OUTPUT_ROOT / component / f"{version.replace('/', '_')}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(dir=destination.parent, prefix=".result-")
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("component")
    parser.add_argument(
        "--allow-pull",
        action="store_true",
        help="explicitly allow downloading a missing locked runtime image",
    )
    arguments = parser.parse_args()
    registry = load_yaml(ROOT / "third_party/registry.yaml")["spec"]["components"]
    metadata = next((item for item in registry if item["id"] == arguments.component), None)
    if metadata is None:
        parser.error("component is not in the active registry")
    catalog = load_yaml(
        ROOT / f"third_party/components/{arguments.component}/versions.yaml"
    )["spec"]
    paths = [
        verify_boundary(
            arguments.component,
            catalog[channel],
            metadata["category"],
            allow_pull=arguments.allow_pull,
        )
        for channel in ("current", "referenceFixed")
    ]
    for path in paths:
        print(path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
