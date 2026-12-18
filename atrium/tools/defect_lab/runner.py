"""Differential defect-scenario runner for the Defect Scenario Lab (Phase D1).

Guarantees implemented here:

- manifests are validated against the DefectScenario contract and may never
  carry commands, SQL, URLs, or code — behavior lives in registered executors;
- each channel runs in a killed-on-timeout subprocess with fresh
  scenario-scoped state and a hard output quota;
- evidence is redacted (manifest patterns plus built-in secret patterns),
  hashed, and schema-checked before it is kept;
- cleanup is verified (state directory removed, no unexpected run artifacts)
  and an unchanged source-integrity digest is re-checked after execution;
- `run_comparison` executes the vulnerable and reference-fixed channels
  sequentially on the same manifest bytes and records one comparison
  manifest.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid

import yaml

from .chaos import CHAOS_ENV, WORKLOAD_ENV, ChaosController, ChaosSpecError, parse_spec
from .collector import COLLECT_ENV, RunCollector
from .executors import REGISTRY
from .schema import validate as validate_against_schema


ROOT = Path(__file__).resolve().parents[2]
PROFILECTL = ROOT / "tools" / "profilectl"
SCHEMA_DIR = ROOT / "contracts" / "experiments"
CATALOG_DIR = ROOT / "security-lab" / "catalog"
PLAN_PATH = ROOT / "security-lab" / "triggerability-plan.yaml"
DEFECT_CATALOG_PATH = ROOT / "security-lab" / "expected-vulnerabilities.yaml"
LOCK_PATH = ROOT / "third_party" / "versions.lock.yaml"
INTEGRITY_PATH = ROOT / "third_party" / "integrity.lock.json"
RUN_ROOT = ROOT / ".runtime" / "defect-runs"
DEFECTCTL = ROOT / "tools" / "defectctl"
DEFAULT_APPROVAL_DIR = ROOT / "security-lab" / "approvals"
TEST_EXECUTOR_ENV = "OA_DEFECT_ALLOW_TEST_EXECUTORS"
APPROVAL_DIR_ENV = "OA_DEFECT_APPROVAL_DIR"
LIVE_ENV = "OA_DEFECT_ALLOW_LIVE"
RUNTIME_CONTEXT_ENV = "OA_DEFECT_RUNTIME_CONTEXT"
FIXTURE_MAX_BYTES = 16384
PROVISION_TIMEOUT_SECONDS = 1800


def _run_etcd_data_dir_permissions_diagnostic(project: str) -> dict[str, str]:
    """CVE-2020-15113 diagnostic: etcd must refuse a world-readable data dir.

    Weaken the data directory permission, force the etcd process to exit so
    the container restart policy relaunches it, then observe: the vulnerable
    3.4.9 server starts regardless and keeps the weak permission, while the
    fixed 3.4.10 server runs TouchDirAll's CheckDirPermission and refuses to
    start until the directory is secured again.
    """
    container = f"{project}-etcd-1"

    def run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "exec", container, *cmd],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )

    run(["sh", "-c", "chmod 755 /etcd-data"])
    run(["sh", "-c", "kill $(pidof etcd)"])
    healthy = False
    deadline = time.time() + 120
    while time.time() < deadline:
        result = run(["/usr/local/bin/etcdctl", "endpoint", "health"], timeout=20)
        if result.returncode == 0:
            healthy = True
            break
        time.sleep(5)
    mode_result = run(["stat", "-c", "%a", "/etcd-data"])
    mode = mode_result.stdout.strip() if mode_result.returncode == 0 else "unknown"
    refused = (not healthy) or mode in ("755", "775")
    return {
        "data_dir_mode": mode,
        "server_refused_insecure_dir": "true" if refused else "false",
    }


def _run_etcd_compaction_retention_drill(project: str) -> dict[str, str]:
    """Compaction-retention drill (etcd-gateway-self-endpoint replacement defect).

    Launches a second, disposable etcd process inside the per-run etcd
    container with `--auto-compaction-mode revision --auto-compaction-retention=-1`.
    3.4.9 parses the negative revision retention without a sign check and serves
    with the misconfiguration silently accepted; 3.4.10 (commit 05c441f9) rejects
    the value at startup ("error parsing CompactionRetention") and exits. The
    primary server is untouched — the drill runs on separate ports with its own
    data dir, and both the process and its state are removed afterwards.
    """
    container = f"{project}-etcd-1"

    def run(command: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "exec", container, *command],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )

    drill_command = (
        "etcd --auto-compaction-mode revision --auto-compaction-retention=-1 "
        "--data-dir /tmp/oalab-compaction-drill --name oalab-drill "
        "--listen-client-urls http://127.0.0.1:12380 "
        "--advertise-client-urls http://127.0.0.1:12380 "
        "--listen-peer-urls http://127.0.0.1:12381 "
        "--initial-advertise-peer-urls http://127.0.0.1:12381 "
        "--initial-cluster oalab-drill=http://127.0.0.1:12381 "
        "--initial-cluster-state new "
        ">/tmp/oalab-compaction-drill.log 2>&1 & echo $!"
    )
    started = run(["sh", "-c", drill_command])
    pid = started.stdout.strip().splitlines()[-1].strip() if started.stdout.strip() else ""
    if not pid.isdigit():
        raise RuntimeError(f"drill process did not start: {started.stdout[-200:]}")
    time.sleep(6)
    time.sleep(6)
    log_result = run(["sh", "-c", "cat /tmp/oalab-compaction-drill.log 2>/dev/null"])
    log_excerpt = log_result.stdout[-600:]
    # The stable discriminator is the startup decision recorded in the drill
    # log: 3.4.9 accepts the negative revision retention and serves ("ready to
    # serve client requests" — possibly crashing later on the misconfiguration,
    # which is itself the defect face), while 3.4.10 rejects the value before
    # binding ("error parsing CompactionRetention"). The liveness check is
    # unreliable because a dead drill lingers as an unreaped zombie (PID 1 is
    # the primary etcd), so acceptance is judged from the log alone.
    accepted = "ready to serve" in log_excerpt or "serving insecure client requests" in log_excerpt
    rejected = "error parsing CompactionRetention" in log_excerpt
    run(["sh", "-c", f"kill -9 {pid} 2>/dev/null; rm -rf /tmp/oalab-compaction-drill /tmp/oalab-compaction-drill.log"])
    return {
        "drill_server_accepted": "true" if accepted and not rejected else "false",
        "drill_rejected_at_parse": "true" if rejected else "false",
        "drill_log_excerpt": log_excerpt[-160:].replace("\n", " "),
    }


DIAGNOSTICS = {
    "etcd-data-dir-permissions": _run_etcd_data_dir_permissions_diagnostic,
    "etcd-compaction-retention-drill": _run_etcd_compaction_retention_drill,
}


def _load_test_executors_if_enabled() -> None:
    # Test-only executors stay unregistered unless the operator opts in. The
    # check runs at import time and before every validation so long-lived
    # processes observe the flag change.
    if os.environ.get(TEST_EXECUTOR_ENV) == "1":
        from . import testing  # noqa: F401


_load_test_executors_if_enabled()

# Product-backed executors are first-party and always registered.
from . import product_executors  # noqa: E402,F401

CLEANUP_ASSERTIONS = {
    "state-directory-removed",
    "run-directory-contains-only-evidence",
    "executor-reports-scenario-state-removed",
}
RUN_ARTIFACTS = {"scenario.yaml", "run-manifest.json", "markers.jsonl", "profile-lock.yaml"}

_BUILTIN_REDACTIONS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9]{8,}"),
)
_REDACTED = "[REDACTED]"


class DefectLabError(RuntimeError):
    """Raised for validation, approval, isolation, or evidence failures."""


class RuntimeIdentityError(DefectLabError):
    """Raised when the rendered runtime channel does not match the requested one."""


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise DefectLabError(f"expected a YAML object: {path}")
    return value


def load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def validate_document(value: dict[str, Any], schema_name: str) -> list[str]:
    return validate_against_schema(value, load_schema(schema_name))


def _redact(text: str, manifest: dict[str, Any]) -> str:
    patterns = [_BUILTIN_REDACTIONS, manifest.get("spec", {}).get("redaction", {}).get("patterns", [])]
    for group in patterns:
        for pattern in group:
            text = pattern.sub(_REDACTED, text) if isinstance(pattern, re.Pattern) else re.sub(pattern, _REDACTED, text)
    return text


def _integrity_digests() -> dict[str, str | None]:
    return {
        "versionsLock": _sha256_file(LOCK_PATH),
        "integrityLock": _sha256_file(INTEGRITY_PATH) if INTEGRITY_PATH.exists() else None,
    }


def validate_manifest(manifest: dict[str, Any], manifest_path: Path | None = None) -> None:
    _load_test_executors_if_enabled()
    _load_test_executors_if_enabled()
    errors = validate_document(manifest, "defect-scenario.schema.json")
    if errors:
        raise DefectLabError("invalid defect scenario manifest: " + "; ".join(errors[:8]))
    spec = manifest["spec"]
    unknown_assertions = [
        expression
        for expression in spec["cleanup"]["assertions"]
        if expression not in CLEANUP_ASSERTIONS
    ]
    if unknown_assertions:
        raise DefectLabError(f"unsupported cleanup assertions: {unknown_assertions}")
    for pattern in spec["redaction"]["patterns"]:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise DefectLabError(f"invalid redaction pattern {pattern!r}: {exc}") from exc
    if spec["controlChannel"] in spec["affectedChannels"]:
        raise DefectLabError("controlChannel must not appear in affectedChannels")
    if (
        spec["safetyClass"] in {"disruptive", "build-time"}
        and spec["approvalPolicy"] != "explicit-approval"
    ):
        raise DefectLabError(
            f"safetyClass {spec['safetyClass']} requires approvalPolicy explicit-approval"
        )
    if spec["safetyClass"] == "build-time" and spec["executionPath"] != "build-time":
        raise DefectLabError("build-time scenarios must use the build-time execution path")
    executor = REGISTRY.get(spec["executor"])
    if executor is None:
        raise DefectLabError(f"executor is not registered: {spec['executor']}")
    if executor.test_only and os.environ.get(TEST_EXECUTOR_ENV) != "1":
        raise DefectLabError(
            f"executor {spec['executor']} is test-only and requires {TEST_EXECUTOR_ENV}=1"
        )
    if spec["trigger"]["operation"] not in executor.operations:
        raise DefectLabError(
            f"executor {spec['executor']} does not implement operation "
            f"{spec['trigger']['operation']!r}"
        )
    synthetic = (
        manifest.get("metadata", {}).get("labels", {}).get("purpose")
        == "synthetic-demonstration"
    )
    if not synthetic:
        recorded = load_yaml(ROOT / "security-lab" / "recorded-operations.yaml")
        expected = recorded.get(manifest["metadata"]["id"])
        if expected != [spec["executor"], spec["trigger"]["operation"]]:
            raise DefectLabError("operation does not match the recorded scenario")
    declared = set(spec["observables"])
    for side in ("vulnerableExpectation", "fixedExpectation"):
        for entry in spec[side]["observables"]:
            if entry["name"] not in declared:
                raise DefectLabError(
                    f"expectation observable {entry['name']!r} is not declared in spec.observables"
                )
    runtime = spec.get("runtime") or {}
    for entry in runtime.get("logObservables") or []:
        if entry["name"] not in declared:
            raise DefectLabError(
                f"log observable {entry['name']!r} is not declared in spec.observables"
            )
        try:
            re.compile(entry["pattern"])
        except re.error as exc:
            raise DefectLabError(f"invalid log observable pattern {entry['pattern']!r}: {exc}") from exc
        if entry["service"] not in (runtime.get("logServices") or []):
            raise DefectLabError(
                f"log observable service {entry['service']!r} is not declared in runtime.logServices"
            )
    if len(json.dumps(spec["fixture"]["data"], sort_keys=True).encode("utf-8")) > FIXTURE_MAX_BYTES:
        raise DefectLabError(f"fixture.data exceeds the {FIXTURE_MAX_BYTES} byte bound")
    if manifest.get("metadata", {}).get("labels", {}).get("purpose") == "synthetic-demonstration":
        return
    runtime = spec.get("runtime") or {}
    if (
        runtime.get("mode", "synthetic") == "single-target-profile"
        and spec["component"] not in load_yaml(LOCK_PATH)["spec"]["components"]
    ):
        raise DefectLabError(
            "single-target-profile runtime requires a component in the deployment lock"
        )
    lock = load_yaml(LOCK_PATH)
    if spec["component"] not in lock["spec"]["components"]:
        raise DefectLabError(f"component is not in the deployment lock: {spec['component']}")
    plan = load_yaml(PLAN_PATH)
    entry = next(
        (item for item in plan["spec"]["scenarios"] if item["id"] == manifest["metadata"]["id"]),
        None,
    )
    if entry is None:
        raise DefectLabError("scenario id is not present in security-lab/triggerability-plan.yaml")
    if entry["component"] != spec["component"]:
        raise DefectLabError(
            f"manifest component {spec['component']!r} differs from the planned "
            f"{entry['component']!r}"
        )
    if set(entry["defectRefs"]) != set(spec["defectRefs"]):
        raise DefectLabError("manifest defectRefs differ from the planned defect references")
    if entry["artifactStatus"] == "verified":
        catalog = load_yaml(DEFECT_CATALOG_PATH)
        known = {
            record["bugRef"]
            for record in catalog["spec"]["records"]
            if record["component"] == spec["component"]
        }
        # The catalog keys canonical advisories (CVE/MDEV/GH-*); GHSA aliases
        # in the plan do not all appear as catalog records.
        if not set(spec["defectRefs"]) & known:
            raise DefectLabError(
                "no defect reference matches the expected-defect catalog records: "
                f"{sorted(known)}"
            )


def _check_approval(manifest_path: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    if manifest["spec"]["approvalPolicy"] == "automatic-local":
        return {"status": "not-required"}
    approval_dir = Path(os.environ.get(APPROVAL_DIR_ENV, str(DEFAULT_APPROVAL_DIR)))
    scenario_id = manifest["metadata"]["id"]
    record_path = approval_dir / f"{scenario_id}.yaml"
    if not record_path.exists():
        raise DefectLabError(
            f"scenario {scenario_id} requires explicit approval and no approval record "
            f"exists at {record_path}"
        )
    record = load_yaml(record_path)
    record_spec = record.get("spec") or {}
    problems: list[str] = []
    if record.get("kind") != "DefectApprovalRecord":
        problems.append("kind")
    if record_spec.get("scenarioId") != scenario_id:
        problems.append("scenarioId")
    if record_spec.get("status") != "granted":
        problems.append("status")
    if record_spec.get("manifestSha256") != _sha256_file(manifest_path):
        problems.append("manifestSha256 does not match the current manifest bytes")
    expires_at = record_spec.get("expiresAt")
    if isinstance(expires_at, str):
        expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if expiry <= datetime.now(timezone.utc):
            problems.append("expiresAt is in the past")
    if problems:
        raise DefectLabError(
            f"approval record for {scenario_id} is not valid: {'; '.join(problems)}"
        )
    return {"status": "granted", "record": str(record_path), "recordSha256": _sha256_file(record_path)}


def _verify_profile_channel(profile_dir: Path, component: str, expected_channel: str) -> dict[str, str]:
    profile_lock = load_yaml(profile_dir / "version-profile.lock.yaml")
    entry = (profile_lock.get("spec", {}).get("components") or {}).get(component) or {}
    if str(entry.get("channel")) != expected_channel:
        raise RuntimeIdentityError(
            f"rendered profile channel for {component} is {entry.get('channel')!r}, "
            f"expected {expected_channel!r}"
        )
    return {
        "componentChannel": expected_channel,
        "componentVersion": str(entry.get("version", "")),
    }


def _provision_profile(
    run_id: str,
    component: str,
    channel: str,
    affected: set[str],
    version_pair: dict[str, str] | None = None,
    scenario_id: str = "",
) -> dict[str, str]:
    """Start the isolated single-target profile and verify its channel identity.

    First-time stack initialization can transiently miss the compose health
    deadline on a fresh volume set, so one clean retry is attempted before
    the failure is reported.
    """
    if channel in affected:
        profile = "k8s-lab-vulnerable-single"
    else:
        # The reference profile renders every component reference-fixed, but
        # still receives the target so the target's LLM compose profile is
        # activated and its container exists for the probe.
        profile = "k8s-lab-reference"
    arguments = ["--profile", profile, "--run-id", run_id, "--target", component]
    if version_pair:
        # a scenario-declared version pair overrides the target's catalog
        # slots (both records must already be admitted in the catalog)
        arguments += [
            "--vulnerable-version", str(version_pair.get("vulnerable", "")),
            "--fixed-version", str(version_pair.get("fixed", "")),
        ]
    if scenario_id:
        arguments += ["--scenario-id", scenario_id]

    def start_once() -> dict[str, Any]:
        result = subprocess.run(
            [sys.executable, str(PROFILECTL), "start", *arguments],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=PROVISION_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode:
            raise DefectLabError(
                f"profile {profile} failed to start: "
                f"{(result.stdout.strip() or result.stderr.strip())[:400]}"
            )
        return json.loads(result.stdout)

    try:
        lifecycle = start_once()
    except DefectLabError:
        _cleanup_profile(run_id)
        lifecycle = start_once()

    profile_dir = ROOT / ".runtime" / "profiles" / run_id
    expected_channel = "current" if channel in affected else "referenceFixed"
    try:
        identity = _verify_profile_channel(profile_dir, component, expected_channel)
    except RuntimeIdentityError:
        _cleanup_profile(run_id)
        raise
    return {
        "mode": "single-target-profile",
        "profile": profile,
        "project": str(lifecycle["project"]),
        "stackEnv": str(profile_dir / "stack" / "stack.env"),
        **identity,
    }


def _cleanup_profile(run_id: str) -> bool:
    result = subprocess.run(
        [sys.executable, str(PROFILECTL), "cleanup", "--run-id", run_id],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=PROVISION_TIMEOUT_SECONDS,
        check=False,
    )
    if result.returncode:
        return False
    try:
        return bool(json.loads(result.stdout).get("cleanupConfirmed"))
    except json.JSONDecodeError:
        return False


def _emit_marker(handle: Any, *, run_id: str, scenario_id: str, channel: str, marker: str) -> None:
    value = {
        "marker": marker,
        "run_id": run_id,
        "scenario_id": scenario_id,
        "channel": channel,
        "timestamp": _timestamp(),
    }
    rendered = json.dumps(value, sort_keys=True)
    print(f"OA_DEFECT_MARKER {rendered}", file=sys.stderr, flush=True)
    handle.write(rendered + "\n")
    handle.flush()


def _evaluate_expectations(
    expectation: dict[str, Any], observables: dict[str, str]
) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for entry in expectation["observables"]:
        name = entry["name"]
        condition = entry["condition"]
        expected = str(entry.get("value", ""))
        actual = observables.get(name)
        if condition == "absent":
            passed = actual is None
        elif actual is None:
            passed = False
        elif condition == "equals":
            passed = actual == expected
        elif condition == "not-equals":
            passed = actual != expected
        elif condition == "contains":
            passed = expected in actual
        else:
            passed = False
        records.append(
            {
                "name": name,
                "condition": condition,
                "expected": expected,
                "actual": "" if actual is None else actual,
                "status": "passed" if passed else "failed",
            }
        )
    return records


def _remaining_artifacts(run_dir: Path) -> list[str]:
    unexpected = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(run_dir).as_posix()
        top_level = relative.split("/", 1)[0]
        if top_level == "evidence" or relative in RUN_ARTIFACTS:
            continue
        unexpected.append(relative)
    return unexpected


def _execute_channel_command(manifest_path: Path, channel: str, run_dir: Path) -> int:
    manifest = load_yaml(manifest_path)
    validate_manifest(manifest, manifest_path)
    spec = manifest["spec"]
    from .executors import ExecutionContext, ExecutorFailure

    runtime_context: dict[str, str] = {}
    raw_context = os.environ.get(RUNTIME_CONTEXT_ENV)
    if raw_context:
        loaded = json.loads(raw_context)
        runtime_context = {str(key): str(value) for key, value in loaded.items()}
    context = ExecutionContext(
        scenario_id=manifest["metadata"]["id"],
        channel=channel,
        fixture=spec["fixture"],
        trigger=spec["trigger"],
        state_dir=run_dir / "state" / channel,
        deadline_epoch=time.time() + int(spec["timeoutSeconds"]),
        max_output_bytes=int(spec["resourceQuota"]["maxOutputBytes"]),
        allowed_hosts=frozenset(spec["accessPolicy"]["allowedHosts"]),
        runtime=runtime_context,
    )
    try:
        result = REGISTRY[spec["executor"]].entry(context)
    except ExecutorFailure as exc:
        print(
            json.dumps(
                {"status": "executor-failure", "errorClass": "executor-failure", "error": str(exc)[:512]}
            )
        )
        return 1
    declared = set(spec["observables"])
    undeclared = sorted(set(result.observables) - declared)
    if undeclared:
        print(
            json.dumps(
                {
                    "status": "invalid-output",
                    "errorClass": "invalid-output",
                    "error": f"undeclared observables: {undeclared}",
                }
            )
        )
        return 1
    observables = {name: value[:256] for name, value in result.observables.items()}
    notes = [_redact(note, manifest)[:512] for note in result.notes][:64]
    payload = {
        "status": "executed",
        "observables": observables,
        "notes": notes,
        "scenarioStateRemoved": bool(result.scenario_state_removed),
    }
    if len(json.dumps(payload, sort_keys=True).encode("utf-8")) > int(
        spec["resourceQuota"]["maxOutputBytes"]
    ):
        print(
            json.dumps(
                {
                    "status": "quota-exceeded",
                    "errorClass": "output-quota",
                    "error": "executor output exceeded the declared quota",
                }
            )
        )
        return 1
    print(json.dumps(payload, sort_keys=True))
    return 0


def run_channel(
    manifest_path: Path, channel: str, run_id: str | None = None
) -> tuple[Path, dict[str, Any]]:
    manifest_path = manifest_path.resolve()
    manifest = load_yaml(manifest_path)
    validate_manifest(manifest, manifest_path)
    spec = manifest["spec"]
    scenario_id = manifest["metadata"]["id"]
    allowed = set(spec["affectedChannels"]) | {spec["controlChannel"]}
    if channel not in allowed:
        raise DefectLabError(f"channel {channel!r} is not part of scenario {scenario_id}")
    approval = _check_approval(manifest_path, manifest)
    runtime_mode = (spec.get("runtime") or {}).get("mode", "synthetic")
    if runtime_mode == "single-target-profile" and os.environ.get(LIVE_ENV) != "1":
        raise DefectLabError(
            f"scenario {scenario_id} drives a real component runtime; set {LIVE_ENV}=1 on an "
            "explicitly started isolated local runner"
        )
    chaos_spec: dict[str, Any] | None = None
    raw_chaos = os.environ.get(CHAOS_ENV)
    if raw_chaos:
        # Chaos positive-control track (docs/dataset/chaos-control/PREREGISTRATION.md):
        # only on a single fixed-channel live run with collection, never in a differential.
        try:
            chaos_spec = parse_spec(raw_chaos)
        except ChaosSpecError as exc:
            raise DefectLabError(str(exc)) from exc
        if channel != spec["controlChannel"]:
            raise DefectLabError(f"{CHAOS_ENV} runs only on the control channel")
        if runtime_mode != "single-target-profile" or os.environ.get(COLLECT_ENV) != "1":
            raise DefectLabError(f"{CHAOS_ENV} requires a live run with {COLLECT_ENV}=1")
    workload_only = chaos_spec is None and os.environ.get(WORKLOAD_ENV) == "1"
    if workload_only and runtime_mode != "single-target-profile":
        raise DefectLabError(f"{WORKLOAD_ENV} requires a live single-target-profile run")
    run_id = run_id or str(uuid.uuid4())
    run_dir = RUN_ROOT / run_id
    if run_dir.exists():
        raise DefectLabError(f"run directory already exists: {run_dir}")
    run_dir.mkdir(parents=True, mode=0o700)
    shutil.copy2(manifest_path, run_dir / "scenario.yaml")
    state_dir = run_dir / "state" / channel
    state_dir.mkdir(parents=True)
    integrity_start = _integrity_digests()
    started_at = _timestamp()

    status = "passed"
    error_class: str | None = None
    observables: dict[str, str] = {}
    notes: list[str] = []
    scenario_state_removed = True
    provisioned: dict[str, str] | None = None
    provision_attempted = False
    profile_cleanup_confirmed = True
    collector: RunCollector | None = None
    chaos: ChaosController | None = None
    markers = (run_dir / "markers.jsonl").open("w", encoding="utf-8")
    try:
        _emit_marker(markers, run_id=run_id, scenario_id=scenario_id, channel=channel, marker="RUN_START")
        if runtime_mode == "single-target-profile":
            provision_attempted = True
            try:
                provisioned = _provision_profile(
                    run_id,
                    spec["component"],
                    channel,
                    set(spec["affectedChannels"]),
                    version_pair=spec.get("versionPair"),
                    scenario_id=scenario_id,
                )
            except RuntimeIdentityError as exc:
                status, error_class = "failed", "runtime-identity"
                notes.append(str(exc)[:512])
            except DefectLabError as exc:
                status, error_class = "failed", "runtime-provisioning"
                notes.append(str(exc)[:512])
            else:
                shutil.copy2(
                    ROOT / ".runtime" / "profiles" / run_id / "version-profile.lock.yaml",
                    run_dir / "profile-lock.yaml",
                )
                if chaos_spec is not None or workload_only:
                    # Started before collection so the warm-up baseline already
                    # carries the benign workload (identical in fault, sham and
                    # matched-collection reference runs).
                    chaos = ChaosController(
                        project=provisioned["project"],
                        component=str(spec["component"]),
                        evidence_dir=run_dir / "evidence",
                        spec=chaos_spec,
                    )
                    chaos.start()
                if os.environ.get(COLLECT_ENV) == "1":
                    collector = RunCollector(
                        project=provisioned["project"],
                        run_dir=run_dir,
                        redact=partial(_redact, manifest=manifest),
                        component=str(spec["component"]),
                    )
                    collector.start()
        if provisioned is not None or runtime_mode == "synthetic":
            _emit_marker(
                markers, run_id=run_id, scenario_id=scenario_id, channel=channel, marker="TRIGGER_START"
            )
            if collector is not None:
                collector.mark_trigger("start")
            try:
                child_env = {**os.environ}
                if provisioned is not None:
                    child_env[RUNTIME_CONTEXT_ENV] = json.dumps(
                        {
                            "project": provisioned["project"],
                            "stackEnv": provisioned["stackEnv"],
                            "componentChannel": provisioned["componentChannel"],
                        },
                        sort_keys=True,
                    )
                completed = subprocess.run(
                    [
                        sys.executable,
                        str(DEFECTCTL),
                        "_execute_channel",
                        str(run_dir / "scenario.yaml"),
                        channel,
                        str(run_dir),
                    ],
                    cwd=ROOT,
                    env=child_env,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=int(spec["timeoutSeconds"]),
                    check=False,
                )
            except subprocess.TimeoutExpired:
                status, error_class = "failed", "timeout"
            else:
                payload: dict[str, Any] | None = None
                try:
                    loaded = json.loads(completed.stdout)
                    if isinstance(loaded, dict):
                        payload = loaded
                except json.JSONDecodeError:
                    payload = None
                if payload is not None and payload.get("status") == "executed":
                    observables = dict(payload["observables"])
                    notes.extend(str(note) for note in payload["notes"])
                    scenario_state_removed = bool(payload.get("scenarioStateRemoved", True))
                elif payload is not None and "errorClass" in payload:
                    status = "failed"
                    error_class = str(payload["errorClass"])
                    notes = [_redact(str(payload.get("error", "")), manifest)[:512]]
                else:
                    status, error_class = "failed", "executor-failure"
                    notes = [_redact(completed.stderr.strip()[:512], manifest)]
            if chaos is not None and chaos_spec is not None:
                # The fault window follows the unchanged fixed-channel probe, inside the
                # trigger window; a sham run holds the same duration without injecting.
                _emit_marker(
                    markers, run_id=run_id, scenario_id=scenario_id, channel=channel,
                    marker="FAULT_START",
                )
                chaos.run_fault_window()
                _emit_marker(
                    markers, run_id=run_id, scenario_id=scenario_id, channel=channel,
                    marker="FAULT_END",
                )
            if chaos is not None:
                chaos.stop()
            if collector is not None:
                collector.mark_trigger("end")
            _emit_marker(
                markers, run_id=run_id, scenario_id=scenario_id, channel=channel, marker="TRIGGER_END"
            )
        _emit_marker(
            markers, run_id=run_id, scenario_id=scenario_id, channel=channel, marker="RUN_END"
        )

        # Cross-container log evidence: declared services get their last log
        # lines captured (redacted, hashed) while the containers still run, and
        # log-derived observables are evaluated against that text.
        runtime_spec = spec.get("runtime", {}) or {}
        log_services = list(runtime_spec.get("logServices") or [])
        log_observables = list(runtime_spec.get("logObservables") or [])
        if log_services and provisioned is not None:
            evidence_dir = run_dir / "evidence"
            evidence_dir.mkdir(exist_ok=True)
            log_texts: dict[str, str] = {}
            for service in log_services:
                try:
                    completed = subprocess.run(
                        ["docker", "logs", "--tail", "2000", f"{provisioned['project']}-{service}-1"],
                        cwd=ROOT,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        timeout=60,
                        check=False,
                    )
                    text = _redact(completed.stdout, manifest)[-200000:]
                except (OSError, subprocess.TimeoutExpired) as exc:
                    text = f"log capture failed: {exc}\n"
                log_texts[service] = text
                (evidence_dir / f"log-{service}.tail.log").write_text(text, encoding="utf-8")
            for entry in log_observables:
                hit = bool(re.search(entry["pattern"], log_texts.get(entry["service"], "")))
                observables[entry["name"]] = "true" if hit else "false"
        diagnostic = runtime_spec.get("diagnostic")
        if diagnostic and provisioned is not None:
            diagnostic_fn = DIAGNOSTICS.get(str(diagnostic))
            if diagnostic_fn is None:
                status, error_class = "failed", "executor-failure"
                notes.append(f"unknown diagnostic: {diagnostic}")
            else:
                try:
                    observables.update(diagnostic_fn(provisioned["project"]))
                except (OSError, subprocess.TimeoutExpired) as exc:
                    status, error_class = "failed", "executor-failure"
                    notes.append(f"diagnostic failed: {exc}"[:400])
    finally:
        markers.close()
        if chaos is not None:
            chaos.stop()
        if collector is not None:
            collector.stop()
            notes.extend(collector.degraded_notes())
        if provision_attempted:
            profile_cleanup_confirmed = _cleanup_profile(run_id)

    expectations = (
        spec["fixedExpectation"] if channel == spec["controlChannel"] else spec["vulnerableExpectation"]
    )
    assertions = _evaluate_expectations(expectations, observables)
    if error_class in {"runtime-provisioning", "runtime-identity"}:
        for record in assertions:
            record["status"] = "not-run"
    elif status == "passed" and any(record["status"] == "failed" for record in assertions):
        status = "failed"

    if state_dir.exists():
        shutil.rmtree(state_dir)
    remaining = _remaining_artifacts(run_dir)
    cleanup_records: list[dict[str, str]] = []
    cleanup_confirmed = True
    for expression in spec["cleanup"]["assertions"]:
        if expression == "state-directory-removed":
            passed = not state_dir.exists()
        elif expression == "run-directory-contains-only-evidence":
            passed = not remaining
        else:
            passed = scenario_state_removed
        cleanup_records.append(
            {"expression": expression, "status": "passed" if passed else "failed"}
        )
        cleanup_confirmed = cleanup_confirmed and passed
    if not profile_cleanup_confirmed:
        cleanup_confirmed = False
    integrity_unchanged = _integrity_digests() == integrity_start

    if not cleanup_confirmed:
        status, error_class = "invalid", "cleanup-failure"
    elif not integrity_unchanged:
        status, error_class = "invalid", "integrity-changed"

    record: dict[str, Any] = {
        "runId": run_id,
        "scenarioId": scenario_id,
        "scenarioSha256": _sha256_file(run_dir / "scenario.yaml"),
        "component": spec["component"],
        "executor": spec["executor"],
        "channel": channel,
        "safetyClass": spec["safetyClass"],
        "approval": approval,
        "runtime": {
            "mode": runtime_mode,
            **({"logServices": log_services} if log_services else {}),
            **({"diagnostic": str(runtime_spec["diagnostic"])} if runtime_spec.get("diagnostic") else {}),
            **(
                {
                    "profile": provisioned["profile"],
                    "project": provisioned["project"],
                    "componentChannel": provisioned["componentChannel"],
                    "componentVersion": provisioned["componentVersion"],
                }
                if provisioned is not None
                else {}
            ),
        },
        "sourceIntegrity": {
            "versionsLockSha256": str(integrity_start["versionsLock"]),
            "integrityLockSha256": integrity_start["integrityLock"],
            "unchanged": integrity_unchanged,
        },
        "startedAt": started_at,
        "completedAt": _timestamp(),
        "status": status,
        "assertions": assertions,
        "observables": observables,
        "notes": notes,
        "cleanup": {
            "confirmed": cleanup_confirmed,
            "assertions": cleanup_records,
            "remainingArtifacts": remaining,
        },
        "evidence": [],
    }
    if error_class is not None:
        record["errorClass"] = error_class
    evidence = [
        {"path": "markers.jsonl", "sha256": _sha256_file(run_dir / "markers.jsonl")},
        {"path": "scenario.yaml", "sha256": _sha256_file(run_dir / "scenario.yaml")},
    ]
    profile_lock_evidence = run_dir / "profile-lock.yaml"
    if profile_lock_evidence.exists():
        evidence.append(
            {"path": "profile-lock.yaml", "sha256": _sha256_file(profile_lock_evidence)}
        )
    for log_file in sorted((run_dir / "evidence").glob("log-*.tail.log")) if (run_dir / "evidence").exists() else []:
        evidence.append({"path": f"evidence/{log_file.name}", "sha256": _sha256_file(log_file)})
    if collector is not None:
        evidence.extend(collector.collected_files())
    errors = validate_document({**record, "evidence": evidence}, "defect-run-manifest.schema.json")
    if errors:
        raise DefectLabError("run manifest violates its contract: " + "; ".join(errors[:8]))
    record["evidence"] = evidence
    (run_dir / "run-manifest.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return run_dir, record


def run_comparison(
    manifest_path: Path, comparison_id: str | None = None
) -> tuple[Path, dict[str, Any]]:
    manifest_path = manifest_path.resolve()
    manifest = load_yaml(manifest_path)
    validate_manifest(manifest, manifest_path)
    spec = manifest["spec"]
    scenario_sha = _sha256_file(manifest_path)
    vulnerable_channel = spec["affectedChannels"][0]
    fixed_channel = spec["controlChannel"]
    started_at = _timestamp()

    vulnerable_dir, vulnerable_run = run_channel(manifest_path, vulnerable_channel)
    fixed_dir, fixed_run = run_channel(manifest_path, fixed_channel)
    if vulnerable_run["scenarioSha256"] != scenario_sha or fixed_run["scenarioSha256"] != scenario_sha:
        raise DefectLabError("channel runs did not use the same manifest bytes")

    names: list[str] = []
    for side in ("vulnerableExpectation", "fixedExpectation"):
        for entry in spec[side]["observables"]:
            if entry["name"] not in names:
                names.append(entry["name"])
    differences = []
    for name in names:
        vulnerable_value = vulnerable_run["observables"].get(name)
        fixed_value = fixed_run["observables"].get(name)
        differences.append(
            {
                "name": name,
                "vulnerableValue": "" if vulnerable_value is None else vulnerable_value,
                "fixedValue": "" if fixed_value is None else fixed_value,
                "distinct": vulnerable_value != fixed_value,
            }
        )

    statuses = {vulnerable_run["status"], fixed_run["status"]}
    if "invalid" in statuses:
        status = "invalid"
    elif (
        statuses == {"passed"}
        and any(difference["distinct"] for difference in differences)
    ):
        status = "differential-verified"
    else:
        status = "failed"

    comparison_id = comparison_id or str(uuid.uuid4())
    comparison_dir = RUN_ROOT / comparison_id
    if comparison_dir.exists():
        raise DefectLabError(f"comparison directory already exists: {comparison_dir}")
    comparison_dir.mkdir(parents=True, mode=0o700)
    shutil.copy2(vulnerable_dir / "run-manifest.json", comparison_dir / "vulnerable-run-manifest.json")
    shutil.copy2(fixed_dir / "run-manifest.json", comparison_dir / "fixed-run-manifest.json")

    record: dict[str, Any] = {
        "comparisonId": comparison_id,
        "scenarioId": manifest["metadata"]["id"],
        "scenarioSha256": scenario_sha,
        "component": spec["component"],
        "executor": spec["executor"],
        "safetyClass": spec["safetyClass"],
        "vulnerableChannel": vulnerable_channel,
        "fixedChannel": fixed_channel,
        "startedAt": started_at,
        "completedAt": _timestamp(),
        "status": status,
        "vulnerableRun": {
            "runId": vulnerable_run["runId"],
            "status": vulnerable_run["status"],
            "runManifestSha256": _sha256_file(comparison_dir / "vulnerable-run-manifest.json"),
        },
        "fixedRun": {
            "runId": fixed_run["runId"],
            "status": fixed_run["status"],
            "runManifestSha256": _sha256_file(comparison_dir / "fixed-run-manifest.json"),
        },
        "differences": differences,
        "cleanupConfirmed": bool(
            vulnerable_run["cleanup"]["confirmed"] and fixed_run["cleanup"]["confirmed"]
        ),
        "evidence": [],
    }
    evidence = [
        {
            "path": "vulnerable-run-manifest.json",
            "sha256": _sha256_file(comparison_dir / "vulnerable-run-manifest.json"),
        },
        {
            "path": "fixed-run-manifest.json",
            "sha256": _sha256_file(comparison_dir / "fixed-run-manifest.json"),
        },
    ]
    errors = validate_document({**record, "evidence": evidence}, "defect-comparison.schema.json")
    if errors:
        raise DefectLabError("comparison manifest violates its contract: " + "; ".join(errors[:8]))
    record["evidence"] = evidence
    (comparison_dir / "comparison.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return comparison_dir, record


def resolve_scenario(reference: str) -> Path:
    candidate = Path(reference)
    if candidate.suffix in {".yaml", ".yml"}:
        return candidate.resolve()
    manifest_path = CATALOG_DIR / f"{reference}.yaml"
    if not manifest_path.exists():
        raise DefectLabError(f"scenario is not in the catalog: {reference}")
    return manifest_path.resolve()


def catalog_report() -> dict[str, Any]:
    plan = load_yaml(PLAN_PATH)
    plan_errors = validate_document(plan, "triggerability-plan.schema.json")
    scenarios = plan["spec"]["scenarios"]
    category_counts = Counter(str(item["category"]) for item in scenarios)
    category_product_counts = {
        category: len({str(item["component"]) for item in scenarios if item["category"] == category})
        for category in ("traditional-supporting", "llm-agent-application")
    }
    if category_product_counts != {"traditional-supporting": 14, "llm-agent-application": 13}:
        plan_errors.append(
            f"category product counts must be traditional-supporting 14 and llm-agent-application 13, got {category_product_counts}"
        )
    planned_ids = {str(item["id"]) for item in scenarios}
    catalog_errors: list[str] = []
    entries: list[dict[str, Any]] = []
    for item in scenarios:
        manifest_path = CATALOG_DIR / f"{item['id']}.yaml"
        manifest_present = manifest_path.exists()
        executor: str | None = None
        if manifest_present:
            try:
                manifest = load_yaml(manifest_path)
                validate_manifest(manifest, manifest_path)
                executor = str(manifest["spec"]["executor"])
            except DefectLabError as exc:
                catalog_errors.append(f"{item['id']}: {exc}")
        entries.append(
            {
                "id": item["id"],
                "component": item["component"],
                "category": item["category"],
                "safetyClass": item["safetyClass"],
                "executionPath": item["executionPath"],
                "artifactStatus": item["artifactStatus"],
                "runtimeStatus": item["runtimeStatus"],
                "reachabilityStatus": item["reachabilityStatus"],
                "differentialStatus": item["differentialStatus"],
                "decision": item["decision"],
                "manifestPresent": manifest_present,
                "executorRegistered": executor is not None,
                "executor": executor,
            }
        )
    demonstrations: list[dict[str, Any]] = []
    if CATALOG_DIR.exists():
        for manifest_path in sorted(CATALOG_DIR.glob("*.yaml")):
            manifest = load_yaml(manifest_path)
            if manifest.get("metadata", {}).get("labels", {}).get("purpose") != "synthetic-demonstration":
                continue
            try:
                validate_manifest(manifest, manifest_path)
            except DefectLabError as exc:
                catalog_errors.append(f"{manifest_path.name}: {exc}")
                continue
            demonstrations.append(
                {
                    "id": manifest["metadata"]["id"],
                    "executor": manifest["spec"]["executor"],
                    "safetyClass": manifest["spec"]["safetyClass"],
                }
            )
    coverage_gaps = sorted(
        item["id"]
        for item in scenarios
        if not (CATALOG_DIR / f"{item['id']}.yaml").exists()
    )
    return {
        "planValid": not plan_errors,
        "planErrors": plan_errors,
        "expectedProducts": plan["spec"]["expectedProducts"],
        "expectedScenarios": plan["spec"]["expectedScenarios"],
        "categoryCounts": {
            "traditional-supporting": category_counts["traditional-supporting"],
            "llm-agent-application": category_counts["llm-agent-application"],
        },
        "categoryProductCounts": category_product_counts,
        "plannedScenarioIds": sorted(planned_ids),
        "scenarios": entries,
        "demonstrations": demonstrations,
        "coverageGaps": coverage_gaps,
        "catalogErrors": catalog_errors,
    }

