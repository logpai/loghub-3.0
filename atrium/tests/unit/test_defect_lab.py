"""Phase D1 tests: DefectScenario schema, executor allowlist, differential
runner, approval, redaction, timeout, quota, cleanup, and catalog integrity.

The synthetic demonstration scenario never touches a real vulnerable
component; test executors live in tools/defect_lab/testing.py and are only
registered when OA_DEFECT_ALLOW_TEST_EXECUTORS=1.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import pytest
import yaml

from tools.defect_lab.runner import (
    DefectLabError,
    _evaluate_expectations,
    load_yaml,
    validate_manifest,
)


ROOT = Path(__file__).resolve().parents[2]
CATALOG_DIR = ROOT / "security-lab" / "catalog"
DEFECTCTL = ROOT / "tools" / "defectctl"
DEMO = ROOT / "security-lab" / "catalog" / "demo-synthetic-differential.yaml"
TEST_ENV = {
    **os.environ,
    "OA_DEFECT_ALLOW_TEST_EXECUTORS": "1",
    "OA_DEFECT_APPROVAL_DIR": "",  # replaced per test
}


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(DEFECTCTL), *args],
        cwd=ROOT,
        env=env if env is not None else os.environ,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def write_manifest(tmp_path: Path, **overrides: object) -> Path:
    manifest = {
        "apiVersion": "oa.atrium/v1",
        "kind": "DefectScenario",
        "metadata": {"id": "synthetic-test-scenario", "labels": {"purpose": "synthetic-demonstration"}},
        "spec": {
            "component": "demonstration",
            "defectRefs": ["SYNTHETIC-TEST-001"],
            "capability": "Synthetic test scenario",
            "executor": "test_state_counter_v1",
            "safetyClass": "read-only",
            "interface": "synthetic",
            "executionPath": "synthetic",
            "affectedChannels": ["current"],
            "controlChannel": "referenceFixed",
            "requiredRole": "oa_ai_security",
            "approvalPolicy": "automatic-local",
            "preconditions": [],
            "fixture": {"synthetic": True, "credentialScope": "none", "data": {}},
            "trigger": {"operation": "count", "input": "probe"},
            "vulnerableExpectation": {
                "observables": [{"name": "invocation_count", "condition": "equals", "value": "1"}]
            },
            "fixedExpectation": {
                "observables": [{"name": "invocation_count", "condition": "equals", "value": "1"}]
            },
            "observables": ["invocation_count"],
            "accessPolicy": {
                "allowedHosts": [],
                "allowedPaths": [],
                "allowedMethods": [],
                "maxRequests": 1,
            },
            "timeoutSeconds": 30,
            "resourceQuota": {"maxOutputBytes": 65536, "maxCpuSeconds": 10},
            "redaction": {"patterns": []},
            "evidenceRetention": "run-scoped",
            "cleanup": {
                "removeState": True,
                "assertions": [
                    "state-directory-removed",
                    "run-directory-contains-only-evidence",
                ],
                "failureRecovery": "Remove the run directory and retry.",
            },
            "noUpstreamSourceModification": True,
        },
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(manifest["spec"].get(key), dict):  # type: ignore[union-attr]
            manifest["spec"][key] = {**manifest["spec"][key], **value}  # type: ignore[assignment,index]
        else:
            manifest["spec"][key] = value  # type: ignore[assignment,index]
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return path


def test_demo_scenario_passes_catalog_validation() -> None:
    result = run("validate-catalog")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["valid"] is True
    assert report["planValid"] is True
    assert report["categoryCounts"] == {
        "traditional-supporting": 17,
        "llm-agent-application": 23,
    }
    assert report["categoryProductCounts"] == {
        "traditional-supporting": 14,
        "llm-agent-application": 13,
    }
    # coverage gaps are every lock scenario without a live differential; the
    # count moves as scenarios verify, so derive it from the plan instead of
    # hardcoding a snapshot
    plan = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "security-lab" / "triggerability-plan.yaml").read_text(
            encoding="utf-8"
        )
    )
    # coverage gaps are plan scenarios whose scenario manifest is missing;
    # derive the expectation instead of hardcoding a snapshot
    catalog_dir = Path(__file__).resolve().parents[2] / "security-lab" / "catalog"
    expected_gaps = sorted(
        scenario["id"]
        for scenario in plan["spec"]["scenarios"]
        if not (catalog_dir / f"{scenario['id']}.yaml").exists()
    )
    assert sorted(report["coverageGaps"]) == expected_gaps
    assert report["coverageGaps"] == []
    assert report["demonstrations"] == [
        {
            "id": "demo-synthetic-differential",
            "executor": "demo_synthetic_marker_v1",
            "safetyClass": "read-only",
        }
    ]


def test_demo_differential_run_is_verified_and_deterministic() -> None:
    first = run("compare", "demo-synthetic-differential")
    assert first.returncode == 0, first.stderr
    summary = json.loads(first.stdout)
    assert summary["status"] == "differential-verified"
    comparison = json.loads(
        (Path(summary["path"]) / "comparison.json").read_text(encoding="utf-8")
    )
    assert comparison["scenarioSha256"] == hashlib.sha256(DEMO.read_bytes()).hexdigest()
    assert comparison["vulnerableRun"]["status"] == "passed"
    assert comparison["fixedRun"]["status"] == "passed"
    assert comparison["cleanupConfirmed"] is True
    assert comparison["differences"][0] == {
        "name": "marker_exposed",
        "vulnerableValue": "true",
        "fixedValue": "false",
        "distinct": True,
    }

    second = run("compare", "demo-synthetic-differential")
    assert second.returncode == 0, second.stderr
    repeat = json.loads(
        (Path(json.loads(second.stdout)["path"]) / "comparison.json").read_text(encoding="utf-8")
    )
    assert repeat["differences"] == comparison["differences"]


def test_run_manifest_carries_redacted_evidence(tmp_path: Path) -> None:
    result = run("run", "demo-synthetic-differential", "--channel", "current")
    assert result.returncode == 0, result.stderr
    manifest = json.loads(
        (Path(json.loads(result.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "passed"
    assert manifest["observables"]["invocation_count"] == "1"
    assert manifest["cleanup"]["confirmed"] is True
    assert manifest["sourceIntegrity"]["unchanged"] is True
    assert manifest["notes"]
    redacted = 0
    for note in manifest["notes"]:
        assert "SYNTHETIC-SECRET" not in note
        redacted += "[REDACTED]" in note
    assert redacted >= 1


def test_unregistered_executor_is_rejected(tmp_path: Path) -> None:
    path = write_manifest(tmp_path, executor="not_registered_v1")
    result = run("validate", str(path))
    assert result.returncode == 1
    assert "not registered" in result.stderr


def test_test_only_executor_requires_opt_in(tmp_path: Path) -> None:
    path = write_manifest(tmp_path)
    blocked = run("validate", str(path))
    assert blocked.returncode == 1
    # Without the opt-in the test-only module is never imported, so the
    # executor is simply absent from the registry.
    assert "not registered" in blocked.stderr
    allowed = run("validate", str(path), env=TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)})
    assert allowed.returncode == 0, allowed.stderr


def test_disruptive_scenario_requires_explicit_approval(tmp_path: Path) -> None:
    approval_dir = tmp_path / "approvals"
    approval_dir.mkdir()
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(approval_dir)}
    path = write_manifest(
        tmp_path,
        executor="test_approval_probe_v1",
        safetyClass="disruptive",
        approvalPolicy="automatic-local",
        trigger={"operation": "probe", "input": "probe"},
    )
    rejected = run("validate", str(path), env=env)
    assert rejected.returncode == 1
    assert "explicit-approval" in rejected.stderr

    path = write_manifest(
        tmp_path,
        executor="test_approval_probe_v1",
        safetyClass="disruptive",
        approvalPolicy="explicit-approval",
        trigger={"operation": "probe", "input": "probe"},
        observables=["approval_probe"],
        vulnerableExpectation={
            "observables": [{"name": "approval_probe", "condition": "equals", "value": "ok"}]
        },
        fixedExpectation={
            "observables": [{"name": "approval_probe", "condition": "equals", "value": "ok"}]
        },
    )
    missing = run("run", str(path), "--channel", "current", env=env)
    assert missing.returncode == 1
    assert "no approval record" in missing.stderr

    manifest_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
    record = {
        "apiVersion": "oa.atrium/v1",
        "kind": "DefectApprovalRecord",
        "metadata": {"id": "synthetic-test-scenario", "requestedBy": "oa-security-lab-operator"},
        "spec": {
            "status": "granted",
            "scenarioId": "synthetic-test-scenario",
            "manifestSha256": manifest_sha256,
            "reason": "Synthetic disruptive probe for runner approval coverage.",
            "grantedAt": "2026-01-01T00:00:00Z",
        },
    }
    (approval_dir / "synthetic-test-scenario.yaml").write_text(
        yaml.safe_dump(record, sort_keys=False), encoding="utf-8"
    )
    granted = run("run", str(path), "--channel", "current", env=env)
    assert granted.returncode == 0, granted.stderr
    run_manifest = json.loads(
        (Path(json.loads(granted.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert run_manifest["approval"]["status"] == "granted"

    stale = dict(record)
    stale["spec"] = {**record["spec"], "manifestSha256": "0" * 64}
    (approval_dir / "synthetic-test-scenario.yaml").write_text(
        yaml.safe_dump(stale, sort_keys=False), encoding="utf-8"
    )
    invalid = run("run", str(path), "--channel", "current", env=env)
    assert invalid.returncode == 1
    assert "manifestSha256" in invalid.stderr


def test_timeout_is_enforced(tmp_path: Path) -> None:
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    path = write_manifest(
        tmp_path,
        executor="test_hanging_probe_v1",
        trigger={"operation": "hang", "input": "probe"},
        timeoutSeconds=5,
    )
    result = run("run", str(path), "--channel", "current", env=env)
    assert result.returncode == 1
    manifest = json.loads(
        (Path(json.loads(result.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "failed"
    assert manifest["errorClass"] == "timeout"
    assert manifest["cleanup"]["confirmed"] is True


def test_output_quota_is_enforced(tmp_path: Path) -> None:
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    path = write_manifest(
        tmp_path,
        executor="test_noisy_probe_v1",
        trigger={"operation": "emit", "input": "probe"},
        observables=["noise_emitted"],
        vulnerableExpectation={
            "observables": [{"name": "noise_emitted", "condition": "equals", "value": "true"}]
        },
        fixedExpectation={
            "observables": [{"name": "noise_emitted", "condition": "equals", "value": "true"}]
        },
        resourceQuota={"maxOutputBytes": 4096, "maxCpuSeconds": 10},
    )
    result = run("run", str(path), "--channel", "current", env=env)
    assert result.returncode == 1
    manifest = json.loads(
        (Path(json.loads(result.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "failed"
    assert manifest["errorClass"] == "output-quota"


def test_failing_executor_is_reported(tmp_path: Path) -> None:
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    path = write_manifest(
        tmp_path,
        executor="test_failing_probe_v1",
        trigger={"operation": "fail", "input": "probe"},
    )
    result = run("run", str(path), "--channel", "current", env=env)
    assert result.returncode == 1
    manifest = json.loads(
        (Path(json.loads(result.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "failed"
    assert manifest["errorClass"] == "executor-failure"


def test_leaked_artifact_marks_run_invalid(tmp_path: Path) -> None:
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    path = write_manifest(
        tmp_path,
        executor="test_leaky_probe_v1",
        trigger={"operation": "leak", "input": "probe"},
    )
    result = run("run", str(path), "--channel", "current", env=env)
    assert result.returncode == 1
    manifest = json.loads(
        (Path(json.loads(result.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "invalid"
    assert manifest["errorClass"] == "cleanup-failure"
    assert manifest["cleanup"]["remainingArtifacts"] == ["state/rogue.txt"]


def test_channels_get_fresh_state_and_assertions_fail_independently(tmp_path: Path) -> None:
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    path = write_manifest(tmp_path)
    first = run("run", str(path), "--channel", "current", env=env)
    assert first.returncode == 0, first.stderr
    second = run("run", str(path), "--channel", "current", env=env)
    assert second.returncode == 0, second.stderr
    first_manifest = json.loads(
        (Path(json.loads(first.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    second_manifest = json.loads(
        (Path(json.loads(second.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert first_manifest["observables"]["invocation_count"] == "1"
    assert second_manifest["observables"]["invocation_count"] == "1"

    strict = write_manifest(
        tmp_path,
        vulnerableExpectation={
            "observables": [{"name": "invocation_count", "condition": "equals", "value": "2"}]
        },
    )
    failed = run("run", str(strict), "--channel", "current", env=env)
    assert failed.returncode == 1
    failed_manifest = json.loads(
        (Path(json.loads(failed.stdout)["path"]) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert failed_manifest["status"] == "failed"
    assert failed_manifest["assertions"][0]["status"] == "failed"
    assert failed_manifest["assertions"][0]["actual"] == "1"


def test_run_manifest_and_comparison_schemas_are_contract_valid(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab.runner import load_schema, validate_document
    finally:
        sys.path.pop(0)

    result = run("compare", "demo-synthetic-differential")
    assert result.returncode == 0, result.stderr
    comparison_dir = Path(json.loads(result.stdout)["path"])
    comparison = json.loads((comparison_dir / "comparison.json").read_text(encoding="utf-8"))
    assert validate_document(comparison, "defect-comparison.schema.json") == []
    for name in ("vulnerable-run-manifest.json", "fixed-run-manifest.json"):
        record = json.loads((comparison_dir / name).read_text(encoding="utf-8"))
        assert validate_document(record, "defect-run-manifest.schema.json") == []
    schema = load_schema("defect-comparison.schema.json")
    assert schema["properties"]["fixedChannel"] == {"const": "referenceFixed"}


# ---------------------------------------------------------------------------
# Phase D2: product-backed executors and the live single-target runner path.
# ---------------------------------------------------------------------------


def _lab_context(tmp_path: Path, fixture: dict, runtime: dict | None = None):
    from defect_lab.executors import ExecutionContext

    return ExecutionContext(
        scenario_id="test",
        channel="current",
        fixture={"synthetic": True, "credentialScope": "none", "data": fixture},
        trigger={"operation": "x", "input": "probe"},
        state_dir=tmp_path,
        deadline_epoch=__import__("time").time() + 60,
        max_output_bytes=65536,
        allowed_hosts=frozenset({"frappe", "prometheus"}),
        runtime=runtime or {},
    )


def test_product_executors_translate_probe_results(tmp_path: Path, monkeypatch) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab import product_executors
        from defect_lab.executors import REGISTRY
    finally:
        sys.path.pop(0)

    frappe_calls = []

    def fake_frappe_probe(context, project, service, source, payload, env_extras=None):
        frappe_calls.append(payload)
        return {"probes": [{"index": 0, "status": 404, "notFound": True},
                           {"index": 1, "status": 200, "notFound": False}]}

    monkeypatch.setattr(product_executors, "run_container_probe", fake_frappe_probe)
    context = _lab_context(tmp_path, {"identities": ["a@x.invalid", "b@x.invalid"]},
                           runtime={"project": "proj"})
    result = REGISTRY["frappe_reset_password_enumeration_v1"].entry(context)
    assert result.observables == {
        "probe1_status": "404",
        "probe1_not_found": "true",
        "probe2_not_found": "false",
    }
    assert frappe_calls[0]["identities"] == ["a@x.invalid", "b@x.invalid"]

    monkeypatch.setattr(
        product_executors,
        "run_container_probe",
        lambda *a, **k: {
            "importSucceeded": True,
            "codeListName": "urn:oa-lab:codegen:SYNTHETIC-ENTITY-EXPANSION",
            "entityExpanded": True,
            "syntheticStateRemoved": True,
        },
    )
    stack_env = tmp_path / "stack.env"
    stack_env.write_text("OA_FRAPPE_ADMIN_PASSWORD=synthetic-site-password\n", encoding="utf-8")
    result = REGISTRY["erpnext_genericode_import_v1"].entry(
        _lab_context(tmp_path, {"entityValue": "SYNTHETIC-ENTITY-EXPANSION"},
                     runtime={"project": "proj", "stackEnv": str(stack_env)})
    )
    assert result.observables["entity_expanded"] == "true"
    assert result.scenario_state_removed is True

    def unrecognized_probe(context, project, service, source, payload, env_extras=None):
        return {"unescapedRendering": False, "escapedRendering": False,
                "assetCount": 2, "assetBytes": 10, "markerEvidence": b"..."}

    monkeypatch.setattr(product_executors, "run_container_probe", unrecognized_probe)
    try:
        REGISTRY["prometheus_metric_label_rendering_v1"].entry(
            _lab_context(tmp_path, {})
        )
        raise AssertionError("expected ExecutorFailure for unrecognized bundle")
    except product_executors.ExecutorFailure as exc:
        assert "neither the vulnerable nor the fixed" in str(exc)

    # A served bundle may carry both forms in different components; only the
    # reachable unescaped concat discriminates the channels.
    monkeypatch.setattr(
        product_executors,
        "run_container_probe",
        lambda *a, **k: {"unescapedRendering": True, "escapedRendering": True,
                         "assetCount": 2, "assetBytes": 10, "markerEvidence": b"m.__name__?m.__name__+\": \""},
    )
    result = REGISTRY["prometheus_metric_label_rendering_v1"].entry(_lab_context(tmp_path, {}))
    assert result.observables["unescaped_label_rendering"] == "true"

    monkeypatch.setattr(
        product_executors,
        "run_container_probe",
        lambda *a, **k: {
            "blobUploaded": True,
            "createAccepted": False,
            "createStatus": 400,
            "boundsError": True,
            "modelDeleted": True,
        },
    )
    result = REGISTRY["ollama_gguf_admission_v1"].entry(
        _lab_context(
            tmp_path,
            {"tensorName": "oa-lab.synthetic.weight", "modelName": "oa-lab-candidate:synthetic"},
            runtime={"project": "proj"},
        )
    )
    assert result.observables == {"create_accepted": "false", "bounds_error": "true"}
    assert result.scenario_state_removed is True  # nothing was created on the fixed channel

    monkeypatch.setattr(
        product_executors,
        "run_container_probe",
        lambda *a, **k: {
            "blobUploaded": True,
            "createAccepted": True,
            "createStatus": 200,
            "boundsError": False,
            "modelDeleted": True,
        },
    )
    result = REGISTRY["ollama_gguf_admission_v1"].entry(
        _lab_context(
            tmp_path,
            {"tensorName": "oa-lab.synthetic.weight", "modelName": "oa-lab-candidate:synthetic"},
            runtime={"project": "proj"},
        )
    )
    assert result.observables["create_accepted"] == "true"
    assert result.scenario_state_removed is True


def test_product_executors_require_provisioned_runtime(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab import product_executors
        from defect_lab.executors import REGISTRY
    finally:
        sys.path.pop(0)
    try:
        REGISTRY["frappe_reset_password_enumeration_v1"].entry(
            _lab_context(tmp_path, {"identities": ["a@x.invalid", "b@x.invalid"]})
        )
        raise AssertionError("expected ExecutorFailure without a provisioned runtime")
    except product_executors.ExecutorFailure as exc:
        assert "provisioned single-target runtime" in str(exc)


def test_container_probe_sources_are_valid_python() -> None:
    # The probes travel to the integration container as `python -c` source;
    # a syntax error would only surface as a runtime failure on a live run.
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab import product_executors
    finally:
        sys.path.pop(0)
    for name in ("FRAPPE_RESET_PROBE", "ERPNEXT_GENERICODE_PROBE", "PROMETHEUS_UI_PROBE", "OLLAMA_GGUF_PROBE"):
        source = getattr(product_executors, name)
        compile(source, f"{name}", "exec")


def test_profile_channel_identity_is_verified(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab.runner import RuntimeIdentityError, _verify_profile_channel
    finally:
        sys.path.pop(0)

    import yaml as yaml_module

    (tmp_path / "version-profile.lock.yaml").write_text(
        yaml_module.safe_dump(
            {"spec": {"components": {"frappe": {"channel": "current", "version": "v15.77.0"}}}}
        ),
        encoding="utf-8",
    )
    identity = _verify_profile_channel(tmp_path, "frappe", "current")
    assert identity == {"componentChannel": "current", "componentVersion": "v15.77.0"}
    try:
        _verify_profile_channel(tmp_path, "frappe", "referenceFixed")
        raise AssertionError("expected RuntimeIdentityError")
    except RuntimeIdentityError as exc:
        assert "referenceFixed" in str(exc)


def test_live_runs_are_gated_behind_explicit_opt_in(tmp_path: Path) -> None:
    path = write_manifest(tmp_path, runtime={"mode": "single-target-profile"})
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    result = run("run", str(path), "--channel", "current", env=env)
    assert result.returncode == 1
    # The refusal happens before any run directory is created.
    assert "OA_DEFECT_ALLOW_LIVE=1" in result.stderr
    assert "explicitly started isolated local runner" in result.stderr


def _fake_profile_lock(run_id: str) -> Path:
    import yaml as yaml_module

    profile_dir = ROOT / ".runtime" / "profiles" / run_id
    profile_dir.mkdir(parents=True, exist_ok=True)
    lock_path = profile_dir / "version-profile.lock.yaml"
    lock_path.write_text(
        yaml_module.safe_dump(
            {"spec": {"components": {"demonstration": {"channel": "current", "version": "9.9.9"}}}}
        ),
        encoding="utf-8",
    )
    return lock_path


def test_single_target_profile_pipeline_provisions_executes_and_cleans(
    tmp_path: Path, monkeypatch
) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab import runner as runner_module
    finally:
        sys.path.pop(0)

    run_id = str(uuid.uuid4())
    _fake_profile_lock(run_id)

    def fake_provision(provision_run_id, component, channel, affected, **kwargs):
        assert component == "demonstration"
        return {
            "mode": "single-target-profile",
            "profile": "k8s-lab-vulnerable-single",
            "project": "oa-lab-11111111",
            "componentChannel": "current",
            "componentVersion": "9.9.9",
            "stackEnv": str(tmp_path / "stack.env"),
        }

    cleanup_calls: list[str] = []
    monkeypatch.setattr(runner_module, "_provision_profile", fake_provision)
    monkeypatch.setattr(
        runner_module,
        "_cleanup_profile",
        lambda cleanup_run_id: cleanup_calls.append(cleanup_run_id) or True,
    )
    monkeypatch.setenv("OA_DEFECT_ALLOW_TEST_EXECUTORS", "1")
    monkeypatch.setenv("OA_DEFECT_APPROVAL_DIR", str(tmp_path))
    monkeypatch.setenv("OA_DEFECT_ALLOW_LIVE", "1")

    path = write_manifest(tmp_path, runtime={"mode": "single-target-profile"})
    run_dir, record = runner_module.run_channel(path, "current", run_id)
    assert record["status"] == "passed", record
    assert record["runtime"]["mode"] == "single-target-profile"
    assert record["runtime"]["project"] == "oa-lab-11111111"
    assert record["runtime"]["componentVersion"] == "9.9.9"
    assert record["cleanup"]["confirmed"] is True
    assert cleanup_calls == [run_id]


def test_profile_cleanup_failure_marks_run_invalid(tmp_path: Path, monkeypatch) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from defect_lab import runner as runner_module
    finally:
        sys.path.pop(0)

    run_id = str(uuid.uuid4())
    _fake_profile_lock(run_id)

    def fake_provision(provision_run_id, component, channel, affected, **kwargs):
        return {
            "mode": "single-target-profile",
            "profile": "k8s-lab-vulnerable-single",
            "project": "oa-lab-22222222",
            "componentChannel": "current",
            "componentVersion": "9.9.9",
            "stackEnv": str(tmp_path / "stack.env"),
        }

    monkeypatch.setattr(runner_module, "_provision_profile", fake_provision)
    monkeypatch.setattr(runner_module, "_cleanup_profile", lambda cleanup_run_id: False)
    monkeypatch.setenv("OA_DEFECT_ALLOW_TEST_EXECUTORS", "1")
    monkeypatch.setenv("OA_DEFECT_APPROVAL_DIR", str(tmp_path))
    monkeypatch.setenv("OA_DEFECT_ALLOW_LIVE", "1")

    path = write_manifest(tmp_path, runtime={"mode": "single-target-profile"})
    run_dir, record = runner_module.run_channel(path, "current", run_id)
    assert record["status"] == "invalid"
    assert record["errorClass"] == "cleanup-failure"


def test_oversized_fixture_is_rejected(tmp_path: Path) -> None:
    path = write_manifest(
        tmp_path,
        fixture={
            "synthetic": True,
            "credentialScope": "none",
            "data": {"blob": "x" * 20000},
        },
    )
    env = TEST_ENV | {"OA_DEFECT_APPROVAL_DIR": str(tmp_path)}
    result = run("validate", str(path), env=env)
    assert result.returncode == 1
    assert "fixture.data exceeds" in result.stderr


def test_every_recording_has_a_matching_manifest():
    import csv

    with (ROOT.parent / "data/runs.csv").open() as source:
        scenarios = {(r["scenario"], r["component"]) for r in csv.DictReader(source)}
    assert len(scenarios) == 40
    for name, component in scenarios:
        doc = load_yaml(CATALOG_DIR / f"{name}.yaml")
        assert doc["metadata"]["id"] == name
        assert doc["spec"]["component"] == component


def test_unknown_operation_fails_validation():
    import csv

    with (ROOT.parent / "data/runs.csv").open() as source:
        name = next(csv.DictReader(source))["scenario"]
    path = CATALOG_DIR / f"{name}.yaml"
    doc = load_yaml(path)
    validate_manifest(doc, path)
    doc["spec"]["trigger"]["operation"] = "unrecorded"
    with pytest.raises(DefectLabError):
        validate_manifest(doc, path)


def test_offline_expectations_and_isolated_state(tmp_path):
    import time

    from tools.defect_lab import testing
    from tools.defect_lab.executors import ExecutionContext

    expectation = {
        "observables": [{"name": "invocation_count", "condition": "equals", "value": "1"}]
    }
    for side in ("current", "referenceFixed"):
        work = tmp_path / side
        work.mkdir()
        context = ExecutionContext(
            scenario_id="isolation",
            channel=side,
            fixture={},
            trigger={},
            state_dir=work,
            deadline_epoch=time.time() + 10,
            max_output_bytes=4096,
            allowed_hosts=frozenset(),
        )
        for expected in ("passed", "failed"):
            result = testing.test_state_counter(context)
            assert _evaluate_expectations(expectation, result.observables)[0]["status"] == expected
