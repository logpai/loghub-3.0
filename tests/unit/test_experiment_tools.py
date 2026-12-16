from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import yaml


ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "third_party" / "versions.lock.yaml"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*args], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False
    )


def third_party_control_hash() -> str:
    digest = hashlib.sha256()
    paths = [
        ROOT / "third_party" / "integrity.lock.json",
        ROOT / "third_party" / "registry.yaml",
        ROOT / "third_party" / "selections.yaml",
        ROOT / "third_party" / "versions.lock.yaml",
        *(ROOT / "third_party" / "components").glob("*/versions.yaml"),
    ]
    for path in sorted(paths):
        digest.update(str(path.relative_to(ROOT)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def test_verified_llm_lock_renders_vulnerable_all_profile(tmp_path: Path) -> None:
    output = tmp_path / "profile.yaml"
    result = run(
        sys.executable,
        "tools/profilectl",
        "render",
        "--profile",
        "k8s-lab-llm-vulnerable-all",
        "--run-id",
        "11111111-1111-4111-8111-111111111111",
        "--output",
        str(output),
    )
    assert result.returncode == 0, result.stderr
    profile = yaml.safe_load(output.read_text())
    lock = yaml.safe_load(LOCK.read_text())
    assert profile["metadata"]["status"] == "ready"
    assert profile["spec"]["baseLockSha256"] == hashlib.sha256(LOCK.read_bytes()).hexdigest()
    assert set(profile["spec"]["components"]) == set(lock["spec"]["components"])
    assert len(profile["spec"]["components"]) == 27
    assert profile["spec"]["blockers"] == []


def test_llm_reference_profile_renders_ready_without_mutating_upstream(tmp_path: Path) -> None:
    before = third_party_control_hash()
    output = tmp_path / "reference.yaml"
    result = run(
        sys.executable,
        "tools/profilectl",
        "render",
        "--profile",
        "k8s-lab-llm-reference",
        "--run-id",
        "22222222-2222-4222-8222-222222222222",
        "--output",
        str(output),
    )
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    profile = yaml.safe_load(output.read_text())
    assert summary["status"] == "ready"
    assert profile["metadata"]["status"] == "ready"
    assert len(profile["spec"]["components"]) == 27
    assert profile["spec"]["blockers"] == []
    assert {record["channel"] for record in profile["spec"]["components"].values()} == {
        "referenceFixed"
    }
    assert third_party_control_hash() == before


def test_single_target_and_reference_profiles_render_ready(tmp_path: Path) -> None:
    # The defect lab's live differential path depends on both channel profiles
    # rendering without blockers; autogen-studio's source-archive identity
    # must be accepted alongside git-commit identities.
    single = tmp_path / "single.yaml"
    reference = tmp_path / "reference.yaml"
    rendered_single = run(
        sys.executable,
        "tools/profilectl",
        "render",
        "--profile",
        "k8s-lab-vulnerable-single",
        "--run-id",
        "33333333-3333-4333-8333-333333333341",
        "--target",
        "frappe",
        "--output",
        str(single),
    )
    assert rendered_single.returncode == 0, rendered_single.stderr
    rendered_reference = run(
        sys.executable,
        "tools/profilectl",
        "render",
        "--profile",
        "k8s-lab-reference",
        "--run-id",
        "33333333-3333-4333-8333-333333333342",
        "--output",
        str(reference),
    )
    assert rendered_reference.returncode == 0, rendered_reference.stderr
    single_profile = yaml.safe_load(single.read_text())
    reference_profile = yaml.safe_load(reference.read_text())
    assert single_profile["metadata"]["status"] == "ready"
    assert single_profile["spec"]["blockers"] == []
    assert single_profile["spec"]["components"]["frappe"]["channel"] == "current"
    # erpnext ships inside the same bench image, so it follows the target's
    # channel instead of switching to the reference-fixed image.
    assert single_profile["spec"]["components"]["erpnext"]["channel"] == "current"
    assert (
        single_profile["spec"]["components"]["erpnext"]["digest"]
        == single_profile["spec"]["components"]["frappe"]["digest"]
    )
    others = {
        component: record["channel"]
        for component, record in single_profile["spec"]["components"].items()
        if component not in {"frappe", "erpnext"}
    }
    assert set(others.values()) == {"referenceFixed"}
    assert reference_profile["metadata"]["status"] == "ready"
    assert reference_profile["spec"]["blockers"] == []
    assert (
        reference_profile["spec"]["components"]["frappe"]["channel"] == "referenceFixed"
    )


def test_scenario_validation_rejects_a_stale_component_lock_hash(tmp_path: Path) -> None:
    scenario = {
        "apiVersion": "oa.atrium/v1",
        "kind": "Scenario",
        "metadata": {"id": "stale-lock"},
        "spec": {
            "profile": "k8s-lab-vulnerable-all",
            "componentLock": "third_party/versions.lock.yaml",
            "componentLockSha256": "0" * 64,
            "seed": 1,
            "steps": [{"action": "health"}],
            "assertions": [],
        },
    }
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(scenario), encoding="utf-8")
    result = run(sys.executable, "tools/scenario_runner", "validate", str(path))
    assert result.returncode == 1
    assert "does not match the authoritative lock" in result.stderr


def test_defect_allowlist_supports_verified_llm_lock_inventory(tmp_path: Path) -> None:
    output = tmp_path / "expected-vulnerabilities.yaml"
    rendered = run(
        sys.executable,
        "tools/defect_catalog",
        "render",
        "--output",
        str(output),
    )
    assert rendered.returncode == 0, rendered.stderr
    catalog = yaml.safe_load(output.read_text())
    assert len({item["component"] for item in catalog["spec"]["records"]}) == 27

    verified = run(
        sys.executable,
        "tools/defect_catalog",
        "verify",
        "--output",
        str(output),
    )
    assert verified.returncode == 0, verified.stderr
