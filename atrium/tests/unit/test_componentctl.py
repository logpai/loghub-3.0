from __future__ import annotations

import json
import io
import hashlib
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from tools.componentctl_lib.core import (
    ComponentError,
    ComponentManager,
    atomic_dump_yaml,
    tree_sha256,
)


@pytest.fixture
def manager(tmp_path: Path) -> ComponentManager:
    (tmp_path / "tools").mkdir()
    seed = Path(__file__).resolve().parents[2] / "tools" / "component_catalog.seed.yaml"
    shutil.copy2(seed, tmp_path / "tools" / seed.name)
    (tmp_path / "third_party").mkdir()
    control = ComponentManager(tmp_path)
    control.bootstrap()
    return control


def test_bootstrap_registers_all_components_and_is_idempotent(
    manager: ComponentManager,
) -> None:
    assert len(manager.component_ids()) == 27
    assert manager.bootstrap() == 0
    assert manager.validate_catalogs() == []
    summary = manager.inventory_summary()
    assert summary["topLevelCount"] == 27
    assert summary["categoryCounts"] == {
        "llm-agent-application": 13,
        "traditional-supporting": 14,
    }
    assert round(summary["llmApplicationRatio"], 4) == round(13 / 27, 4)
    assert manager.selected("keycloak").record["version"] == "26.4.5"
    assert manager.catalog("keycloak")["spec"]["latest"]["version"] == "26.7.1"
    assert manager.catalog("keycloak")["spec"]["referenceFixed"]["version"] == "26.4.6"
    assert "gpt-researcher" not in manager.component_ids()
    assert manager.selected("n8n").record["version"] == "2.29.7"
    assert manager.catalog("n8n")["spec"]["referenceFixed"]["version"] == "2.29.8"
    assert manager.selected("librechat").record["version"] == "0.8.2-rc1"


def test_bootstrap_seed_defaults_match_authoritative_catalogs() -> None:
    root = Path(__file__).resolve().parents[2]
    seed = yaml.safe_load((root / "tools/component_catalog.seed.yaml").read_text())
    for record in seed["spec"]["components"]:
        catalog = yaml.safe_load(
            (root / "third_party/components" / record["id"] / "versions.yaml").read_text()
        )
        assert record["current"]["version"] == catalog["spec"]["current"]["version"]
        assert record["referenceFixed"]["version"] == catalog["spec"]["referenceFixed"]["version"]


def test_refresh_preserves_resolved_identity_closure_and_valid_selection(
    manager: ComponentManager,
) -> None:
    commit = "e" * 40
    digest = "sha256:" + "f" * 64
    manager._update_version_record(
        "apache-apisix",
        "2.12.0",
        {"sourceCommit": commit, "digest": digest},
    )
    manager.select("apache-apisix", "2.12.0")
    closure_path = (
        manager.repository_root / manager.selected("apache-apisix").record["runtimeClosure"]
    )
    closure_before = closure_path.read_bytes()

    manager.bootstrap(refresh=True)

    selected = manager.selected("apache-apisix")
    assert selected.record["version"] == "2.12.0"
    assert selected.record["sourceCommit"] == commit
    assert selected.record["digest"] == digest
    assert closure_path.read_bytes() == closure_before


def test_refresh_drops_an_evidence_snapshot_when_the_registered_source_changes(
    manager: ComponentManager,
) -> None:
    manager._update_version_record(
        "anythingllm",
        "1.9.1",
        {
            "evidenceSnapshot": {
                "source": "https://example.test/obsolete-advisory",
                "file": "obsolete.snapshot",
                "sha256": "sha256:" + "a" * 64,
            }
        },
    )

    manager.bootstrap(refresh=True)

    assert manager.find_version("anythingllm", "1.9.1")[0]["evidenceSnapshot"] is None


def test_refresh_preserves_fixed_evidence_after_fix_metadata_is_merged(
    manager: ComponentManager,
) -> None:
    commit = "d" * 40
    fix_url = "https://github.com/langgenius/dify/pull/29425"
    manager.record_fix_evidence(
        "dify",
        "1.11.0",
        evidence=fix_url,
        fix_refs=[fix_url],
        fix_commit=commit,
    )
    snapshot = {
        "source": fix_url,
        "file": "fixed.snapshot",
        "sha256": "sha256:" + "a" * 64,
    }
    manager._update_version_record("dify", "1.11.0", {"evidenceSnapshot": snapshot})

    manager.bootstrap(refresh=True)

    assert manager.find_version("dify", "1.11.0")[0]["evidenceSnapshot"] == snapshot


def test_select_changes_only_pointer_and_restore_uses_current(
    manager: ComponentManager,
) -> None:
    catalog_path = manager.third_party_root / "components/apache-apisix/versions.yaml"
    before = catalog_path.read_bytes()

    selected = manager.select("apache-apisix", "2.12.0")

    assert selected.channel == "switchableBuggyVersions"
    assert selected.record["version"] == "2.12.0"
    assert catalog_path.read_bytes() == before
    assert manager.selected("apache-apisix").record["version"] == "2.12.0"

    manager.restore("apache-apisix")
    assert manager.selected("apache-apisix").record["version"] == "3.9.0"


def test_unregistered_version_is_rejected(manager: ComponentManager) -> None:
    with pytest.raises(ComponentError, match="not registered"):
        manager.select("redis", "latest")


def test_set_current_requires_verified_buggy_version_and_preserves_previous(
    manager: ComponentManager,
) -> None:
    with pytest.raises(ComponentError, match="verified"):
        manager.set_current("apache-apisix", "2.12.0")
    manager._update_version_record("apache-apisix", "2.12.0", {"verificationStatus": "verified"})

    selected = manager.set_current("apache-apisix", "2.12.0")

    catalog = manager.catalog("apache-apisix")["spec"]
    assert selected.channel == "current"
    assert catalog["current"]["version"] == "2.12.0"
    assert any(item["version"] == "3.9.0" for item in catalog["switchableBuggyVersions"])
    with pytest.raises(ComponentError, match="vulnerable"):
        manager.set_current("apache-apisix", "3.9.1")


def test_record_reference_fixed_replaces_candidate_record(
    manager: ComponentManager,
) -> None:
    manager.record_reference_fixed(
        "erpnext",
        version="v15.104.3",
        source_ref="v15.104.3",
        image=None,
        evidence="https://example.test/fixed-release",
        fix_refs=["https://example.test/fix-pr"],
        fix_commit="f" * 40,
    )

    reference = manager.catalog("erpnext")["spec"]["referenceFixed"]
    assert reference["version"] == "v15.104.3"
    assert reference["sourceRef"] == "v15.104.3"
    assert reference["image"] is None
    assert reference["verificationStatus"] == "candidate"
    assert reference["sourceCommit"] is None
    assert reference["fixesBugRefs"] == ["CVE-2026-44445", "GHSA-mhm9-75w7-423r"]
    assert reference["fixEvidence"] == "https://example.test/fixed-release"
    assert reference["fixRefs"] == ["https://example.test/fix-pr"]
    assert reference["fixCommit"] == "f" * 40


def test_add_buggy_version_and_record_image_are_catalog_controlled(
    manager: ComponentManager,
) -> None:
    manager.add_buggy_version(
        "frappe",
        version="v15.78.0-test",
        source_ref="v15.78.0-test",
        evidence="https://example.test/advisory",
        bug_refs=["CVE-TEST-0001"],
        fixed_in=["v15.106.0"],
        image="docker.io/frappe/erpnext:v15.75.0",
    )

    selected = manager.select("frappe", "v15.78.0-test")
    assert selected.channel == "switchableBuggyVersions"
    assert selected.record["image"] == "docker.io/frappe/erpnext:v15.75.0"
    with pytest.raises(ComponentError, match="already registered"):
        manager.add_buggy_version(
            "frappe",
            version="v15.78.0-test",
            source_ref="v15.78.0-test",
            evidence="https://example.test/advisory",
            bug_refs=["CVE-TEST-0001"],
            fixed_in=["v15.106.0"],
            image=None,
        )

    manager.record_image("erpnext", "v15.75.0", image="docker.io/frappe/erpnext:v15.75.0")
    current = manager.catalog("erpnext")["spec"]["current"]
    assert current["image"] == "docker.io/frappe/erpnext:v15.75.0"
    assert current["digest"] is None


def test_record_image_accepts_an_explicit_locally_verified_digest(
    manager: ComponentManager,
) -> None:
    digest = "sha256:" + "4" * 64
    manager.record_image(
        "langroid",
        "0.62.0",
        image="localhost:5001/oa/langroid:0.62.0",
        digest=digest,
    )

    current = manager.catalog("langroid")["spec"]["current"]
    closure = yaml.safe_load(
        (manager.repository_root / current["runtimeClosure"]).read_text(encoding="utf-8")
    )
    assert current["digest"] == digest
    primary = next(
        item for item in closure["spec"]["artifacts"] if item["id"] == "primary-runtime"
    )
    assert primary["digest"] == digest
    assert current["verificationStatus"] == "candidate"


def test_release_artifact_is_downloaded_locked_and_checked(
    manager: ComponentManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"locked plugin artifact\n"

    class Response(io.BytesIO):
        def geturl(self) -> str:
            return "https://downloads.example.test/user_oidc.tar.gz"

    monkeypatch.setattr(
        "tools.componentctl_lib.core.urllib.request.urlopen",
        lambda *_args, **_kwargs: Response(content),
    )
    manager.record_artifact(
        "autogen-studio",
        "0.4.2.1",
        artifact="https://example.test/user_oidc.tar.gz",
    )
    digest, relative = manager.resolve_artifact("autogen-studio", "0.4.2.1")
    selected = manager.selected("autogen-studio").record
    assert selected["artifact"] == "https://example.test/user_oidc.tar.gz"
    assert selected["artifactDigest"] == digest
    assert selected["artifactFile"] == relative
    assert (manager.repository_root / relative).read_bytes() == content


def test_candidate_versions_block_deployment_lock(manager: ComponentManager) -> None:
    errors = manager.validate_catalogs(profile="k8s-lab-llm-vulnerable-all")
    assert len(errors) >= 26
    assert "selected version is not verified" in "\n".join(errors)
    with pytest.raises(ComponentError, match="Deployment lock blocked"):
        manager.render_lock("k8s-lab-llm-vulnerable-all")
    assert not manager.lock_path.exists()


def test_license_approval_is_scoped_and_snapshot_bound(
    manager: ComponentManager, tmp_path: Path
) -> None:
    record = tmp_path / "license-approval.yaml"
    approval = {
        "apiVersion": "oa.atrium/v1",
        "kind": "LicenseApprovalRecord",
        "metadata": {
            "approvedBy": "project-owner-directive",
            "approvedAt": "2026-08-18T00:00:00Z",
        },
        "spec": {
            "decision": "approved-for-isolated-research",
            "scope": {
                "localOnly": True,
                "syntheticDataOnly": True,
                "publicIngressAllowed": False,
                "productionUseAllowed": False,
                "upstreamModificationAllowed": False,
            },
            "components": manager.component_ids(),
            "licenseSnapshotSetSha256": manager._license_snapshot_set_digest(),
            "customLicenseRestrictions": {
                "dify": ["single-workspace", "retain-branding"]
            },
        },
    }
    atomic_dump_yaml(record, approval)

    manager.approve_license("dify", record)

    governance = manager.catalog("dify")["spec"]["governance"]
    assert governance["licenseApproval"] == "approved"
    assert governance["approvalRecord"] == record.relative_to(tmp_path).as_posix()

    approval["spec"]["licenseSnapshotSetSha256"] = "sha256:" + "0" * 64
    atomic_dump_yaml(record, approval)
    with pytest.raises(ComponentError, match="snapshot set"):
        manager.approve_license("apache-apisix", record)


def test_tree_hash_is_deterministic_and_detects_content_change(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "regular.txt").write_text("one\n", encoding="utf-8")
    executable = checkout / "run.sh"
    executable.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.chmod(0o755)
    (checkout / ".git").mkdir()
    (checkout / ".git/ignored").write_text("ignored", encoding="utf-8")

    first = tree_sha256(checkout)
    (checkout / ".git/ignored").write_text("changed", encoding="utf-8")
    assert tree_sha256(checkout) == first
    (checkout / "regular.txt").write_text("two\n", encoding="utf-8")
    assert tree_sha256(checkout) != first


def test_materialize_uses_exact_commit_and_makes_checkout_read_only(
    manager: ComponentManager, tmp_path: Path
) -> None:
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=upstream, check=True)
    (upstream / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "fixture"], cwd=upstream, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()

    metadata_path = manager.third_party_root / "components/redis/component.yaml"
    metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
    metadata["spec"]["repository"] = str(upstream)
    atomic_dump_yaml(metadata_path, metadata)
    catalog_path = manager.third_party_root / "components/redis/versions.yaml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    catalog["spec"]["upstream"]["repository"] = str(upstream)
    catalog["spec"]["current"]["sourceCommit"] = commit
    atomic_dump_yaml(catalog_path, catalog)

    entry = manager.materialize("redis")
    checkout = manager.repository_root / entry["checkout"]

    assert (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
        == commit
    )
    assert stat.S_IMODE(checkout.stat().st_mode) == 0o555
    assert stat.S_IMODE((checkout / "README.md").stat().st_mode) == 0o444
    assert manager.verify_integrity("redis") == []

    checkout.chmod(0o755)
    untracked = checkout / "unexpected.txt"
    untracked.write_text("must fail the immutable tree hash\n", encoding="utf-8")
    assert manager.verify_integrity("redis") == ["redis: tree hash mismatch"]


def test_materialize_registered_version_does_not_change_selection(
    manager: ComponentManager, tmp_path: Path
) -> None:
    upstream = tmp_path / "version-without-selection"
    upstream.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=upstream, check=True)
    (upstream / "README.md").write_text("reference\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "reference"], cwd=upstream, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()
    catalog_path = manager.third_party_root / "components/redis/versions.yaml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    catalog["spec"]["upstream"]["repository"] = str(upstream)
    catalog["spec"]["referenceFixed"]["sourceCommit"] = commit
    atomic_dump_yaml(catalog_path, catalog)

    entry = manager.materialize("redis", "7.2.4")

    assert entry["version"] == "7.2.4"
    assert manager.selected("redis").record["version"] == "7.2.3"
    integrity = json.loads(manager.integrity_path.read_text(encoding="utf-8"))
    assert "redis" not in integrity["components"]
    assert manager.reconcile_integrity_index() == 0


def test_sha256_locked_source_archive_materializes_without_git(
    manager: ComponentManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive_buffer = io.BytesIO()
    payload = b"immutable package source\n"
    with tarfile.open(fileobj=archive_buffer, mode="w:gz") as archive:
        member = tarfile.TarInfo("package/README.md")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
        license_payload = b"fixture package license\n"
        license_member = tarfile.TarInfo("package/LICENSE")
        license_member.size = len(license_payload)
        archive.addfile(license_member, io.BytesIO(license_payload))
    archive_bytes = archive_buffer.getvalue()
    digest = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()
    manager._update_version_record(
        "praisonai",
        "v4.6.33",
        {
            "sourceCommit": None,
            "sourceArchive": "https://files.example.test/praisonai-v4.6.33.tar.gz",
            "sourceArchiveChecksum": digest,
        },
    )

    def download(_url: str, expected: str, target: Path) -> None:
        assert expected == digest
        target.write_bytes(archive_bytes)
        target.chmod(0o444)

    monkeypatch.setattr(ComponentManager, "_download_locked_file", staticmethod(download))

    entry = manager.materialize("praisonai", "v4.6.33")

    assert entry["materializationType"] == "source-archive"
    assert entry["sourceArchiveChecksum"] == digest
    checkout = manager.repository_root / entry["checkout"]
    assert (checkout / "package" / "README.md").read_bytes() == payload
    assert manager.verify_integrity("praisonai") == []
    snapshot = manager.record_license_snapshot("praisonai", "v4.6.33")
    assert snapshot["sourcePath"] == "package/LICENSE"
    assert snapshot["sha256"] == "sha256:" + hashlib.sha256(license_payload).hexdigest()


def test_integrity_retains_vulnerable_and_reference_materializations(
    manager: ComponentManager, tmp_path: Path
) -> None:
    upstream = tmp_path / "two-version-upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=upstream, check=True)
    readme = upstream / "README.md"
    readme.write_text("vulnerable\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "vulnerable"], cwd=upstream, check=True)
    vulnerable_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=upstream, text=True
    ).strip()
    readme.write_text("fixed\n", encoding="utf-8")
    subprocess.run(["git", "commit", "--quiet", "-am", "fixed"], cwd=upstream, check=True)
    fixed_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=upstream, text=True
    ).strip()

    catalog_path = manager.third_party_root / "components/redis/versions.yaml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    catalog["spec"]["upstream"]["repository"] = str(upstream)
    atomic_dump_yaml(catalog_path, catalog)
    manager.record_reference_fixed(
        "redis",
        version="7.2.4",
        source_ref="7.2.4",
        image="docker.io/library/redis:7.2.4-bookworm",
        evidence="https://example.test/redis-fixed",
        fix_refs=["https://example.test/redis-fix-commit"],
        fix_commit=fixed_commit,
    )
    manager._update_version_record("redis", "7.2.3", {"sourceCommit": vulnerable_commit})
    manager._update_version_record("redis", "7.2.4", {"sourceCommit": fixed_commit})

    manager.select("redis", "7.2.3")
    vulnerable = manager.materialize("redis")
    manager.select("redis", "7.2.4")
    fixed = manager.materialize("redis")

    integrity = json.loads(manager.integrity_path.read_text(encoding="utf-8"))
    assert set(integrity["materializations"]["redis"]) == {"7.2.3", "7.2.4"}
    assert integrity["components"]["redis"] == fixed
    assert manager.verify_integrity("redis") == []
    assert manager.verify_integrity("redis", selected_only=True) == []

    vulnerable_readme = manager.repository_root / vulnerable["checkout"] / "README.md"
    vulnerable_readme.chmod(0o644)
    vulnerable_readme.write_text("tampered\n", encoding="utf-8")
    errors = manager.verify_integrity("redis")
    assert "redis@7.2.3: tree hash mismatch" in errors
    assert manager.verify_integrity("redis", selected_only=True) == []


def test_integrity_retains_superseded_reference_materialization(
    manager: ComponentManager, tmp_path: Path
) -> None:
    upstream = tmp_path / "superseded-reference-upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=upstream, check=True)
    (upstream / "README.md").write_text("fixed candidate\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "fixed candidate"], cwd=upstream, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()

    catalog_path = manager.third_party_root / "components/redis/versions.yaml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    catalog["spec"]["upstream"]["repository"] = str(upstream)
    atomic_dump_yaml(catalog_path, catalog)
    manager.record_reference_fixed(
        "redis",
        version="7.2.4",
        source_ref="7.2.4",
        image=None,
        evidence="https://example.test/first-fixed",
        fix_refs=["https://example.test/first-fix"],
        fix_commit=commit,
    )
    manager._update_version_record("redis", "7.2.4", {"sourceCommit": commit})
    manager.select("redis", "7.2.4")
    manager.materialize("redis")

    manager.record_reference_fixed(
        "redis",
        version="7.2.5",
        source_ref="7.2.5",
        image=None,
        evidence="https://example.test/compatible-fixed",
        fix_refs=["https://example.test/compatible-fix"],
        fix_commit=commit,
    )

    assert manager.verify_integrity("redis") == []


def test_resolve_source_peels_annotated_tag(manager: ComponentManager, tmp_path: Path) -> None:
    upstream = tmp_path / "annotated-upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=upstream, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=upstream, check=True)
    (upstream / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "fixture"], cwd=upstream, check=True)
    subprocess.run(
        ["git", "tag", "-a", "7.2.3", "-m", "annotated fixture"],
        cwd=upstream,
        check=True,
    )
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()
    (upstream / "agent.txt").write_text("different suffix tag\n", encoding="utf-8")
    subprocess.run(["git", "add", "agent.txt"], cwd=upstream, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "suffix tag"], cwd=upstream, check=True)
    subprocess.run(["git", "tag", "agent/7.2.3"], cwd=upstream, check=True)
    tag_object = subprocess.check_output(
        ["git", "rev-parse", "7.2.3"], cwd=upstream, text=True
    ).strip()
    assert commit != tag_object

    catalog_path = manager.third_party_root / "components/redis/versions.yaml"
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    catalog["spec"]["upstream"]["repository"] = str(upstream)
    atomic_dump_yaml(catalog_path, catalog)

    assert manager.resolve_source("redis", "7.2.3") == commit
    assert manager.selected("redis").record["sourceCommit"] == commit


def test_verified_catalogs_render_lock_deploy_values_and_runtime_check(
    manager: ComponentManager,
) -> None:
    integrity_components: dict[str, Any] = {}
    integrity: dict[str, Any] = {
        "schemaVersion": 1,
        "generatedBy": "test",
        "components": integrity_components,
        "materializations": {},
    }
    commit = "a" * 40
    digest = "sha256:" + "b" * 64
    for component_id in manager.component_ids():
        selected = manager.selected(component_id)
        license_file = (
            manager.third_party_root / "components" / component_id / "license-fixture.txt"
        )
        license_file.write_text("fixture license\n", encoding="utf-8")
        license_digest = "sha256:" + hashlib.sha256(license_file.read_bytes()).hexdigest()
        updates = {
            "verificationStatus": "verified",
            "sourceCommit": commit,
            "licenseSnapshot": {
                "sourceIdentity": commit,
                "sourcePath": "LICENSE",
                "sha256": license_digest,
                "file": license_file.relative_to(manager.repository_root).as_posix(),
                "recordedAt": "2026-08-18T00:00:00Z",
            },
        }
        if selected.record.get("image"):
            updates["digest"] = digest
        manager._update_version_record(component_id, selected.record["version"], updates)
        catalog_path = manager.third_party_root / "components" / component_id / "versions.yaml"
        catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
        catalog["spec"]["governance"]["licenseApproval"] = "approved"
        atomic_dump_yaml(catalog_path, catalog)
        selected = manager.selected(component_id)
        closure_path = manager.repository_root / selected.record["runtimeClosure"]
        closure = yaml.safe_load(closure_path.read_text(encoding="utf-8"))
        closure["spec"]["status"] = "verified"
        if not closure["spec"]["artifacts"]:
            closure["spec"]["artifacts"] = [
                {
                    "id": "fixture-runtime",
                    "type": "test-artifact",
                    "reference": f"fixture:{component_id}:{selected.record['version']}",
                    "digest": digest,
                    "status": "verified",
                }
            ]
        for artifact in closure["spec"]["artifacts"]:
            artifact["digest"] = digest
            artifact["status"] = "verified"
        atomic_dump_yaml(closure_path, closure)
        integrity_components[component_id] = {
            "version": selected.record["version"],
            "sourceRef": selected.record["sourceRef"],
            "sourceCommit": commit,
            "checkout": f"third_party/components/{component_id}/checkouts/{selected.record['version']}",
            "treeSha256": "sha256:" + "c" * 64,
        }
        integrity["materializations"][component_id] = {
            selected.record["version"]: integrity_components[component_id]
        }
    manager.integrity_path.write_text(json.dumps(integrity), encoding="utf-8")

    lock = manager.render_lock("k8s-lab-llm-vulnerable-all")
    rendered = manager.render_deploy_values()
    assert manager.verify_checked_lock() == []
    assert len(lock["spec"]["components"]) == 27
    assert all(path.is_file() for path in rendered)
    env_text = (manager.repository_root / "deploy/generated/component-images.env").read_text(
        encoding="utf-8"
    )
    assert f"REDIS_IMAGE=docker.io/library/redis:7.2.3-bookworm@{digest}" in env_text
    redis_runtime = lock["spec"]["components"]["redis"]["runtimeArtifacts"]
    assert redis_runtime[0]["reference"].endswith(f"@{digest}")
    generated_values = yaml.safe_load(
        (manager.repository_root / "deploy/generated/versions.values.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert generated_values["components"]["redis"]["runtimeArtifacts"] == redis_runtime

    runtime = {
        "components": {
            component_id: {
                "version": value["version"],
                "sourceCommit": value["sourceCommit"],
                "sourceArchiveChecksum": value["sourceArchiveChecksum"],
                "digest": value["digest"],
                "artifactDigest": value["artifactDigest"],
                "runtimeClosureDigest": value["runtimeClosureDigest"],
                "runtimeArtifacts": value["runtimeArtifacts"],
            }
            for component_id, value in lock["spec"]["components"].items()
        }
    }
    runtime_path = manager.repository_root / "runtime.yaml"
    runtime_path.write_text(yaml.safe_dump(runtime), encoding="utf-8")
    assert manager.verify_runtime_manifest(runtime_path) == []
    runtime["components"]["redis"]["version"] = "unexpected"
    runtime_path.write_text(yaml.safe_dump(runtime), encoding="utf-8")
    assert "runtime version" in manager.verify_runtime_manifest(runtime_path)[0]


def test_ratio_category_and_runtime_closure_are_hard_gates(manager: ComponentManager) -> None:
    metadata_path = manager.third_party_root / "components/dify/component.yaml"
    metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
    metadata["spec"]["category"] = "traditional-supporting"
    atomic_dump_yaml(metadata_path, metadata)
    errors = manager.validate_catalogs()
    assert "registry category traditional-supporting must contain 14 products; found 15" in errors
    assert "registry category llm-agent-application must contain 13 products; found 12" in errors
    assert any("registry LLM application ratio must be at least" in e for e in errors)

    metadata["spec"]["category"] = "llm-agent-application"
    atomic_dump_yaml(metadata_path, metadata)
    closure_path = manager.repository_root / manager.selected("dify").record["runtimeClosure"]
    closure_path.unlink()
    assert any("runtime closure does not exist" in error for error in manager.validate_catalogs())


def test_legacy_or_partial_deployment_lock_cannot_match_new_inventory(
    manager: ComponentManager,
) -> None:
    manager.lock_path.write_text(
        yaml.safe_dump(
            {
                "spec": {
                    "components": {
                        "redis": {
                            "verificationStatus": "verified",
                            "category": "traditional-supporting",
                            "ratioCount": True,
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    errors = manager.verify_checked_lock()
    assert any("missing active products" in error for error in errors)
    assert "deployment lock must contain 27 products; found 1" in errors


def test_checked_lock_rejects_unqualified_or_stale_runtime_artifacts(
    manager: ComponentManager,
) -> None:
    manager.lock_path.write_text(
        yaml.safe_dump(
            {
                "spec": {
                    "components": {
                        component_id: {
                            "version": manager.selected(component_id).record["version"],
                            "verificationStatus": "verified",
                            "category": manager.component_metadata(component_id)["spec"][
                                "category"
                            ],
                            "ratioCount": True,
                            "runtimeClosureDigest": "sha256:" + "a" * 64,
                            "runtimeArtifacts": [
                                {
                                    "id": "primary-runtime",
                                    "type": "oci-image",
                                    "reference": "example.invalid/product:latest",
                                    "digest": "sha256:" + "b" * 64,
                                    "status": "verified",
                                }
                            ],
                        }
                        for component_id in manager.component_ids()
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    errors = manager.verify_checked_lock()

    assert any("execution reference is not digest-qualified" in error for error in errors)
    assert any("runtime closure is stale" in error for error in errors)


def test_candidate_evidence_requires_reproduction_and_fixed_proof(
    manager: ComponentManager,
) -> None:
    current_errors = manager.verify_evidence("dify", "1.10.1-fix.1")
    assert "a non-destructive before/after reproduction test is required" in current_errors
    assert "an archived upstream evidence snapshot is required" in current_errors
    fixed_errors = manager.verify_evidence("dify", "1.11.0")
    assert any("fixing commit" in error for error in fixed_errors)
    assert any("reproduction test" in error for error in fixed_errors)


def test_fix_evidence_and_reproduction_are_version_scoped(
    manager: ComponentManager,
) -> None:
    probe = manager.repository_root / "tests/component-compatibility/dify/probe.py"
    probe.parent.mkdir(parents=True)
    probe.write_text("raise SystemExit(0)\n", encoding="utf-8")
    commit = "d" * 40

    manager.record_fix_evidence(
        "dify",
        "1.11.0",
        evidence="https://github.com/langgenius/dify/pull/29425",
        fix_refs=[
            "https://github.com/langgenius/dify/pull/29425",
            f"https://github.com/langgenius/dify/commit/{commit}",
        ],
        fix_commit=commit,
    )
    manager.record_reproduction(
        "dify", "1.10.1-fix.1", "tests/component-compatibility/dify/probe.py"
    )
    manager.record_reproduction("dify", "1.11.0", "tests/component-compatibility/dify/probe.py")

    current = manager.catalog("dify")["spec"]["current"]
    fixed = manager.catalog("dify")["spec"]["referenceFixed"]
    assert current["reproductionTest"] == fixed["reproductionTest"]
    assert fixed["fixCommit"] == commit
    assert fixed["fixesBugRefs"] == current["bugRefs"]
    with pytest.raises(ComponentError, match="referenceFixed"):
        manager.record_fix_evidence(
            "dify",
            "1.10.1-fix.1",
            evidence="https://example.test/fix",
            fix_refs=["https://example.test/fix"],
            fix_commit=commit,
        )
    with pytest.raises(ComponentError, match="must be under"):
        manager.record_reproduction("dify", "1.11.0", "README.md")


def test_registered_reproduction_uses_materialized_checkout_and_channel_expectation(
    manager: ComponentManager,
) -> None:
    probe = manager.repository_root / "tests/component-compatibility/dify/probe.py"
    probe.parent.mkdir(parents=True)
    probe.write_text(
        "import argparse\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('--checkout', required=True)\n"
        "parser.add_argument('--expect', required=True)\n"
        "args = parser.parse_args()\n"
        "print(args.expect)\n",
        encoding="utf-8",
    )
    checkout = manager.third_party_root / "components/dify/checkouts/1.10.1-fix.1"
    checkout.mkdir(parents=True)
    manager.integrity_path.write_text(
        json.dumps(
            {
                "components": {},
                "materializations": {
                    "dify": {
                        "1.10.1-fix.1": {
                            "checkout": checkout.relative_to(manager.repository_root).as_posix()
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    manager.record_reproduction(
        "dify", "1.10.1-fix.1", "tests/component-compatibility/dify/probe.py"
    )

    assert manager.test_reproduction("dify", "1.10.1-fix.1") == "vulnerable"


def test_archive_evidence_is_hashed_and_required_for_verification(
    manager: ComponentManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"authoritative advisory fixture\n"

    class Response(io.BytesIO):
        headers = {"Content-Type": "text/html; charset=utf-8"}

        def geturl(self) -> str:
            return "https://github.com/langgenius/dify/security/advisories/GHSA-phpv-94hg-fv9g"

        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    monkeypatch.setattr(
        "tools.componentctl_lib.core.urllib.request.urlopen",
        lambda *_args, **_kwargs: Response(content),
    )
    reproduction = manager.repository_root / "tests" / "compatibility" / "dify-before-after.sh"
    reproduction.parent.mkdir(parents=True, exist_ok=True)
    reproduction.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    manager._update_version_record(
        "dify",
        "1.10.1-fix.1",
        {"reproductionTest": "tests/compatibility/dify-before-after.sh"},
    )

    snapshot = manager.archive_evidence("dify", "1.10.1-fix.1")

    assert snapshot["sha256"] == "sha256:" + hashlib.sha256(content).hexdigest()
    assert manager.verify_evidence("dify", "1.10.1-fix.1") == []


def test_runtime_artifact_updates_are_version_scoped_and_promotable(
    manager: ComponentManager,
) -> None:
    closure_path = manager.repository_root / manager.selected("praisonai").record[
        "runtimeClosure"
    ]
    closure = yaml.safe_load(closure_path.read_text(encoding="utf-8"))
    closure["spec"]["artifacts"] = []
    atomic_dump_yaml(closure_path, closure)
    digest = "sha256:" + "d" * 64
    manager.record_runtime_artifact(
        "praisonai",
        "v4.6.33",
        artifact_id="python-wheel",
        artifact_type="python-wheel",
        reference="pypi:praisonaiagents==4.6.33",
        digest=digest,
    )
    manager.promote_runtime_closure("praisonai", "v4.6.33")
    closure = yaml.safe_load(closure_path.read_text(encoding="utf-8"))
    assert closure["spec"]["status"] == "verified"
    assert closure["spec"]["artifacts"] == [
        {
            "id": "python-wheel",
            "type": "python-wheel",
            "reference": "pypi:praisonaiagents==4.6.33",
            "digest": digest,
            "status": "verified",
        }
    ]


def test_runtime_image_resolution_updates_only_the_requested_closure_artifact(
    manager: ComponentManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    digest = "sha256:" + "9" * 64
    manager.record_runtime_artifact(
        "dify",
        "1.10.1-fix.1",
        artifact_id="web",
        artifact_type="oci-image",
        reference="docker.io/langgenius/dify-web:1.10.1-fix.1",
        digest=None,
    )
    monkeypatch.setattr(
        "tools.componentctl_lib.core.run",
        lambda command, **_kwargs: f"Name: {command[-1]}\nDigest: {digest}\n",
    )

    assert manager.resolve_runtime_artifact("dify", "1.10.1-fix.1", "web") == digest
    closure_path = manager.repository_root / manager.selected("dify").record["runtimeClosure"]
    closure = yaml.safe_load(closure_path.read_text(encoding="utf-8"))
    web = next(item for item in closure["spec"]["artifacts"] if item["id"] == "web")
    assert web["digest"] == digest
    assert web["status"] == "candidate"
