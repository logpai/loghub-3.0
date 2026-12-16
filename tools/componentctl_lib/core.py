from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]


VALID_STATUSES = {"candidate", "verified", "blocked", "retired"}
VALID_CATEGORIES = {"traditional-supporting", "llm-agent-application"}
VALID_LICENSE_CLASSES = {"osi-approved", "source-available/custom-license"}
SHA256_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
VULNERABLE_PROFILES = {
    "dev-compose-vulnerable",
    "dev-compose-llm-vulnerable",
    "kind-ci-vulnerable",
    "kind-ci-llm-vulnerable",
    "k8s-lab-vulnerable-all",
    "k8s-lab-vulnerable-single",
    "k8s-lab-vulnerable-fault",
    "k8s-lab-llm-vulnerable-all",
    "k8s-lab-llm-vulnerable-single",
    "k8s-lab-llm-vulnerable-fault",
}


class ComponentError(RuntimeError):
    """A user-facing component management error."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ComponentError(f"Required file does not exist: {path}")
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ComponentError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ComponentError(f"Expected a YAML mapping in {path}")
    return value


def atomic_dump_yaml(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(value, sort_keys=False, allow_unicode=True, width=120)
    _atomic_write(path, rendered)


def atomic_dump_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def immutable_oci_reference(reference: str, digest: str) -> str:
    """Render an OCI reference that cannot drift even when upstream used a floating tag."""
    if not SHA256_PATTERN.fullmatch(digest):
        raise ComponentError("OCI runtime artifact digest must be SHA-256")
    repository_and_tag = reference.split("@", 1)[0]
    if not repository_and_tag:
        raise ComponentError("OCI runtime artifact reference is required")
    return f"{repository_and_tag}@{digest}"


def locked_runtime_artifacts(artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy closure records and make every OCI execution reference digest-qualified."""
    locked: list[dict[str, Any]] = []
    for source in artifacts:
        artifact = dict(source)
        if artifact.get("type") == "oci-image":
            artifact["reference"] = immutable_oci_reference(
                str(artifact.get("reference") or ""), str(artifact.get("digest") or "")
            )
        locked.append(artifact)
    return locked


def _atomic_write(path: Path, content: str) -> None:
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # mkstemp forces 0600; keep the mode of a replaced file, or default to
        # 0644 so bind-mounted artifacts stay readable inside containers
        try:
            mode = path.stat().st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def run(command: list[str], *, cwd: Path | None = None) -> str:
    process = subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if process.returncode != 0:
        detail = (
            process.stderr.strip() or process.stdout.strip() or f"exit code {process.returncode}"
        )
        raise ComponentError(f"Command failed ({' '.join(command)}): {detail}")
    return process.stdout.strip()


def tree_sha256(root: Path) -> str:
    if not root.is_dir():
        raise ComponentError(f"Checkout does not exist: {root}")
    digest = hashlib.sha256()
    paths = sorted(
        (path for path in root.rglob("*") if ".git" not in path.relative_to(root).parts),
        key=lambda path: path.relative_to(root).as_posix(),
    )
    for path in paths:
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(relative)
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(b"L\0")
            digest.update(os.readlink(path).encode("utf-8"))
        elif path.is_dir():
            digest.update(b"D\0")
        elif path.is_file():
            executable = bool(path.stat().st_mode & stat.S_IXUSR)
            digest.update(b"X\0" if executable else b"F\0")
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        else:
            raise ComponentError(f"Unsupported checkout entry: {path}")
        digest.update(b"\0")
    return f"sha256:{digest.hexdigest()}"


def make_read_only(root: Path) -> None:
    for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        if path.is_dir():
            path.chmod(0o555)
        elif mode & stat.S_IXUSR:
            path.chmod(0o555)
        else:
            path.chmod(0o444)
    root.chmod(0o555)


def version_key(value: Any) -> str:
    return str(value)


def normalize_version_record(record: dict[str, Any], *, fixed: bool = False) -> dict[str, Any]:
    normalized = dict(record)
    normalized["version"] = version_key(normalized["version"])
    normalized["sourceRef"] = version_key(normalized.get("sourceRef", normalized["version"]))
    normalized.setdefault("sourceCommit", None)
    normalized.setdefault("image", None)
    normalized.setdefault("digest", None)
    normalized.setdefault("artifact", None)
    normalized.setdefault("artifactDigest", None)
    normalized.setdefault("artifactFile", None)
    normalized.setdefault("bugRefs", [] if fixed else normalized.get("bugRefs", []))
    normalized.setdefault("fixedIn", [])
    normalized.setdefault("evidence", None)
    normalized.setdefault("verificationStatus", "candidate")
    normalized.setdefault("verification", None)
    normalized.setdefault("evidenceSnapshot", None)
    normalized.setdefault("licenseSnapshot", None)
    if fixed:
        normalized.setdefault("fixesBugRefs", [])
        normalized.setdefault("fixEvidence", None)
        normalized.setdefault("fixRefs", [])
        normalized.setdefault("fixCommit", None)
    return normalized


@dataclass(frozen=True)
class SelectedVersion:
    component_id: str
    channel: str
    record: dict[str, Any]


class ComponentManager:
    def __init__(self, repository_root: Path, third_party_root: Path | None = None) -> None:
        self.repository_root = repository_root.resolve()
        configured_root = third_party_root or (self.repository_root / "third_party")
        self.third_party_root = configured_root.resolve()
        expected_root = (self.repository_root / "third_party").resolve()
        if self.third_party_root != expected_root:
            raise ComponentError(
                f"OA_THIRD_PARTY_ROOT must resolve to {expected_root}; got {self.third_party_root}"
            )
        self.registry_path = self.third_party_root / "registry.yaml"
        self.selections_path = self.third_party_root / "selections.yaml"
        self.integrity_path = self.third_party_root / "integrity.lock.json"
        self.lock_path = self.third_party_root / "versions.lock.yaml"
        self.models_lock_path = self.third_party_root / "models.lock.yaml"

    @property
    def seed_path(self) -> Path:
        return self.repository_root / "tools" / "component_catalog.seed.yaml"

    def bootstrap(self, *, refresh: bool = False) -> int:
        seed = load_yaml(self.seed_path)
        components = seed.get("spec", {}).get("components")
        policy = seed.get("spec", {}).get("inventoryPolicy", {})
        expected_count = policy.get("topLevelCount")
        expected_categories = policy.get("categoryCounts")
        if not isinstance(components, list) or not isinstance(expected_count, int):
            raise ComponentError("Catalog seed must define components and inventoryPolicy")
        if len(components) != expected_count:
            raise ComponentError(f"Catalog seed must contain exactly {expected_count} components")
        if (
            not isinstance(expected_categories, dict)
            or set(expected_categories) != VALID_CATEGORIES
        ):
            raise ComponentError("Catalog seed must define both required category counts")

        registry_items: list[dict[str, Any]] = []
        selection_items: dict[str, Any] = {}
        existing_selections: dict[str, Any] = {}
        if self.selections_path.is_file():
            existing_selections = (
                load_yaml(self.selections_path).get("spec", {}).get("components", {})
            )
        created = 0
        for component in components:
            component_id = self._valid_component_id(component.get("id"))
            component_root = self.third_party_root / "components" / component_id
            component_root.mkdir(parents=True, exist_ok=True)
            registry_items.append(
                {
                    "id": component_id,
                    "catalog": f"components/{component_id}/versions.yaml",
                    "metadata": f"components/{component_id}/component.yaml",
                    "compatibilityGroup": component["compatibilityGroup"],
                    "compatibilityTest": [
                        "tests/compatibility/verify_phase_l1_component.py",
                        component_id,
                    ],
                    "category": component["category"],
                    "ratioCount": component.get("ratioCount", True),
                }
            )
            component_metadata = {
                "apiVersion": "oa.atrium/v1",
                "kind": "Component",
                "metadata": {"name": component_id, "displayName": component["name"]},
                "spec": {
                    "repository": component["repository"],
                    "license": component["license"],
                    "category": component["category"],
                    "ratioCount": component.get("ratioCount", True),
                    "compatibilityGroup": component["compatibilityGroup"],
                    "compatibilityTest": [
                        "tests/compatibility/verify_phase_l1_component.py",
                        component_id,
                    ],
                    "immutableCheckouts": True,
                    "checkoutRoot": f"third_party/components/{component_id}/checkouts",
                    "invocationMethods": [
                        "network-api",
                        "external-configuration",
                        "read-only-source",
                        "oci-image",
                    ],
                },
            }
            versions: dict[str, Any] = {
                "apiVersion": "oa.atrium/v1",
                "kind": "ComponentVersionCatalog",
                "metadata": {
                    "name": component_id,
                    "generatedFrom": "tools/component_catalog.seed.yaml",
                },
                "spec": {
                    "upstream": {
                        "repository": component["repository"],
                        "license": component["license"],
                    },
                    "governance": component["governance"],
                    "current": self._seed_version_record(component_id, component["current"]),
                    "latest": component["latest"],
                    "referenceFixed": self._seed_version_record(
                        component_id, component["referenceFixed"], fixed=True
                    ),
                    "switchableBuggyVersions": [
                        self._seed_version_record(component_id, item)
                        for item in component.get("switchableBuggyVersions", [])
                    ],
                },
            }
            metadata_path = component_root / "component.yaml"
            versions_path = component_root / "versions.yaml"
            if refresh and versions_path.is_file():
                versions = self._merge_existing_catalog(versions, load_yaml(versions_path))
            if refresh or not metadata_path.exists():
                atomic_dump_yaml(metadata_path, component_metadata)
                created += 1
            if refresh or not versions_path.exists():
                atomic_dump_yaml(versions_path, versions)
                created += 1
            for record in [
                versions["spec"]["current"],
                versions["spec"]["referenceFixed"],
                *versions["spec"]["switchableBuggyVersions"],
            ]:
                closure_path = self.repository_root / record["runtimeClosure"]
                if not closure_path.exists():
                    atomic_dump_yaml(
                        closure_path,
                        self._seed_runtime_closure(component_id, record, component),
                    )
                    created += 1
            registered_versions = {
                version_key(record["version"])
                for record in (
                    versions["spec"]["current"],
                    versions["spec"]["referenceFixed"],
                    *versions["spec"]["switchableBuggyVersions"],
                )
            }
            previous_selection = existing_selections.get(component_id, {})
            if version_key(previous_selection.get("version")) in registered_versions:
                selection_items[component_id] = dict(previous_selection)
            else:
                selection_items[component_id] = {
                    "version": versions["spec"]["current"]["version"],
                    "channel": "current",
                }

        registry = {
            "apiVersion": "oa.atrium/v1",
            "kind": "ComponentRegistry",
            "metadata": {
                "generatedAt": utc_now(),
                "generatorVersion": "componentctl/0.2.0",
            },
            "spec": {
                "root": "third_party/components",
                "immutable": True,
                "inventoryPolicy": policy,
                "components": registry_items,
            },
        }
        if refresh or not self.registry_path.exists():
            atomic_dump_yaml(self.registry_path, registry)
            created += 1
        if refresh or not self.selections_path.exists():
            atomic_dump_yaml(
                self.selections_path,
                {
                    "apiVersion": "oa.atrium/v1",
                    "kind": "ComponentSelections",
                    "metadata": {"updatedAt": utc_now()},
                    "spec": {"components": selection_items},
                },
            )
            created += 1
        return created

    @staticmethod
    def _merge_existing_catalog(
        generated: dict[str, Any], existing: dict[str, Any]
    ) -> dict[str, Any]:
        generated_spec = generated["spec"]
        existing_spec = existing.get("spec", {})
        generated_governance = generated_spec.get("governance", {})
        existing_governance = existing_spec.get("governance", {})
        for field in (
            "licenseSnapshotCommit",
            "licenseApproval",
            "approvalOwner",
            "approvalRecord",
        ):
            if existing_governance.get(field) is not None:
                generated_governance[field] = existing_governance[field]

        existing_records: dict[str, dict[str, Any]] = {}
        for channel in ("current", "referenceFixed", "latestVerifiedCompatible"):
            record = existing_spec.get(channel)
            if isinstance(record, dict) and record.get("version") is not None:
                existing_records[version_key(record["version"])] = record
        for record in existing_spec.get("switchableBuggyVersions", []):
            if isinstance(record, dict) and record.get("version") is not None:
                existing_records[version_key(record["version"])] = record

        preserved_fields = (
            "image",
            "sourceCommit",
            "sourceArchiveChecksum",
            "digest",
            "artifact",
            "artifactDigest",
            "artifactFile",
            "affectedRangeEvidence",
            "reproductionTest",
            "verificationStatus",
            "verification",
            "licenseSnapshot",
            "compatibility",
            "dataMigration",
            "rollback",
            "fixesBugRefs",
            "fixEvidence",
            "fixRefs",
            "fixCommit",
            "evidenceSnapshot",
        )
        generated_records = [
            generated_spec["current"],
            generated_spec["referenceFixed"],
            *generated_spec.get("switchableBuggyVersions", []),
        ]
        for record in generated_records:
            previous = existing_records.get(version_key(record["version"]))
            if not previous:
                continue
            for field in preserved_fields:
                if previous.get(field) is not None:
                    if field == "affectedRangeEvidence" and previous[field] != record.get(
                        "evidence"
                    ):
                        continue
                    if field == "evidenceSnapshot":
                        snapshot_source = str(previous[field].get("source") or "")
                        allowed_sources = {
                            str(value)
                            for value in (
                                record.get("evidence"),
                                record.get("affectedRangeEvidence"),
                                record.get("fixEvidence"),
                                *(record.get("fixRefs") or []),
                            )
                            if value
                        }
                        if snapshot_source not in allowed_sources:
                            continue
                    record[field] = previous[field]
        return generated

    def _seed_version_record(
        self, component_id: str, record: dict[str, Any], *, fixed: bool = False
    ) -> dict[str, Any]:
        normalized = normalize_version_record(record, fixed=fixed)
        safe_version = self._safe_version_directory(normalized["version"])
        normalized.setdefault(
            "runtimeClosure",
            f"third_party/runtime-closures/{component_id}/{safe_version}.lock.yaml",
        )
        normalized.setdefault("sourceArchiveChecksum", None)
        normalized.setdefault("affectedRangeEvidence", normalized.get("evidence"))
        normalized.setdefault("reproductionTest", None)
        normalized.setdefault("compatibility", {})
        normalized.setdefault("dataMigration", "not-assessed")
        normalized.setdefault("rollback", "Restore the previous selection and generated values")
        return normalized

    @staticmethod
    def _seed_runtime_closure(
        component_id: str, record: dict[str, Any], component: dict[str, Any]
    ) -> dict[str, Any]:
        artifacts = []
        if record.get("image"):
            artifacts.append(
                {
                    "id": "primary-runtime",
                    "type": "oci-image",
                    "reference": record["image"],
                    "digest": record.get("digest"),
                    "status": record.get("verificationStatus", "candidate"),
                }
            )
        if record.get("artifact"):
            artifacts.append(
                {
                    "id": "release-artifact",
                    "type": "release-artifact",
                    "reference": record["artifact"],
                    "digest": record.get("artifactDigest"),
                    "status": record.get("verificationStatus", "candidate"),
                }
            )
        for artifact in component.get("runtimeArtifacts", []):
            artifacts.append(dict(artifact))
        return {
            "apiVersion": "oa.atrium/v1",
            "kind": "RuntimeClosureLock",
            "metadata": {"component": component_id, "version": record["version"]},
            "spec": {
                "status": "candidate",
                "artifacts": artifacts,
                "dynamicInstallAllowed": False,
            },
        }

    def registry(self) -> dict[str, Any]:
        return load_yaml(self.registry_path)

    def component_ids(self) -> list[str]:
        items = self.registry().get("spec", {}).get("components", [])
        return [self._valid_component_id(item.get("id")) for item in items]

    def component_metadata(self, component_id: str) -> dict[str, Any]:
        component_id = self._valid_component_id(component_id)
        return load_yaml(self.third_party_root / "components" / component_id / "component.yaml")

    def inventory_summary(self) -> dict[str, Any]:
        categories = {category: 0 for category in sorted(VALID_CATEGORIES)}
        for component_id in self.component_ids():
            spec = self.component_metadata(component_id).get("spec", {})
            if spec.get("ratioCount") is True and spec.get("category") in categories:
                categories[spec["category"]] += 1
        total = sum(categories.values())
        llm_count = categories["llm-agent-application"]
        return {
            "topLevelCount": total,
            "categoryCounts": categories,
            "llmApplicationRatio": llm_count / total if total else 0,
        }

    def catalog(self, component_id: str) -> dict[str, Any]:
        component_id = self._valid_component_id(component_id)
        return load_yaml(self.third_party_root / "components" / component_id / "versions.yaml")

    def selections(self) -> dict[str, Any]:
        return load_yaml(self.selections_path)

    def selected(self, component_id: str) -> SelectedVersion:
        component_id = self._valid_component_id(component_id)
        selection = self.selections().get("spec", {}).get("components", {}).get(component_id)
        if not isinstance(selection, dict):
            raise ComponentError(f"No selection exists for component: {component_id}")
        record, channel = self.find_version(component_id, version_key(selection.get("version")))
        return SelectedVersion(component_id, selection.get("channel", channel), record)

    def find_version(self, component_id: str, version: str) -> tuple[dict[str, Any], str]:
        spec = self.catalog(component_id).get("spec", {})
        candidates: list[tuple[str, dict[str, Any]]] = []
        # scenario-pair entries win over the catalog slots: a version can be
        # one scenario's referenceFixed and another scenario's declared
        # vulnerable version (switchable), and the scenario role decides the
        # reproduction expectation
        for record in spec.get("switchableBuggyVersions", []):
            if isinstance(record, dict):
                candidates.append(("switchableBuggyVersions", record))
        for channel in ("current", "referenceFixed", "latestVerifiedCompatible"):
            record = spec.get(channel)
            if isinstance(record, dict) and "sourceRef" in record:
                candidates.append((channel, record))
        matches = [
            (channel, record)
            for channel, record in candidates
            if version_key(record.get("version")) == version
        ]
        if not matches:
            raise ComponentError(f"Version {version!r} is not registered for {component_id}")
        channel, record = matches[0]
        return dict(record), channel

    def select(self, component_id: str, version: str) -> SelectedVersion:
        component_id = self._valid_component_id(component_id)
        record, channel = self.find_version(component_id, version)
        selections = self.selections()
        selections.setdefault("spec", {}).setdefault("components", {})[component_id] = {
            "version": version_key(record["version"]),
            "channel": channel,
        }
        selections.setdefault("metadata", {})["updatedAt"] = utc_now()
        atomic_dump_yaml(self.selections_path, selections)
        return SelectedVersion(component_id, channel, record)

    def set_current(self, component_id: str, version: str) -> SelectedVersion:
        """Promote a verified vulnerable alternative to the default current slot."""
        component_id = self._valid_component_id(component_id)
        record, channel = self.find_version(component_id, version)
        if channel == "referenceFixed" or not record.get("bugRefs"):
            raise ComponentError("current must be a registered vulnerable version")
        if record.get("verificationStatus") != "verified":
            raise ComponentError("current must be verified before it becomes the default")

        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        spec = catalog["spec"]
        previous = dict(spec["current"])
        alternatives = [
            dict(item)
            for item in spec.get("switchableBuggyVersions", [])
            if version_key(item.get("version")) != version
        ]
        if version_key(previous.get("version")) != version and not any(
            version_key(item.get("version")) == version_key(previous.get("version"))
            for item in alternatives
        ):
            alternatives.append(previous)
        spec["current"] = dict(record)
        spec["switchableBuggyVersions"] = alternatives
        atomic_dump_yaml(path, catalog)
        return self.select(component_id, version)

    def restore(self, component_id: str | None = None) -> list[SelectedVersion]:
        targets = [component_id] if component_id else self.component_ids()
        restored: list[SelectedVersion] = []
        for target in targets:
            current = self.catalog(target)["spec"]["current"]
            restored.append(self.select(target, version_key(current["version"])))
        return restored

    def _license_snapshot_set_digest(self) -> str:
        records: list[dict[str, str]] = []
        for component_id in self.component_ids():
            spec = self.catalog(component_id)["spec"]
            for channel in ("current", "referenceFixed"):
                record = spec[channel]
                snapshot = record.get("licenseSnapshot") or {}
                records.append(
                    {
                        "component": component_id,
                        "version": version_key(record["version"]),
                        "digest": str(snapshot.get("sha256") or ""),
                    }
                )
        payload = json.dumps(
            sorted(records, key=lambda item: (item["component"], item["version"])),
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(payload).hexdigest()}"

    def approve_license(self, component_id: str, approval_record: Path) -> None:
        component_id = self._valid_component_id(component_id)
        try:
            relative = approval_record.resolve().relative_to(self.repository_root)
        except ValueError as exc:
            raise ComponentError("License approval record must be inside the repository") from exc
        approval = load_yaml(approval_record)
        if approval.get("kind") != "LicenseApprovalRecord":
            raise ComponentError("Invalid license approval record kind")
        metadata = approval.get("metadata", {})
        spec = approval.get("spec", {})
        if not metadata.get("approvedBy") or not metadata.get("approvedAt"):
            raise ComponentError("License approval record requires approver and timestamp")
        if spec.get("decision") != "approved-for-isolated-research":
            raise ComponentError("License decision must be approved-for-isolated-research")
        required_scope = {
            "localOnly": True,
            "syntheticDataOnly": True,
            "publicIngressAllowed": False,
            "productionUseAllowed": False,
            "upstreamModificationAllowed": False,
        }
        if spec.get("scope") != required_scope:
            raise ComponentError("License approval scope does not match the isolated research policy")
        if component_id not in (spec.get("components") or []):
            raise ComponentError(f"License approval record does not include {component_id}")
        if spec.get("licenseSnapshotSetSha256") != self._license_snapshot_set_digest():
            raise ComponentError("License approval record does not match the license snapshot set")
        restrictions = spec.get("customLicenseRestrictions", {})
        governance = self.catalog(component_id)["spec"]["governance"]
        if governance.get("licenseClass") == "source-available/custom-license":
            values = restrictions.get(component_id)
            if not isinstance(values, list) or not values:
                raise ComponentError(
                    f"Custom-license restrictions are not acknowledged for {component_id}"
                )
        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        catalog["spec"]["governance"]["licenseApproval"] = "approved"
        catalog["spec"]["governance"]["approvalRecord"] = relative.as_posix()
        atomic_dump_yaml(path, catalog)

    def validate_catalogs(self, *, profile: str | None = None) -> list[str]:
        errors: list[str] = []
        try:
            component_ids = self.component_ids()
        except ComponentError as exc:
            return [str(exc)]
        registry_spec = self.registry().get("spec", {})
        policy = registry_spec.get("inventoryPolicy", {})
        expected_count = policy.get("topLevelCount", 26)
        expected_categories = policy.get(
            "categoryCounts",
            {"traditional-supporting": 13, "llm-agent-application": 13},
        )
        if len(component_ids) != expected_count or len(set(component_ids)) != expected_count:
            errors.append(
                f"registry must contain {expected_count} unique components; found {len(set(component_ids))}"
            )
        actual_categories = {category: 0 for category in VALID_CATEGORIES}
        for component_id in component_ids:
            try:
                catalog = self.catalog(component_id)
                spec = catalog["spec"]
                current = spec["current"]
                latest = spec["latest"]
                reference = spec["referenceFixed"]
                metadata = self.component_metadata(component_id)["spec"]
            except (ComponentError, KeyError, TypeError) as exc:
                errors.append(f"{component_id}: incomplete catalog ({exc})")
                continue
            category = metadata.get("category")
            if category not in VALID_CATEGORIES:
                errors.append(f"{component_id}: invalid or missing category")
            elif metadata.get("ratioCount") is not True:
                errors.append(f"{component_id}: top-level product ratioCount must be true")
            else:
                actual_categories[category] += 1
            governance = spec.get("governance", {})
            if governance.get("licenseClass") not in VALID_LICENSE_CLASSES:
                errors.append(f"{component_id}: licenseClass is missing or invalid")
            if not governance.get("licenseObligations"):
                errors.append(f"{component_id}: license obligations are required")
            for field in (
                "version",
                "sourceRef",
                "bugRefs",
                "fixedIn",
                "evidence",
                "verificationStatus",
            ):
                if not current.get(field):
                    errors.append(f"{component_id}: current.{field} is required")
            if current.get("verificationStatus") not in VALID_STATUSES:
                errors.append(f"{component_id}: invalid current verificationStatus")
            if (
                not latest.get("version")
                or not latest.get("source")
                or not latest.get("verifiedAt")
            ):
                errors.append(f"{component_id}: latest version/source/verifiedAt are required")
            if not reference.get("version") or not reference.get("sourceRef"):
                errors.append(f"{component_id}: referenceFixed version/sourceRef are required")
            for record_name, record in (
                ("current", current),
                ("referenceFixed", reference),
                *(
                    ("switchableBuggyVersions", item)
                    for item in spec.get("switchableBuggyVersions", [])
                ),
            ):
                closure = record.get("runtimeClosure")
                if not closure:
                    errors.append(f"{component_id}: {record_name}.runtimeClosure is required")
                    continue
                closure_path = self.repository_root / closure
                if not closure_path.is_file():
                    errors.append(f"{component_id}: runtime closure does not exist: {closure}")
                    continue
                try:
                    closure_value = load_yaml(closure_path)
                    closure_metadata = closure_value.get("metadata", {})
                    if closure_value.get("kind") != "RuntimeClosureLock":
                        errors.append(f"{component_id}: invalid runtime closure kind")
                    if closure_metadata.get("component") != component_id:
                        errors.append(f"{component_id}: runtime closure component mismatch")
                    if version_key(closure_metadata.get("version")) != version_key(
                        record["version"]
                    ):
                        errors.append(f"{component_id}: runtime closure version mismatch")
                    if closure_value.get("spec", {}).get("dynamicInstallAllowed") is not False:
                        errors.append(
                            f"{component_id}: runtime closure must prohibit dynamic installs"
                        )
                except ComponentError as exc:
                    errors.append(f"{component_id}: {exc}")
            if profile:
                try:
                    selected = self.selected(component_id).record
                except ComponentError as exc:
                    errors.append(str(exc))
                    continue
                if selected.get("verificationStatus") != "verified":
                    errors.append(f"{component_id}: selected version is not verified")
                has_commit = bool(
                    selected.get("sourceCommit")
                    and re.fullmatch(r"[0-9a-f]{40}", selected["sourceCommit"])
                )
                has_source_archive = bool(
                    selected.get("sourceArchive")
                    and SHA256_PATTERN.fullmatch(selected.get("sourceArchiveChecksum") or "")
                )
                if not has_commit and not has_source_archive:
                    errors.append(
                        f"{component_id}: selected source requires a 40-hex commit or SHA-256 locked archive"
                    )
                if profile in VULNERABLE_PROFILES and not selected.get("bugRefs"):
                    errors.append(f"{component_id}: vulnerable profile requires bugRefs")
                if selected.get("image") and not re.fullmatch(
                    r"sha256:[0-9a-f]{64}", selected.get("digest") or ""
                ):
                    errors.append(f"{component_id}: selected image digest is missing or invalid")
                if selected.get("artifact") and not re.fullmatch(
                    r"sha256:[0-9a-f]{64}", selected.get("artifactDigest") or ""
                ):
                    errors.append(f"{component_id}: selected artifact digest is missing or invalid")
                if governance.get("licenseApproval") != "approved":
                    errors.append(f"{component_id}: license is not approved")
                license_snapshot = selected.get("licenseSnapshot")
                if not isinstance(license_snapshot, dict):
                    errors.append(f"{component_id}: selected license snapshot is missing")
                else:
                    license_file = self.repository_root / str(license_snapshot.get("file") or "")
                    if not license_file.is_file():
                        errors.append(f"{component_id}: selected license snapshot file is missing")
                    elif "sha256:" + hashlib.sha256(
                        license_file.read_bytes()
                    ).hexdigest() != license_snapshot.get("sha256"):
                        errors.append(f"{component_id}: selected license snapshot digest mismatch")
                closure_path = self.repository_root / (selected.get("runtimeClosure") or "")
                if closure_path.is_file():
                    closure_spec = load_yaml(closure_path).get("spec", {})
                    if closure_spec.get("status") != "verified":
                        errors.append(f"{component_id}: runtime closure is not verified")
                    artifacts = closure_spec.get("artifacts")
                    if not isinstance(artifacts, list) or not artifacts:
                        errors.append(f"{component_id}: runtime closure has no artifacts")
                    else:
                        for artifact in artifacts:
                            if not artifact.get("reference") or not SHA256_PATTERN.fullmatch(
                                artifact.get("digest") or ""
                            ):
                                errors.append(
                                    f"{component_id}: runtime artifact {artifact.get('id', '<unknown>')} is not digest-pinned"
                                )
                            if artifact.get("status") != "verified":
                                errors.append(
                                    f"{component_id}: runtime artifact {artifact.get('id', '<unknown>')} is not verified"
                                )
        for category, expected in expected_categories.items():
            if actual_categories.get(category, 0) != expected:
                errors.append(
                    f"registry category {category} must contain {expected} products; found {actual_categories.get(category, 0)}"
                )
        total = sum(actual_categories.values())
        # the LLM-application share is a policy floor from the registry
        # inventory (exact parity is impossible at odd totals; the 27-product
        # inventory admits 13 LLM applications over 14 traditional products)
        required_ratio = float(
            registry_spec.get("inventoryPolicy", {}).get(
                "requiredLlmApplicationRatio", 0.5
            )
        )
        if (
            total == 0
            or actual_categories["llm-agent-application"] / total < required_ratio
        ):
            errors.append(
                f"registry LLM application ratio must be at least {required_ratio}"
            )
        return errors

    def resolve_source(self, component_id: str, version: str) -> str:
        record, _ = self.find_version(component_id, version)
        repository = self.catalog(component_id)["spec"]["upstream"]["repository"]
        source_ref = version_key(record["sourceRef"])
        output = run(
            [
                "git",
                "ls-remote",
                repository,
                source_ref,
                f"{source_ref}^{{}}",
            ]
        )
        refs = {
            line.split()[1]: line.split()[0]
            for line in output.splitlines()
            if len(line.split()) == 2
        }
        # Annotated tags resolve to a tag object plus a peeled commit. Git
        # checkouts use the peeled commit, so that is the immutable identity we
        # must persist. Lightweight tags and branches expose only the direct ref.
        commit = refs.get(f"refs/tags/{source_ref}^{{}}") or refs.get(f"{source_ref}^{{}}")
        commit = (
            commit or refs.get(f"refs/tags/{source_ref}") or refs.get(f"refs/heads/{source_ref}")
        )
        if commit is None:
            direct_commits = {value for ref, value in refs.items() if not ref.endswith("^{}")}
            if len(direct_commits) == 1:
                commit = direct_commits.pop()
        if commit is None:
            raise ComponentError(
                f"Could not uniquely resolve source commit for {component_id} {source_ref}"
            )
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ComponentError(f"Resolved invalid commit: {commit}")
        self._update_version_record(component_id, version, {"sourceCommit": commit})
        return commit

    def resolve_image(self, component_id: str, version: str) -> str:
        record, _ = self.find_version(component_id, version)
        image = record.get("image")
        if not image:
            raise ComponentError(f"No OCI image is registered for {component_id} {version}")
        output = run(["docker", "buildx", "imagetools", "inspect", image])
        match = re.search(r"^Digest:\s+(sha256:[0-9a-f]{64})$", output, re.MULTILINE)
        if not match:
            raise ComponentError(f"Could not resolve a multi-platform digest for {image}")
        digest = match.group(1)
        self._update_version_record(component_id, version, {"digest": digest})
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id="primary-runtime",
            artifact_type="oci-image",
            reference=image,
            digest=digest,
        )
        return digest

    def record_evidence(
        self,
        component_id: str,
        version: str,
        *,
        evidence: str,
        bug_refs: list[str],
        fixed_in: list[str],
    ) -> None:
        if not evidence.startswith("https://"):
            raise ComponentError("Evidence URL must use HTTPS")
        if not bug_refs or not fixed_in:
            raise ComponentError("At least one bug reference and fixed version are required")
        self._update_version_record(
            component_id,
            version,
            {
                "evidence": evidence,
                "affectedRangeEvidence": evidence,
                "bugRefs": bug_refs,
                "fixedIn": fixed_in,
                "verificationStatus": "candidate",
                "verification": None,
                "evidenceSnapshot": None,
            },
        )

    def record_fix_evidence(
        self,
        component_id: str,
        version: str,
        *,
        evidence: str,
        fix_refs: list[str],
        fix_commit: str,
    ) -> None:
        record, channel = self.find_version(component_id, version)
        if channel != "referenceFixed":
            raise ComponentError("Fix evidence can only be attached to referenceFixed")
        if not evidence.startswith("https://"):
            raise ComponentError("Fix evidence URL must use HTTPS")
        if not fix_refs or any(not value.startswith("https://") for value in fix_refs):
            raise ComponentError("At least one HTTPS fix Issue/PR/commit URL is required")
        if not re.fullmatch(r"[0-9a-f]{40}", fix_commit):
            raise ComponentError("Fix commit must be a 40-hex SHA")
        current = self.catalog(component_id)["spec"]["current"]
        self._update_version_record(
            component_id,
            version,
            {
                "fixesBugRefs": list(current.get("bugRefs") or []),
                "fixEvidence": evidence,
                "fixRefs": fix_refs,
                "fixCommit": fix_commit,
                "verificationStatus": "candidate",
                "verification": None,
                "evidenceSnapshot": None,
            },
        )

    def record_reproduction(self, component_id: str, version: str, test_path: str) -> None:
        record, _ = self.find_version(component_id, version)
        del record
        candidate = (self.repository_root / test_path).resolve()
        try:
            relative = candidate.relative_to(self.repository_root)
        except ValueError as exc:
            raise ComponentError("Reproduction test must be inside the repository") from exc
        approved_roots = (
            Path("tests/component-compatibility"),
            Path("tests/security"),
        )
        if not any(relative.is_relative_to(root) for root in approved_roots):
            raise ComponentError(
                "Reproduction test must be under tests/component-compatibility or tests/security"
            )
        if not candidate.is_file():
            raise ComponentError(f"Reproduction test does not exist: {relative.as_posix()}")
        self._update_version_record(
            component_id,
            version,
            {
                "reproductionTest": relative.as_posix(),
                "verificationStatus": "candidate",
                "verification": None,
            },
        )

    def archive_evidence(
        self, component_id: str, version: str, *, evidence_url: str | None = None
    ) -> dict[str, Any]:
        record, channel = self.find_version(component_id, version)
        allowed_urls = {
            str(value)
            for value in (
                record.get("evidence"),
                record.get("affectedRangeEvidence"),
                record.get("fixEvidence"),
                *(record.get("fixRefs") or []),
            )
            if value
        }
        url = evidence_url or (
            record.get("fixEvidence") if channel == "referenceFixed" else record.get("evidence")
        )
        if not url or url not in allowed_urls or not str(url).startswith("https://"):
            raise ComponentError(
                "Evidence URL must be an HTTPS URL already registered in the catalog"
            )
        request = urllib.request.Request(
            str(url),
            headers={"User-Agent": "atrium-componentctl/0.2 evidence-archiver"},
        )
        with urllib.request.urlopen(request, timeout=120) as response:
            final_url = str(response.geturl())
            if not final_url.startswith("https://"):
                raise ComponentError("Evidence download redirected away from HTTPS")
            content = response.read(10 * 1024 * 1024 + 1)
            if len(content) > 10 * 1024 * 1024:
                raise ComponentError("Evidence response exceeds the 10 MiB archive limit")
            content_type = str(response.headers.get("Content-Type", "application/octet-stream"))
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        root = (
            self.third_party_root
            / "components"
            / self._valid_component_id(component_id)
            / "evidence"
            / self._safe_version_directory(version)
        )
        root.mkdir(parents=True, exist_ok=True)
        snapshot_path = root / "upstream-evidence.snapshot"
        descriptor, temporary_name = tempfile.mkstemp(prefix=".evidence.", dir=root)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, snapshot_path)
            snapshot_path.chmod(0o444)
        finally:
            temporary.unlink(missing_ok=True)
        relative = snapshot_path.relative_to(self.repository_root).as_posix()
        snapshot = {
            "source": str(url),
            "finalUrl": final_url,
            "contentType": content_type,
            "sha256": digest,
            "size": len(content),
            "acquiredAt": utc_now(),
            "file": relative,
        }
        self._update_version_record(component_id, version, {"evidenceSnapshot": snapshot})
        atomic_dump_yaml(
            root / "evidence.lock.yaml",
            {
                "apiVersion": "oa.atrium/v1",
                "kind": "UpstreamEvidenceSnapshotLock",
                "metadata": {"component": component_id, "version": version},
                "spec": snapshot,
            },
        )
        return snapshot

    def record_license_snapshot(
        self, component_id: str, version: str, *, license_path: str | None = None
    ) -> dict[str, Any]:
        record, _ = self.find_version(component_id, version)
        if not self.integrity_path.is_file():
            raise ComponentError("Materialize the source before recording its license snapshot")
        integrity = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        entry = integrity.get("materializations", {}).get(component_id, {}).get(version)
        if not isinstance(entry, dict):
            raise ComponentError(f"No materialization exists for {component_id} {version}")
        checkout = self.repository_root / entry["checkout"]
        if license_path:
            candidate = (checkout / license_path).resolve()
            try:
                candidate.relative_to(checkout.resolve())
            except ValueError as exc:
                raise ComponentError("License path must remain inside the checkout") from exc
            candidates = [candidate]
        else:
            names = {
                "license",
                "license.md",
                "license.txt",
                "license-code",
                "copying",
                "copying.md",
            }
            candidates = sorted(
                (
                    path
                    for path in checkout.rglob("*")
                    if path.is_file()
                    and path.name.lower() in names
                    and len(path.relative_to(checkout).parts) <= 3
                ),
                key=lambda path: (len(path.relative_to(checkout).parts), path.as_posix()),
            )
        if not candidates or not candidates[0].is_file():
            raise ComponentError(f"No license file found for {component_id} {version}")
        source = candidates[0]
        content = source.read_bytes()
        snapshot_root = (
            self.third_party_root
            / "components"
            / component_id
            / "evidence"
            / self._safe_version_directory(version)
        )
        snapshot_root.mkdir(parents=True, exist_ok=True)
        snapshot_file = snapshot_root / "upstream-license.snapshot"
        descriptor, temporary_name = tempfile.mkstemp(prefix=".license.", dir=snapshot_root)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, snapshot_file)
            snapshot_file.chmod(0o444)
        finally:
            temporary.unlink(missing_ok=True)
        snapshot = {
            "sourceIdentity": record.get("sourceCommit") or record.get("sourceArchiveChecksum"),
            "sourcePath": source.relative_to(checkout).as_posix(),
            "sha256": "sha256:" + hashlib.sha256(content).hexdigest(),
            "file": snapshot_file.relative_to(self.repository_root).as_posix(),
            "recordedAt": utc_now(),
        }
        self._update_version_record(component_id, version, {"licenseSnapshot": snapshot})
        return snapshot

    def add_buggy_version(
        self,
        component_id: str,
        *,
        version: str,
        source_ref: str,
        evidence: str,
        bug_refs: list[str],
        fixed_in: list[str],
        image: str | None,
    ) -> None:
        component_id = self._valid_component_id(component_id)
        if not evidence.startswith("https://"):
            raise ComponentError("Evidence URL must use HTTPS")
        if not bug_refs or not fixed_in:
            raise ComponentError("At least one bug reference and fixed version are required")
        try:
            self.find_version(component_id, version)
        except ComponentError as exc:
            if "is not registered" not in str(exc):
                raise
        else:
            raise ComponentError(f"Version {version!r} is already registered for {component_id}")
        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        record = self._seed_version_record(
            component_id,
            {
                "version": version,
                "sourceRef": source_ref,
                "bugRefs": bug_refs,
                "fixedIn": fixed_in,
                "evidence": evidence,
                "image": image,
            },
        )
        catalog["spec"].setdefault("switchableBuggyVersions", []).append(record)
        atomic_dump_yaml(path, catalog)
        atomic_dump_yaml(
            self.repository_root / record["runtimeClosure"],
            self._seed_runtime_closure(component_id, record, {}),
        )

    def record_image(
        self,
        component_id: str,
        version: str,
        *,
        image: str,
        digest: str | None = None,
    ) -> None:
        if not image.strip() or ":" not in image:
            raise ComponentError("OCI image must include an explicit tag")
        if digest is not None and not SHA256_PATTERN.fullmatch(digest):
            raise ComponentError("OCI image digest must be SHA-256")
        self._update_version_record(
            component_id,
            version,
            {
                "image": image,
                "digest": digest,
                "verificationStatus": "candidate",
                "verification": None,
            },
        )
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id="primary-runtime",
            artifact_type="oci-image",
            reference=image,
            digest=digest,
        )

    def record_artifact(self, component_id: str, version: str, *, artifact: str) -> None:
        parsed = urllib.parse.urlparse(artifact)
        filename = Path(parsed.path).name
        if parsed.scheme != "https" or not parsed.netloc or not filename:
            raise ComponentError("Artifact must be an HTTPS URL with a filename")
        self._update_version_record(
            component_id,
            version,
            {
                "artifact": artifact,
                "artifactDigest": None,
                "artifactFile": None,
                "verificationStatus": "candidate",
                "verification": None,
            },
        )
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id="release-artifact",
            artifact_type="release-artifact",
            reference=artifact,
            digest=None,
        )

    def resolve_artifact(self, component_id: str, version: str) -> tuple[str, str]:
        record, _ = self.find_version(component_id, version)
        artifact = record.get("artifact")
        if not artifact:
            raise ComponentError(f"No release artifact is registered for {component_id} {version}")
        parsed = urllib.parse.urlparse(artifact)
        filename = Path(parsed.path).name
        if parsed.scheme != "https" or not parsed.netloc or not filename:
            raise ComponentError("Artifact must be an HTTPS URL with a filename")
        artifact_root = (
            self.third_party_root
            / "components"
            / self._valid_component_id(component_id)
            / "artifacts"
            / self._safe_version_directory(version)
        )
        artifact_root.mkdir(parents=True, exist_ok=True)
        target = artifact_root / filename
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{filename}.", dir=artifact_root)
        temporary = Path(temporary_name)
        try:
            digest = hashlib.sha256()
            with (
                os.fdopen(descriptor, "wb") as stream,
                urllib.request.urlopen(artifact, timeout=120) as response,
            ):
                final_url = urllib.parse.urlparse(response.geturl())
                if final_url.scheme != "https":
                    raise ComponentError("Artifact download redirected away from HTTPS")
                while chunk := response.read(1024 * 1024):
                    stream.write(chunk)
                    digest.update(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
            target.chmod(0o444)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        artifact_digest = f"sha256:{digest.hexdigest()}"
        relative = target.relative_to(self.repository_root).as_posix()
        self._update_version_record(
            component_id,
            version,
            {"artifactDigest": artifact_digest, "artifactFile": relative},
        )
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id="release-artifact",
            artifact_type="release-artifact",
            reference=artifact,
            digest=artifact_digest,
        )
        return artifact_digest, relative

    def record_runtime_artifact(
        self,
        component_id: str,
        version: str,
        *,
        artifact_id: str,
        artifact_type: str,
        reference: str,
        digest: str | None,
    ) -> None:
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", artifact_id):
            raise ComponentError("Runtime artifact id must be kebab-case")
        if not artifact_type.strip() or not reference.strip():
            raise ComponentError("Runtime artifact type and exact reference are required")
        if digest is not None and not SHA256_PATTERN.fullmatch(digest):
            raise ComponentError("Runtime artifact digest must be SHA-256")
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            reference=reference,
            digest=digest,
        )

    def promote_runtime_closure(self, component_id: str, version: str) -> None:
        record, _ = self.find_version(component_id, version)
        path = self.repository_root / (record.get("runtimeClosure") or "")
        closure = load_yaml(path)
        artifacts = closure.get("spec", {}).get("artifacts")
        if not isinstance(artifacts, list) or not artifacts:
            raise ComponentError("Runtime closure must contain at least one artifact")
        for artifact in artifacts:
            if not artifact.get("reference") or not SHA256_PATTERN.fullmatch(
                artifact.get("digest") or ""
            ):
                raise ComponentError(
                    "Every runtime artifact requires an exact reference and digest"
                )
            artifact["status"] = "verified"
        closure["spec"]["status"] = "verified"
        atomic_dump_yaml(path, closure)

    def resolve_runtime_artifact(self, component_id: str, version: str, artifact_id: str) -> str:
        record, _ = self.find_version(component_id, version)
        path = self.repository_root / (record.get("runtimeClosure") or "")
        closure = load_yaml(path)
        matches = [
            artifact
            for artifact in closure.get("spec", {}).get("artifacts", [])
            if artifact.get("id") == artifact_id
        ]
        if len(matches) != 1:
            raise ComponentError(
                f"Runtime artifact {artifact_id!r} is not uniquely registered for {component_id} {version}"
            )
        artifact = matches[0]
        if artifact.get("type") != "oci-image":
            raise ComponentError("Only OCI runtime artifacts can be resolved with Docker Buildx")
        reference = str(artifact.get("reference") or "")
        output = run(["docker", "buildx", "imagetools", "inspect", reference])
        match = re.search(r"^Digest:\s+(sha256:[0-9a-f]{64})$", output, re.MULTILINE)
        if not match:
            raise ComponentError(f"Could not resolve a multi-platform digest for {reference}")
        digest = match.group(1)
        self._sync_runtime_artifact(
            component_id,
            version,
            artifact_id=artifact_id,
            artifact_type="oci-image",
            reference=reference,
            digest=digest,
        )
        return digest

    def _sync_runtime_artifact(
        self,
        component_id: str,
        version: str,
        *,
        artifact_id: str,
        artifact_type: str,
        reference: str,
        digest: str | None,
    ) -> None:
        record, _ = self.find_version(component_id, version)
        path = self.repository_root / (record.get("runtimeClosure") or "")
        closure = load_yaml(path)
        artifacts = closure.setdefault("spec", {}).setdefault("artifacts", [])
        replacement = {
            "id": artifact_id,
            "type": artifact_type,
            "reference": reference,
            "digest": digest,
            "status": "candidate",
        }
        for index, artifact in enumerate(artifacts):
            if artifact.get("id") == artifact_id:
                artifacts[index] = replacement
                break
        else:
            artifacts.append(replacement)
        closure["spec"]["status"] = "candidate"
        atomic_dump_yaml(path, closure)

    def record_latest(
        self, component_id: str, *, version: str, source: str, verified_at: str
    ) -> None:
        if not source.startswith("https://"):
            raise ComponentError("Latest-version source URL must use HTTPS")
        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        catalog["spec"]["latest"] = {
            "version": version_key(version),
            "source": source,
            "verifiedAt": verified_at,
        }
        atomic_dump_yaml(path, catalog)

    def record_reference_fixed(
        self,
        component_id: str,
        *,
        version: str,
        source_ref: str,
        image: str | None,
        evidence: str,
        fix_refs: list[str],
        fix_commit: str,
        source_archive: str | None = None,
        source_archive_checksum: str | None = None,
        artifact: str | None = None,
        artifact_digest: str | None = None,
    ) -> None:
        component_id = self._valid_component_id(component_id)
        if not version.strip() or not source_ref.strip():
            raise ComponentError("Reference fixed version and source ref are required")
        if image is not None and not image.strip():
            raise ComponentError("Reference fixed image cannot be blank")
        if not evidence.startswith("https://"):
            raise ComponentError("Reference fixed evidence URL must use HTTPS")
        if not fix_refs or any(not value.startswith("https://") for value in fix_refs):
            raise ComponentError("At least one HTTPS fix Issue/PR/discussion URL is required")
        if not re.fullmatch(r"[0-9a-f]{40}", fix_commit):
            raise ComponentError("Reference fixed fixCommit must be a 40-hex SHA")
        if bool(source_archive) != bool(source_archive_checksum):
            raise ComponentError("Source archive URL and checksum must be recorded together")
        if source_archive and (
            not source_archive.startswith("https://")
            or not SHA256_PATTERN.fullmatch(source_archive_checksum or "")
        ):
            raise ComponentError("Source archive requires HTTPS and an immutable SHA-256 checksum")
        if bool(artifact) != bool(artifact_digest):
            raise ComponentError("Artifact URL and digest must be recorded together")
        if artifact and (
            not artifact.startswith("https://")
            or not SHA256_PATTERN.fullmatch(artifact_digest or "")
        ):
            raise ComponentError("Artifact requires HTTPS and an immutable SHA-256 digest")
        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        current = catalog["spec"]["current"]
        record = self._seed_version_record(
            component_id,
            {
                "version": version,
                "sourceRef": source_ref,
                "image": image,
                "fixesBugRefs": list(current.get("bugRefs") or []),
                "fixEvidence": evidence,
                "fixRefs": fix_refs,
                "fixCommit": fix_commit,
                "sourceArchive": source_archive,
                "sourceArchiveChecksum": source_archive_checksum,
                "artifact": artifact,
                "artifactDigest": artifact_digest,
            },
            fixed=True,
        )
        catalog["spec"]["referenceFixed"] = record
        atomic_dump_yaml(path, catalog)
        atomic_dump_yaml(
            self.repository_root / record["runtimeClosure"],
            self._seed_runtime_closure(component_id, record, {}),
        )

    def promote_verified(self, component_id: str, version: str, result_log: Path) -> None:
        record, channel = self.find_version(component_id, version)
        try:
            relative_log = result_log.resolve().relative_to(self.repository_root)
        except ValueError as exc:
            raise ComponentError("Verification result log must be inside the repository") from exc
        if not result_log.is_file():
            raise ComponentError(f"Verification result log does not exist: {result_log}")
        try:
            result = json.loads(result_log.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ComponentError("Verification result log must be valid JSON") from exc
        if (
            result.get("component") != component_id
            or version_key(result.get("version")) != version_key(version)
            or result.get("status") != "passed"
        ):
            raise ComponentError("Verification result does not match the promoted boundary")
        required_checks = {
            "startup",
            "health",
            "api",
            "authentication",
            "persistence",
            "modelProvider",
            "versionReporting",
            "cleanup",
        }
        checks = result.get("checks")
        if not isinstance(checks, dict) or not required_checks.issubset(checks):
            raise ComponentError("Verification result is missing required compatibility checks")
        failed_checks = [
            name for name in sorted(required_checks) if checks.get(name, {}).get("status") != "passed"
        ]
        if failed_checks:
            raise ComponentError(
                "Compatibility checks did not pass: " + ", ".join(failed_checks)
            )
        result_digest = "sha256:" + hashlib.sha256(result_log.read_bytes()).hexdigest()
        evidence_errors = self.verify_evidence(component_id, version)
        if evidence_errors:
            raise ComponentError("Evidence verification failed:\n- " + "\n- ".join(evidence_errors))
        governance = self.catalog(component_id).get("spec", {}).get("governance", {})
        if governance.get("licenseApproval") != "approved":
            raise ComponentError("License approval is required before promotion")
        closure_path = self.repository_root / (record.get("runtimeClosure") or "")
        closure = load_yaml(closure_path).get("spec", {})
        if closure.get("status") != "verified":
            raise ComponentError("A verified runtime closure is required before promotion")
        for artifact in closure.get("artifacts", []):
            if artifact.get("status") != "verified" or not SHA256_PATTERN.fullmatch(
                artifact.get("digest") or ""
            ):
                raise ComponentError("Every runtime-closure artifact must be verified and pinned")
        # latestVerifiedCompatible holds the scenario-pair fixed version and
        # validates on the fix side like referenceFixed (see verify_evidence)
        if channel in ("referenceFixed", "latestVerifiedCompatible"):
            if (
                not record.get("fixesBugRefs")
                or not record.get("fixEvidence")
                or not record.get("fixRefs")
                or not re.fullmatch(r"[0-9a-f]{40}", record.get("fixCommit") or "")
            ):
                raise ComponentError(
                    "Reference fix evidence, affected bug refs, fix refs, and fixCommit are required before promotion"
                )
        elif not record.get("bugRefs") or not record.get("fixedIn") or not record.get("evidence"):
            raise ComponentError(
                "Defect evidence, bugRefs, and fixedIn are required before promotion"
            )
        if not re.fullmatch(r"[0-9a-f]{40}", record.get("sourceCommit") or "") and not (
            record.get("sourceArchive")
            and SHA256_PATTERN.fullmatch(record.get("sourceArchiveChecksum") or "")
        ):
            raise ComponentError(
                "A resolved source commit or SHA-256 locked source archive is required before promotion"
            )
        if record.get("image") and not re.fullmatch(
            r"sha256:[0-9a-f]{64}", record.get("digest") or ""
        ):
            raise ComponentError("A resolved OCI image digest is required before promotion")
        if record.get("artifact") and not re.fullmatch(
            r"sha256:[0-9a-f]{64}", record.get("artifactDigest") or ""
        ):
            raise ComponentError("A resolved release artifact digest is required before promotion")
        errors = self.verify_integrity(component_id)
        if errors:
            raise ComponentError("Integrity verification failed:\n- " + "\n- ".join(errors))
        integrity = json.loads(self.integrity_path.read_text(encoding="utf-8"))["components"][
            component_id
        ]
        if integrity["version"] != version or integrity["sourceCommit"] != record["sourceCommit"]:
            raise ComponentError("Integrity entry does not match the version being promoted")
        self._update_version_record(
            component_id,
            version,
            {
                "verificationStatus": "verified",
                "verification": {
                    "verifiedAt": utc_now(),
                    "resultLog": relative_log.as_posix(),
                    "method": "official-evidence-source-image-integrity-compatibility",
                    "checkout": integrity["checkout"],
                    "treeSha256": integrity["treeSha256"],
                },
                "compatibility": {
                    "status": "passed",
                    "scope": result.get("scope"),
                    "resultLog": relative_log.as_posix(),
                    "resultLogSha256": result_digest,
                },
            },
        )

    def verify_evidence(self, component_id: str, version: str) -> list[str]:
        """Validate locally recorded admission evidence without executing a PoC."""
        record, channel = self.find_version(component_id, version)
        errors: list[str] = []
        # latestVerifiedCompatible holds the scenario-pair fixed version and
        # carries the referenceFixed evidence shape (fixesBugRefs/fixEvidence/
        # fixRefs/fixCommit), so it validates on the fix side
        if channel in ("referenceFixed", "latestVerifiedCompatible"):
            if not record.get("fixesBugRefs"):
                errors.append("reference fixed record must name the affected bug references")
            if not str(record.get("fixEvidence") or "").startswith("https://"):
                errors.append("reference fixed evidence must use HTTPS")
            fix_refs = record.get("fixRefs")
            if (
                not isinstance(fix_refs, list)
                or not fix_refs
                or any(not str(value).startswith("https://") for value in fix_refs)
            ):
                errors.append("reference fixed record must include HTTPS fix references")
            if not re.fullmatch(r"[0-9a-f]{40}", record.get("fixCommit") or ""):
                errors.append("reference fixed record must include the fixing commit")
        else:
            if not record.get("bugRefs"):
                errors.append("defective record must include bug references")
            if not record.get("fixedIn"):
                errors.append("defective record must include a fixed boundary")
            if not str(record.get("evidence") or "").startswith("https://"):
                errors.append("defect evidence must use HTTPS")
            if not str(record.get("affectedRangeEvidence") or "").startswith("https://"):
                errors.append("affected-range evidence must use HTTPS")
        reproduction = record.get("reproductionTest")
        if not reproduction:
            errors.append("a non-destructive before/after reproduction test is required")
        else:
            reproduction_path = (self.repository_root / str(reproduction)).resolve()
            try:
                reproduction_path.relative_to(self.repository_root)
            except ValueError:
                errors.append("reproduction test must be inside the repository")
            else:
                if not reproduction_path.is_file():
                    errors.append(f"reproduction test does not exist: {reproduction}")
        snapshot = record.get("evidenceSnapshot")
        if not isinstance(snapshot, dict):
            errors.append("an archived upstream evidence snapshot is required")
        else:
            registered_sources = {
                str(value)
                for value in (
                    record.get("evidence"),
                    record.get("affectedRangeEvidence"),
                    record.get("fixEvidence"),
                    *(record.get("fixRefs") or []),
                )
                if value
            }
            if snapshot.get("source") not in registered_sources:
                errors.append("archived evidence source does not match registered evidence")
            snapshot_path = self.repository_root / str(snapshot.get("file") or "")
            if not snapshot_path.is_file():
                errors.append("archived upstream evidence snapshot file is missing")
            else:
                digest = "sha256:" + hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
                if digest != snapshot.get("sha256"):
                    errors.append("archived upstream evidence snapshot digest does not match")
        return errors

    def materialize(self, component_id: str, version: str | None = None) -> dict[str, Any]:
        if version is None:
            selected = self.selected(component_id)
        else:
            record, channel = self.find_version(component_id, version)
            selected = SelectedVersion(component_id, channel, record)
        record = selected.record
        commit = record.get("sourceCommit")
        if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
            if record.get("sourceArchive") and SHA256_PATTERN.fullmatch(
                record.get("sourceArchiveChecksum") or ""
            ):
                return self._materialize_source_archive(selected)
            raise ComponentError(
                f"Resolve sourceCommit or lock an exact source archive before materializing {component_id}"
            )
        repository = self.catalog(component_id)["spec"]["upstream"]["repository"]
        checkout_root = self.third_party_root / "components" / component_id / "checkouts"
        checkout_root.mkdir(parents=True, exist_ok=True)
        target = checkout_root / self._safe_version_directory(record["version"])
        if target.exists():
            actual = run(["git", "rev-parse", "HEAD"], cwd=target)
            if actual != commit:
                raise ComponentError(
                    f"Existing checkout commit mismatch for {component_id}: {actual} != {commit}"
                )
            return self._record_integrity(selected, target)

        temporary = checkout_root / f".materialize-{os.getpid()}-{uuid.uuid4().hex}"
        try:
            run(["git", "init", "--quiet", str(temporary)])
            run(["git", "remote", "add", "origin", repository], cwd=temporary)
            run(
                ["git", "fetch", "--quiet", "--depth=1", "origin", commit],
                cwd=temporary,
            )
            run(["git", "checkout", "--quiet", "--detach", commit], cwd=temporary)
            actual = run(["git", "rev-parse", "HEAD"], cwd=temporary)
            if actual != commit:
                raise ComponentError(
                    f"Materialized commit mismatch for {component_id}: {actual} != {commit}"
                )
            os.replace(temporary, target)
            integrity = self._record_integrity(selected, target)
            make_read_only(target)
            return integrity
        except Exception:
            if temporary.exists():
                shutil.rmtree(temporary, ignore_errors=True)
            raise

    def _materialize_source_archive(self, selected: SelectedVersion) -> dict[str, Any]:
        record = selected.record
        source_archive = str(record["sourceArchive"])
        expected_digest = str(record["sourceArchiveChecksum"])
        parsed = urllib.parse.urlparse(source_archive)
        filename = Path(parsed.path).name
        if parsed.scheme != "https" or not parsed.netloc or not filename:
            raise ComponentError("Source archive must be an HTTPS URL with a filename")
        archive_root = (
            self.third_party_root
            / "components"
            / selected.component_id
            / "artifacts"
            / self._safe_version_directory(record["version"])
        )
        archive_root.mkdir(parents=True, exist_ok=True)
        archive_path = archive_root / filename
        self._download_locked_file(source_archive, expected_digest, archive_path)

        checkout_root = self.third_party_root / "components" / selected.component_id / "checkouts"
        checkout_root.mkdir(parents=True, exist_ok=True)
        target = checkout_root / self._safe_version_directory(record["version"])
        if target.exists():
            return self._record_integrity(selected, target)
        temporary = checkout_root / f".materialize-{os.getpid()}-{uuid.uuid4().hex}"
        temporary.mkdir()
        try:
            with tarfile.open(archive_path, "r:*") as archive:
                for member in archive.getmembers():
                    member_path = Path(member.name)
                    if member_path.is_absolute() or ".." in member_path.parts:
                        raise ComponentError("Source archive contains an unsafe path")
                    if member.issym() or member.islnk() or member.isdev():
                        raise ComponentError("Source archive contains a link or device entry")
                archive.extractall(temporary, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
            os.replace(temporary, target)
            integrity = self._record_integrity(selected, target)
            make_read_only(target)
            return integrity
        except Exception:
            if temporary.exists():
                shutil.rmtree(temporary, ignore_errors=True)
            raise

    @staticmethod
    def _download_locked_file(url: str, expected_digest: str, target: Path) -> None:
        if target.is_file():
            actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
            if actual != expected_digest:
                raise ComponentError(f"Existing artifact digest mismatch: {target}")
            return
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        temporary = Path(temporary_name)
        try:
            digest = hashlib.sha256()
            with (
                os.fdopen(descriptor, "wb") as stream,
                urllib.request.urlopen(url, timeout=120) as response,
            ):
                if not str(response.geturl()).startswith("https://"):
                    raise ComponentError("Source archive redirected away from HTTPS")
                while chunk := response.read(1024 * 1024):
                    stream.write(chunk)
                    digest.update(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            actual = "sha256:" + digest.hexdigest()
            if actual != expected_digest:
                raise ComponentError(
                    f"Source archive digest mismatch: expected {expected_digest}, got {actual}"
                )
            os.replace(temporary, target)
            target.chmod(0o444)
        finally:
            temporary.unlink(missing_ok=True)

    def test_compatibility_group(self, component_id: str) -> str:
        metadata = self.component_metadata(component_id).get("spec", {})
        command = metadata.get("compatibilityTest")
        if (
            not isinstance(command, list)
            or not command
            or any(not isinstance(value, str) or not value for value in command)
        ):
            raise ComponentError(f"No compatibility test is registered for {component_id}")
        executable = (self.repository_root / command[0]).resolve()
        try:
            relative = executable.relative_to(self.repository_root)
        except ValueError as exc:
            raise ComponentError("Compatibility test must be inside the repository") from exc
        if relative.parts[:2] not in {
            ("tests", "compatibility"),
            ("tests", "component-compatibility"),
        }:
            raise ComponentError("Compatibility test must be in an approved test directory")
        if not executable.is_file():
            raise ComponentError(f"Compatibility test does not exist: {relative}")
        return run([str(executable), *command[1:]], cwd=self.repository_root)

    def test_reproduction(self, component_id: str, version: str) -> str:
        record, channel = self.find_version(component_id, version)
        test_path = str(record.get("reproductionTest") or "")
        if not test_path:
            raise ComponentError(f"No reproduction test is registered for {component_id} {version}")
        executable = (self.repository_root / test_path).resolve()
        try:
            relative = executable.relative_to(self.repository_root)
        except ValueError as exc:
            raise ComponentError("Reproduction test must be inside the repository") from exc
        if relative.parts[:2] not in {
            ("tests", "component-compatibility"),
            ("tests", "security"),
        }:
            raise ComponentError("Reproduction test must be in an approved test directory")
        if not executable.is_file():
            raise ComponentError(f"Reproduction test does not exist: {relative}")
        if not self.integrity_path.is_file():
            raise ComponentError("Materialize the source before running a reproduction test")
        integrity = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        entry = integrity.get("materializations", {}).get(component_id, {}).get(version)
        if not isinstance(entry, dict):
            raise ComponentError(f"No materialization exists for {component_id} {version}")
        checkout = self.repository_root / str(entry.get("checkout") or "")
        if not checkout.is_dir():
            raise ComponentError(f"Materialized checkout is missing for {component_id} {version}")
        # latestVerifiedCompatible holds the scenario-pair fixed version, so
        # its reproduction probe asserts the fixed state like referenceFixed
        expectation = (
            "fixed"
            if channel in ("referenceFixed", "latestVerifiedCompatible")
            else "vulnerable"
        )
        return run(
            [
                sys.executable,
                str(executable),
                "--checkout",
                str(checkout),
                "--expect",
                expectation,
            ],
            cwd=self.repository_root,
        )

    def verify_integrity(
        self, component_id: str | None = None, *, selected_only: bool = False
    ) -> list[str]:
        if not self.integrity_path.is_file():
            raise ComponentError(f"Integrity lock does not exist: {self.integrity_path}")
        value = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        entries = value.get("components", {})
        materializations = value.get("materializations")
        if not isinstance(materializations, dict):
            materializations = {
                target_id: {str(entry["version"]): entry}
                for target_id, entry in entries.items()
                if isinstance(entry, dict) and entry.get("version")
            }
        targets = (
            [component_id]
            if component_id
            else (self.component_ids() if selected_only else sorted(materializations))
        )
        errors: list[str] = []
        for target_id in targets:
            version_entries = materializations.get(target_id)
            if not isinstance(version_entries, dict) or not version_entries:
                errors.append(f"{target_id}: no integrity entry")
                continue
            if selected_only:
                selected_version = str(self.selected(target_id).record["version"])
                selected_entry = version_entries.get(selected_version)
                if not isinstance(selected_entry, dict):
                    errors.append(
                        f"{target_id}: no integrity entry for selected version {selected_version}"
                    )
                    continue
                entries_to_verify = [(selected_version, selected_entry)]
            else:
                entries_to_verify = sorted(version_entries.items())
            multiple = not selected_only and len(version_entries) > 1
            for version, entry in entries_to_verify:
                label = f"{target_id}@{version}" if multiple else target_id
                checkout = self.repository_root / entry["checkout"]
                try:
                    actual_tree = tree_sha256(checkout)
                    if entry.get("materializationType") == "source-archive":
                        actual_commit = None
                        staged = ""
                        archive_file = self.repository_root / str(
                            entry.get("sourceArchiveFile") or ""
                        )
                        if not archive_file.is_file():
                            errors.append(f"{label}: source archive is missing")
                        else:
                            archive_digest = (
                                "sha256:" + hashlib.sha256(archive_file.read_bytes()).hexdigest()
                            )
                            if archive_digest != entry.get("sourceArchiveChecksum"):
                                errors.append(f"{label}: source archive digest mismatch")
                    else:
                        actual_commit = run(["git", "rev-parse", "HEAD"], cwd=checkout)
                        # tree_sha256 above verifies every tracked and untracked
                        # checkout path, including file content, symlink targets,
                        # and executable mode. Only the Git index needs a separate
                        # check. Avoid worktree `git status`/`git diff`: Docker
                        # Desktop bind mounts can report false symlink changes and
                        # perform very slowly for large source trees on macOS.
                        staged = run(
                            [
                                "git",
                                "diff",
                                "--cached",
                                "--name-only",
                                "--ignore-submodules",
                                "--",
                            ],
                            cwd=checkout,
                        )
                except ComponentError as exc:
                    errors.append(f"{label}: {exc}")
                    continue
                if actual_tree != entry["treeSha256"]:
                    errors.append(f"{label}: tree hash mismatch")
                if actual_commit != entry.get("sourceCommit"):
                    errors.append(f"{label}: source commit mismatch")
                if staged:
                    errors.append(f"{label}: checkout has staged index changes")
                # Materializations are an immutable audit history. A corrected
                # catalog may replace a reference candidate (for example when
                # the first fixed release is incompatible with another locked
                # component), but the superseded checkout must remain
                # verifiable. New entries carry any release-artifact identity
                # needed for this catalog-independent verification.
                try:
                    record, _ = self.find_version(target_id, str(version))
                except ComponentError:
                    record = entry
                artifact_file = record.get("artifactFile")
                if record.get("artifact"):
                    artifact_path = self.repository_root / (artifact_file or "")
                    if not artifact_file or not artifact_path.is_file():
                        errors.append(f"{label}: release artifact is missing")
                    else:
                        digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
                        if f"sha256:{digest}" != record.get("artifactDigest"):
                            errors.append(f"{label}: release artifact digest mismatch")
        return errors

    def render_lock(self, profile: str) -> dict[str, Any]:
        errors = self.validate_catalogs(profile=profile)
        if errors:
            raise ComponentError("Deployment lock blocked:\n- " + "\n- ".join(errors))
        if not self.integrity_path.is_file():
            raise ComponentError("Deployment lock blocked: integrity.lock.json does not exist")
        integrity_value = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        materializations = integrity_value.get("materializations", {})
        components: dict[str, Any] = {}
        for component_id in self.component_ids():
            selected = self.selected(component_id)
            entry = materializations.get(component_id, {}).get(selected.record["version"])
            if not entry:
                raise ComponentError(
                    f"Deployment lock blocked: no matching integrity entry for {component_id}"
                )
            closure_path = self.repository_root / selected.record["runtimeClosure"]
            closure = load_yaml(closure_path)
            closure_digest = "sha256:" + hashlib.sha256(closure_path.read_bytes()).hexdigest()
            runtime_artifacts = locked_runtime_artifacts(closure["spec"]["artifacts"])
            components[component_id] = {
                "version": selected.record["version"],
                "channel": selected.channel,
                "category": self.component_metadata(component_id)["spec"]["category"],
                "ratioCount": self.component_metadata(component_id)["spec"]["ratioCount"],
                "sourceRef": selected.record["sourceRef"],
                "sourceCommit": selected.record["sourceCommit"],
                "sourceArchive": selected.record.get("sourceArchive"),
                "sourceArchiveChecksum": selected.record.get("sourceArchiveChecksum"),
                "checkout": entry["checkout"],
                "treeSha256": entry["treeSha256"],
                "image": selected.record.get("image"),
                "digest": selected.record.get("digest"),
                "artifact": selected.record.get("artifact"),
                "artifactDigest": selected.record.get("artifactDigest"),
                "artifactFile": selected.record.get("artifactFile"),
                "bugRefs": selected.record.get("bugRefs", []),
                "fixedIn": selected.record.get("fixedIn", []),
                "evidence": selected.record.get("evidence"),
                "verificationStatus": selected.record["verificationStatus"],
                "runtimeClosure": selected.record["runtimeClosure"],
                "runtimeClosureDigest": closure_digest,
                "runtimeArtifacts": runtime_artifacts,
                "governance": self.catalog(component_id)["spec"]["governance"],
                "licenseSnapshot": selected.record["licenseSnapshot"],
            }
        lock = {
            "apiVersion": "oa.atrium/v1",
            "kind": "ComponentVersionLock",
            "metadata": {
                "profileId": f"vp-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
                "profile": profile,
                "generatedAt": utc_now(),
                "generatorVersion": "componentctl/0.2.0",
            },
            "spec": {
                "policy": {
                    "requireBugPerComponent": profile in VULNERABLE_PROFILES,
                    "requireVerifiedStatus": True,
                    "immutableThirdParty": True,
                    "topLevelCount": 27,
                    "categoryCounts": {
                        "traditional-supporting": 14,
                        "llm-agent-application": 13,
                    },
                    "requiredLlmApplicationRatio": 0.5,
                },
                "components": components,
            },
        }
        atomic_dump_yaml(self.lock_path, lock)
        return lock

    def render_deploy_values(self) -> list[Path]:
        lock = load_yaml(self.lock_path)
        components = lock.get("spec", {}).get("components", {})
        generated_root = self.repository_root / "deploy" / "generated"
        values_path = generated_root / "versions.values.yaml"
        digests_path = generated_root / "image-digests.yaml"
        env_path = generated_root / "component-images.env"
        atomic_dump_yaml(
            values_path,
            {
                "generatedFrom": "third_party/versions.lock.yaml",
                "profileId": lock["metadata"]["profileId"],
                "components": {
                    key: {
                        "version": value["version"],
                        "image": f"{value['image']}@{value['digest']}"
                        if value.get("image")
                        else None,
                        "runtimeClosure": value["runtimeClosure"],
                        "runtimeClosureDigest": value["runtimeClosureDigest"],
                        "runtimeArtifacts": value["runtimeArtifacts"],
                    }
                    for key, value in components.items()
                },
            },
        )
        atomic_dump_yaml(
            digests_path,
            {
                "generatedFrom": "third_party/versions.lock.yaml",
                "images": {
                    key: value["digest"] for key, value in components.items() if value.get("image")
                },
            },
        )
        env_lines = ["# Generated by componentctl; do not edit."]
        for component_id, value in sorted(components.items()):
            if value.get("image"):
                env_name = re.sub(r"[^A-Z0-9]", "_", component_id.upper()) + "_IMAGE"
                env_lines.append(f"{env_name}={value['image']}@{value['digest']}")
            # Addon images declared by the component's runtime closure follow
            # the component's channel, so a multi-image component (for example
            # dify's plugin daemon) renders the matching addon for the active
            # selection instead of a tag-pinned compose default.
            for artifact in value.get("runtimeArtifacts") or []:
                artifact_id = str(artifact.get("id") or "")
                reference = str(artifact.get("reference") or "")
                if not artifact_id or not reference or artifact_id == "primary-runtime":
                    continue
                env_name = re.sub(r"[^A-Z0-9]", "_", f"{component_id}_{artifact_id}".upper()) + "_IMAGE"
                env_lines.append(f"{env_name}={reference}")
        _atomic_write(env_path, "\n".join(env_lines) + "\n")
        return [values_path, digests_path, env_path]

    def verify_checked_lock(self) -> list[str]:
        """Verify that the checked-in deployment lock represents the active inventory."""
        if not self.lock_path.is_file():
            return [f"deployment lock does not exist: {self.lock_path}"]
        lock = load_yaml(self.lock_path)
        components = lock.get("spec", {}).get("components")
        if not isinstance(components, dict):
            return ["deployment lock spec.components must be a mapping"]
        expected_ids = set(self.component_ids())
        actual_ids = set(components)
        errors: list[str] = []
        missing = sorted(expected_ids - actual_ids)
        extra = sorted(actual_ids - expected_ids)
        if missing:
            errors.append(f"deployment lock is missing active products: {', '.join(missing)}")
        if extra:
            errors.append(f"deployment lock contains inactive products: {', '.join(extra)}")
        if len(actual_ids) != len(expected_ids):
            errors.append(
                f"deployment lock must contain {len(expected_ids)} products; found {len(actual_ids)}"
            )
        categories = {category: 0 for category in VALID_CATEGORIES}
        for component_id, record in components.items():
            if record.get("verificationStatus") != "verified":
                errors.append(f"{component_id}: deployment lock record is not verified")
            category = record.get("category")
            if category in categories and record.get("ratioCount") is True:
                categories[category] += 1
            else:
                errors.append(f"{component_id}: deployment lock category/ratio metadata is invalid")
            if not SHA256_PATTERN.fullmatch(record.get("runtimeClosureDigest") or ""):
                errors.append(f"{component_id}: deployment lock runtime closure digest is invalid")
            runtime_artifacts = record.get("runtimeArtifacts")
            if not isinstance(runtime_artifacts, list) or not runtime_artifacts:
                errors.append(f"{component_id}: deployment lock runtime artifacts are missing")
            else:
                for artifact in runtime_artifacts:
                    artifact_id = artifact.get("id") or "<unknown>"
                    digest = artifact.get("digest") or ""
                    if artifact.get("status") != "verified" or not SHA256_PATTERN.fullmatch(digest):
                        errors.append(
                            f"{component_id}: runtime artifact {artifact_id} is not verified and digest-pinned"
                        )
                    if artifact.get("type") == "oci-image":
                        try:
                            exact_reference = immutable_oci_reference(
                                str(artifact.get("reference") or ""), digest
                            )
                        except ComponentError:
                            exact_reference = None
                        if artifact.get("reference") != exact_reference:
                            errors.append(
                                f"{component_id}: runtime artifact {artifact_id} execution reference is not digest-qualified"
                            )

            if component_id not in expected_ids:
                continue
            try:
                selected = self.selected(component_id)
                closure_path = self.repository_root / str(
                    selected.record.get("runtimeClosure") or ""
                )
                closure = load_yaml(closure_path)
            except ComponentError as exc:
                errors.append(f"{component_id}: cannot verify selected lock inputs ({exc})")
                continue
            for field in (
                "version",
                "sourceCommit",
                "sourceArchiveChecksum",
                "digest",
                "artifactDigest",
                "runtimeClosure",
                "verificationStatus",
            ):
                if record.get(field) != selected.record.get(field):
                    errors.append(
                        f"{component_id}: deployment lock {field} does not match selection"
                    )
            actual_closure_digest = (
                "sha256:" + hashlib.sha256(closure_path.read_bytes()).hexdigest()
            )
            if record.get("runtimeClosureDigest") != actual_closure_digest:
                errors.append(f"{component_id}: deployment lock runtime closure is stale")
            try:
                expected_artifacts = locked_runtime_artifacts(closure["spec"]["artifacts"])
            except (ComponentError, KeyError, TypeError) as exc:
                errors.append(f"{component_id}: invalid selected runtime closure ({exc})")
            else:
                if runtime_artifacts != expected_artifacts:
                    errors.append(
                        f"{component_id}: deployment lock runtime artifacts do not match the selected closure"
                    )
        policy_counts = (
            self.registry()
            .get("spec", {})
            .get("inventoryPolicy", {})
            .get("categoryCounts")
        )
        if policy_counts and categories != policy_counts:
            errors.append(f"deployment lock category counts are invalid: {categories}")
        return errors

    def verify_runtime_manifest(self, manifest_path: Path) -> list[str]:
        lock = load_yaml(self.lock_path)
        manifest = load_yaml(manifest_path)
        expected = lock.get("spec", {}).get("components", {})
        actual = manifest.get("components", {})
        errors: list[str] = []
        for component_id, selected in expected.items():
            runtime = actual.get(component_id)
            if not isinstance(runtime, dict):
                errors.append(f"{component_id}: missing runtime record")
                continue
            for field in (
                "version",
                "sourceCommit",
                "sourceArchiveChecksum",
                "digest",
                "artifactDigest",
                "runtimeClosureDigest",
                "runtimeArtifacts",
            ):
                if runtime.get(field) != selected.get(field):
                    errors.append(
                        f"{component_id}: runtime {field} {runtime.get(field)!r} != lock {selected.get(field)!r}"
                    )
        extras = sorted(set(actual) - set(expected))
        if extras:
            errors.append(f"unexpected runtime components: {', '.join(extras)}")
        return errors

    def _record_integrity(self, selected: SelectedVersion, target: Path) -> dict[str, Any]:
        tree_hash = tree_sha256(target)
        relative = target.relative_to(self.repository_root).as_posix()
        entry = {
            "version": selected.record["version"],
            "sourceRef": selected.record["sourceRef"],
            "sourceCommit": selected.record["sourceCommit"],
            "checkout": relative,
            "treeSha256": tree_hash,
            "recordedAt": utc_now(),
        }
        if selected.record.get("sourceArchive"):
            archive_filename = Path(
                urllib.parse.urlparse(selected.record["sourceArchive"]).path
            ).name
            entry.update(
                {
                    "materializationType": "source-archive",
                    "sourceArchive": selected.record["sourceArchive"],
                    "sourceArchiveChecksum": selected.record["sourceArchiveChecksum"],
                    "sourceArchiveFile": (
                        self.third_party_root
                        / "components"
                        / selected.component_id
                        / "artifacts"
                        / self._safe_version_directory(selected.record["version"])
                        / archive_filename
                    )
                    .relative_to(self.repository_root)
                    .as_posix(),
                }
            )
        else:
            entry["materializationType"] = "git"
        if selected.record.get("artifact"):
            entry.update(
                {
                    "artifact": selected.record.get("artifact"),
                    "artifactFile": selected.record.get("artifactFile"),
                    "artifactDigest": selected.record.get("artifactDigest"),
                }
            )
        if self.integrity_path.exists():
            value = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        else:
            value = {
                "schemaVersion": 1,
                "generatedBy": "componentctl/0.2.0",
                "components": {},
            }
        materializations = value.setdefault("materializations", {})
        if not materializations:
            for existing_id, existing_entry in value.get("components", {}).items():
                materializations.setdefault(existing_id, {})[str(existing_entry["version"])] = (
                    existing_entry
                )
        active_version = self.selected(selected.component_id).record["version"]
        if version_key(active_version) == version_key(selected.record["version"]):
            value.setdefault("components", {})[selected.component_id] = entry
        materializations.setdefault(selected.component_id, {})[str(selected.record["version"])] = (
            entry
        )
        value["generatedBy"] = "componentctl/0.2.0"
        value["generatedAt"] = utc_now()
        atomic_dump_json(self.integrity_path, value)
        return entry

    def reconcile_integrity_index(self) -> int:
        if not self.integrity_path.is_file():
            raise ComponentError(f"Integrity lock does not exist: {self.integrity_path}")
        value = json.loads(self.integrity_path.read_text(encoding="utf-8"))
        materializations = value.get("materializations", {})
        active: dict[str, Any] = {}
        for component_id in self.component_ids():
            version = self.selected(component_id).record["version"]
            entry = materializations.get(component_id, {}).get(version)
            if isinstance(entry, dict):
                active[component_id] = entry
        value["components"] = active
        value["generatedBy"] = "componentctl/0.2.0"
        value["generatedAt"] = utc_now()
        atomic_dump_json(self.integrity_path, value)
        return len(active)

    def _update_version_record(
        self, component_id: str, version: str, updates: dict[str, Any]
    ) -> None:
        path = self.third_party_root / "components" / component_id / "versions.yaml"
        catalog = load_yaml(path)
        spec = catalog["spec"]
        updated = False
        for channel in ("current", "referenceFixed", "latestVerifiedCompatible"):
            record = spec.get(channel)
            if isinstance(record, dict) and version_key(record.get("version")) == version:
                record.update(updates)
                updated = True
        for record in spec.get("switchableBuggyVersions", []):
            if version_key(record.get("version")) == version:
                record.update(updates)
                updated = True
        if not updated:
            raise ComponentError(f"Version {version} is not registered for {component_id}")
        atomic_dump_yaml(path, catalog)

    @staticmethod
    def _valid_component_id(value: Any) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value):
            raise ComponentError(f"Invalid component id: {value!r}")
        return value

    @staticmethod
    def _safe_version_directory(value: Any) -> str:
        version = version_key(value)
        if not re.fullmatch(r"[A-Za-z0-9._+-]+", version):
            raise ComponentError(f"Version is unsafe for a checkout directory: {version!r}")
        return version
