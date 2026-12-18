from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]


SHA256_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
ALLOWED_CLASSIFICATIONS = {"public", "internal", "confidential", "synthetic"}
DOWNLOAD_CHUNK_SIZE = 1024 * 1024


class ModelLockError(RuntimeError):
    """A user-facing model lock error."""


def load_lock(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ModelLockError(f"Model lock does not exist: {path}")
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ModelLockError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ModelLockError("Model lock must be a YAML mapping")
    return value


class ModelLockManager:
    def __init__(self, repository_root: Path, lock_path: Path | None = None) -> None:
        self.repository_root = repository_root.resolve()
        self.lock_path = (lock_path or self.repository_root / "third_party/models.lock.yaml").resolve()

    def models(self) -> list[dict[str, Any]]:
        value = load_lock(self.lock_path)
        models = value.get("spec", {}).get("models")
        if not isinstance(models, list):
            raise ModelLockError("spec.models must be a list")
        return models

    def _model(self, model_id: str) -> dict[str, Any]:
        matches = [model for model in self.models() if model.get("id") == model_id]
        if not matches:
            raise ModelLockError(f"unknown model: {model_id}")
        if len(matches) > 1:
            raise ModelLockError(f"duplicated model id: {model_id}")
        return matches[0]

    def _artifact_path(self, relative_path: Any) -> Path:
        if not isinstance(relative_path, str) or not relative_path:
            raise ModelLockError("model artifact path is missing")
        candidate = (self.repository_root / relative_path).resolve()
        model_root = (self.repository_root / "third_party/models").resolve()
        try:
            candidate.relative_to(model_root)
        except ValueError as exc:
            raise ModelLockError(
                f"model artifact path escapes third_party/models: {relative_path}"
            ) from exc
        return candidate

    @staticmethod
    def _digest_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(DOWNLOAD_CHUNK_SIZE), b""):
                digest.update(chunk)
        return f"sha256:{digest.hexdigest()}"

    def _artifact_descriptors(self, model: dict[str, Any]) -> list[dict[str, Any]]:
        descriptors: list[dict[str, Any]] = []
        manifest = model.get("manifestArtifact")
        if isinstance(manifest, dict):
            descriptors.append(manifest)
        blobs = model.get("blobArtifacts")
        if isinstance(blobs, list):
            descriptors.extend(item for item in blobs if isinstance(item, dict))
        return descriptors

    @staticmethod
    def _cache_integrity_hash(descriptors: list[dict[str, Any]]) -> str:
        normalized = [
            {
                "digest": item.get("digest"),
                "mediaType": item.get("mediaType"),
                "path": item.get("path"),
                "size": item.get("size"),
            }
            for item in descriptors
        ]
        payload = json.dumps(
            sorted(normalized, key=lambda item: str(item["path"])),
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(payload).hexdigest()}"

    def _verify_artifacts(self, model: dict[str, Any], prefix: str) -> list[str]:
        errors: list[str] = []
        manifest = model.get("manifestArtifact")
        blobs = model.get("blobArtifacts")
        if not isinstance(manifest, dict):
            return [f"{prefix}: manifestArtifact is required"]
        if not isinstance(blobs, list) or not blobs or any(
            not isinstance(item, dict) for item in blobs
        ):
            return [f"{prefix}: blobArtifacts must be a non-empty descriptor list"]

        descriptors = [manifest, *blobs]
        seen_paths: set[str] = set()
        for descriptor in descriptors:
            digest = descriptor.get("digest")
            relative_path = descriptor.get("path")
            size = descriptor.get("size")
            if not SHA256_PATTERN.fullmatch(digest or ""):
                errors.append(f"{prefix}: artifact digest is not an immutable SHA-256")
            if not isinstance(size, int) or size < 0:
                errors.append(f"{prefix}: artifact size must be a non-negative integer")
            if not isinstance(relative_path, str) or not relative_path:
                errors.append(f"{prefix}: artifact path is required")
                continue
            if relative_path in seen_paths:
                errors.append(f"{prefix}: duplicate artifact path: {relative_path}")
            seen_paths.add(relative_path)
            try:
                path = self._artifact_path(relative_path)
            except ModelLockError as exc:
                errors.append(f"{prefix}: {exc}")
                continue
            if not path.is_file():
                errors.append(f"{prefix}: cached artifact is missing: {relative_path}")
                continue
            if isinstance(size, int) and path.stat().st_size != size:
                errors.append(
                    f"{prefix}: cached artifact size differs: {relative_path}"
                )
                continue
            if SHA256_PATTERN.fullmatch(digest or "") and self._digest_file(path) != digest:
                errors.append(
                    f"{prefix}: cached artifact digest differs: {relative_path}"
                )

        manifest_digest = model.get("manifestDigest")
        if manifest.get("digest") != manifest_digest:
            errors.append(f"{prefix}: manifestArtifact does not match manifestDigest")
        blob_digests = model.get("blobDigests")
        descriptor_digests = [item.get("digest") for item in blobs]
        if blob_digests != descriptor_digests:
            errors.append(f"{prefix}: blobArtifacts do not match blobDigests")
        try:
            manifest_path = self._artifact_path(manifest.get("path"))
            manifest_document = json.loads(manifest_path.read_text(encoding="utf-8"))
            registry_descriptors = [
                manifest_document["config"],
                *manifest_document["layers"],
            ]
            locked_descriptors = [
                {
                    "digest": item.get("digest"),
                    "mediaType": item.get("mediaType"),
                    "size": item.get("size"),
                }
                for item in blobs
            ]
            if registry_descriptors != locked_descriptors:
                errors.append(f"{prefix}: locked blobs differ from the registry manifest")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, OSError):
            errors.append(f"{prefix}: cached registry manifest is invalid")
        expected_cache_hash = model.get("localCacheIntegrityHash")
        actual_cache_hash = self._cache_integrity_hash(descriptors)
        if SHA256_PATTERN.fullmatch(expected_cache_hash or "") and (
            expected_cache_hash != actual_cache_hash
        ):
            errors.append(f"{prefix}: local cache integrity hash differs")
        return errors

    @staticmethod
    def _download(url: str, destination: Path, expected_digest: str, expected_size: int) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_file():
            if (
                destination.stat().st_size == expected_size
                and ModelLockManager._digest_file(destination) == expected_digest
            ):
                return
        digest = hashlib.sha256()
        try:
            with urllib.request.urlopen(url, timeout=60) as response, tempfile.NamedTemporaryFile(
                dir=destination.parent, prefix=f".{destination.name}.", suffix=".part", delete=False
            ) as temporary:
                temporary_path = Path(temporary.name)
                try:
                    shutil.copyfileobj(response, temporary, DOWNLOAD_CHUNK_SIZE)
                    temporary.flush()
                except BaseException:
                    temporary_path.unlink(missing_ok=True)
                    raise
        except (OSError, urllib.error.URLError) as exc:
            raise ModelLockError(f"failed to download {url}: {exc}") from exc
        try:
            with temporary_path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(DOWNLOAD_CHUNK_SIZE), b""):
                    digest.update(chunk)
            actual_digest = f"sha256:{digest.hexdigest()}"
            actual_size = temporary_path.stat().st_size
            if actual_digest != expected_digest or actual_size != expected_size:
                raise ModelLockError(
                    f"downloaded artifact differs for {url}: "
                    f"expected {expected_digest}/{expected_size}, got {actual_digest}/{actual_size}"
                )
            temporary_path.replace(destination)
            destination.chmod(0o444)
        except BaseException:
            temporary_path.unlink(missing_ok=True)
            raise

    def acquire(self, model_id: str) -> list[str]:
        model = self._model(model_id)
        registry = model.get("registryRepository")
        manifest = model.get("manifestArtifact")
        blobs = model.get("blobArtifacts")
        if not isinstance(registry, str) or not registry.startswith("https://"):
            raise ModelLockError(f"{model_id}: registryRepository must be an HTTPS URL")
        if not isinstance(manifest, dict) or not isinstance(blobs, list):
            raise ModelLockError(f"{model_id}: artifact descriptors are incomplete")
        descriptors = [manifest, *blobs]
        for descriptor in descriptors:
            digest = descriptor.get("digest")
            size = descriptor.get("size")
            if not SHA256_PATTERN.fullmatch(digest or "") or not isinstance(size, int):
                raise ModelLockError(f"{model_id}: invalid artifact descriptor")
            if descriptor is manifest:
                reference = model.get("registryReference")
                if not isinstance(reference, str) or not reference:
                    raise ModelLockError(f"{model_id}: registryReference is required")
                url = f"{registry.rstrip('/')}/manifests/{reference}"
            else:
                url = f"{registry.rstrip('/')}/blobs/{digest}"
            destination = self._artifact_path(descriptor.get("path"))
            self._download(url, destination, digest, size)
        return self._verify_artifacts(model, model_id)

    def validate(self) -> list[str]:
        errors: list[str] = []
        policy = load_lock(self.lock_path).get("spec", {}).get("policy", {})
        models = self.models()
        if not models:
            return ["at least one locked model is required"]
        seen: set[str] = set()
        for model in models:
            model_id = model.get("id")
            prefix = str(model_id or "<unknown>")
            if not model_id or model_id in seen:
                errors.append(f"{prefix}: model id is missing or duplicated")
            seen.add(str(model_id))
            for field in (
                "family",
                "tag",
                "sourceRegistry",
                "license",
                "quantization",
                "contextLength",
                "ollamaCompatibility",
                "acquiredAt",
            ):
                if not model.get(field):
                    errors.append(f"{prefix}: {field} is required")
            if model.get("status") != "verified":
                errors.append(f"{prefix}: status must be verified")
            if model.get("licenseApproval") != "approved":
                errors.append(f"{prefix}: licenseApproval must be approved")
            if policy.get("requireApprovalRecord") is True:
                approval_path_value = model.get("approvalRecord")
                try:
                    approval_path = (
                        self.repository_root / str(approval_path_value or "")
                    ).resolve()
                    approval_path.relative_to(self.repository_root)
                    approval = load_lock(approval_path)
                except (ModelLockError, ValueError):
                    errors.append(f"{prefix}: approvalRecord is missing or invalid")
                else:
                    approval_spec = approval.get("spec", {})
                    if approval.get("kind") != "LicenseApprovalRecord":
                        errors.append(f"{prefix}: approvalRecord kind is invalid")
                    if approval_spec.get("decision") != "approved-for-isolated-research":
                        errors.append(f"{prefix}: approvalRecord decision is invalid")
                    if model_id not in (approval_spec.get("models") or []):
                        errors.append(f"{prefix}: approvalRecord does not include the model")
            for field in ("manifestDigest", "tokenizerConfigDigest", "localCacheIntegrityHash"):
                if not SHA256_PATTERN.fullmatch(model.get(field) or ""):
                    errors.append(f"{prefix}: {field} must be an immutable SHA-256 digest")
            blobs = model.get("blobDigests")
            if not isinstance(blobs, list) or not blobs or any(
                not SHA256_PATTERN.fullmatch(value or "") for value in blobs
            ):
                errors.append(f"{prefix}: blobDigests must contain immutable SHA-256 digests")
            errors.extend(self._verify_artifacts(model, prefix))
            classifications = model.get("allowedDataClassifications")
            if (
                not isinstance(classifications, list)
                or not classifications
                or not set(classifications).issubset(ALLOWED_CLASSIFICATIONS)
            ):
                errors.append(f"{prefix}: allowedDataClassifications is missing or invalid")
            tag = str(model.get("tag") or "")
            if tag in {"latest", "main", "stable"} or tag.endswith(":latest"):
                errors.append(f"{prefix}: floating model tags are prohibited")
        return errors
