from __future__ import annotations

from pathlib import Path
import hashlib
import json

import yaml  # type: ignore[import-untyped]

from tools.modelctl_lib.core import ModelLockManager


def test_checked_in_model_lock_is_fully_verified() -> None:
    root = Path(__file__).resolve().parents[2]
    assert ModelLockManager(root).validate() == []


def test_complete_immutable_model_lock_passes(tmp_path: Path) -> None:
    artifact = b"fixture model artifact"
    blob_digest = "sha256:" + hashlib.sha256(artifact).hexdigest()
    blob_descriptor = {
        "digest": blob_digest,
        "mediaType": "application/vnd.ollama.image.model",
        "size": len(artifact),
    }
    manifest_bytes = json.dumps(
        {"schemaVersion": 2, "config": blob_descriptor, "layers": []},
        separators=(",", ":"),
    ).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    artifact_path = "third_party/models/fixture/blobs/fixture"
    absolute_artifact_path = tmp_path / artifact_path
    absolute_artifact_path.parent.mkdir(parents=True)
    absolute_artifact_path.write_bytes(artifact)
    descriptors = [
        {
            "digest": manifest_digest,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "path": "third_party/models/fixture/manifests/manifest.json",
            "size": len(manifest_bytes),
        },
        {
            "digest": blob_digest,
            "mediaType": "application/vnd.ollama.image.model",
            "path": "third_party/models/fixture/blobs/model",
            "size": len(artifact),
        },
    ]
    manifest_path = tmp_path / descriptors[0]["path"]
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_bytes(manifest_bytes)
    model_path = tmp_path / descriptors[1]["path"]
    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_path.write_bytes(artifact)
    cache_hash = "sha256:" + hashlib.sha256(
        json.dumps(
            sorted(descriptors, key=lambda item: item["path"]),
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
    ).hexdigest()
    lock = {
        "spec": {
            "models": [
                {
                    "id": "fixture-model",
                    "family": "Fixture",
                    "tag": "fixture:1.0-q4",
                    "sourceRegistry": "https://registry.example.test/models/fixture",
                    "manifestDigest": manifest_digest,
                    "blobDigests": [blob_digest],
                    "manifestArtifact": descriptors[0],
                    "blobArtifacts": [descriptors[1]],
                    "license": "Apache-2.0",
                    "licenseApproval": "approved",
                    "quantization": "Q4",
                    "contextLength": 4096,
                    "tokenizerConfigDigest": blob_digest,
                    "ollamaCompatibility": ">=0.17.0,<0.18.0",
                    "acquiredAt": "2026-08-18T00:00:00Z",
                    "localCacheIntegrityHash": cache_hash,
                    "allowedDataClassifications": ["synthetic"],
                    "status": "verified",
                }
            ]
        }
    }
    path = tmp_path / "models.lock.yaml"
    path.write_text(yaml.safe_dump(lock), encoding="utf-8")
    assert ModelLockManager(tmp_path, path).validate() == []


def test_cache_tampering_is_rejected(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    checked_in = yaml.safe_load((root / "third_party/models.lock.yaml").read_text())
    model = checked_in["spec"]["models"][0]
    model["status"] = "verified"
    model["licenseApproval"] = "approved"
    for descriptor in [model["manifestArtifact"], model["blobArtifacts"][0]]:
        source = root / descriptor["path"]
        target = tmp_path / descriptor["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
    tampered = tmp_path / model["blobArtifacts"][0]["path"]
    tampered.write_bytes(b"tampered")
    path = tmp_path / "models.lock.yaml"
    path.write_text(yaml.safe_dump(checked_in), encoding="utf-8")
    errors = ModelLockManager(tmp_path, path).validate()
    assert any("cached artifact size differs" in error for error in errors)
