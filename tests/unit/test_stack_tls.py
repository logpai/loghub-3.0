"""Check the offline lab certificate setup without starting any services."""

from pathlib import Path
import runpy
import subprocess
import sys

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_private_identity_per_runtime(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "path", sys.path.copy())
    prepare = runpy.run_path(str(ROOT / "tools/stackctl"))["prepare_librechat_tls"]
    prepare(tmp_path, ["llm-app-dify"])
    tls = tmp_path / "librechat-tls"
    assert not (tls / "server").exists()
    profiles = ["llm-app-librechat"]
    prepare(tmp_path, profiles)
    assert tls.stat().st_mode & 0o077 == 0
    assert [p.name for p in (tls / "trust").iterdir()] == ["lab-ca.crt"]
    key = tls / "server/keycloak.key"
    original = key.read_bytes()
    subprocess.run(
        [
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "librechat-keycloak",
            "-CAfile",
            tls / "trust/lab-ca.crt",
            tls / "server/keycloak.crt",
        ],
        check=True,
    )
    prepare(tmp_path, profiles)
    assert key.read_bytes() == original
    other = tmp_path / "other"
    prepare(other, profiles)
    assert (other / "librechat-tls/server/keycloak.key").read_bytes() != original


def test_only_identity_service_mounts_server_key():
    services = yaml.safe_load((ROOT / "deploy/compose/stack.yaml").read_text())["services"]
    mounts = {
        name: mount
        for name, service in services.items()
        for mount in service.get("volumes", [])
        if "librechat-tls/" in mount
    }
    assert {name for name, value in mounts.items() if "/server:" in value} == {"librechat-keycloak"}
    for name in ("integration", "librechat"):
        assert mounts[name].endswith("/trust:/etc/oa/librechat-certs:ro")
