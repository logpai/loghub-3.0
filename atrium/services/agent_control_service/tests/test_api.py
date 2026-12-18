from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient

from agent_control_service.config import get_settings
from agent_control_service.main import create_app, reviewer


ROOT = Path(__file__).resolve().parents[3]


def test_mutation_denial_is_audited_and_performs_no_tool_call(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    values = {
        "OA_ENVIRONMENT": "test",
        "OA_KEYCLOAK_ISSUER": "http://keycloak.test/realms/oa",
        "OA_JWT_AUDIENCE": "oa-apisix-api",
        "OA_AGENT_POLICY_FILE": str(ROOT / "deploy/config/llm/agent-policy.yaml"),
        "OA_TOOL_CATALOG_FILE": str(ROOT / "deploy/config/llm/tools.yaml"),
        "OA_POLICY_LOCK_FILE": str(ROOT / "deploy/config/llm/policy.lock.yaml"),
        "OA_SERVICE_DELEGATION_SECRET": "test-secret",
        "OA_INTEGRATION_URL": "http://integration.test",
        "OA_VERSION_PROFILE_ID": "vp-test",
        "OA_DATABASE_PATH": str(tmp_path / "control.sqlite3"),
        "OA_EVENTS_ENABLED": "false",
        "OA_OTEL_ENABLED": "false",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()

    async def identity() -> dict[str, object]:
        return {"sub": "reviewer", "realm_access": {"roles": ["oa_ai_reviewer"]}}

    app = create_app()
    app.dependency_overrides[reviewer] = identity
    payload = {
        "tool_name": "create_draft",
        "arguments": {"request_type": "leave", "values": {"leave_type": "Annual"}},
        "idempotency_key": "idempotent-1",
        "actor": {"sub": "alice", "tenant": "acme", "roles": ["oa_ai_user"]},
        "arguments_digest": "sha256:" + hashlib.sha256(b"arguments").hexdigest(),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(b"test-secret", raw, "sha256").hexdigest()
    with TestClient(app) as client:
        proposed = client.post(
            "/internal/v1/proposals",
            content=raw,
            headers={"Content-Type": "application/json", "X-OA-Delegation-Signature": signature},
        )
        assert proposed.status_code == 201
        assert proposed.json()["status"] == "pending_approval"
        proposal_id = proposed.json()["proposal_id"]
        denied = client.post(f"/v1/proposals/{proposal_id}/deny")
        assert denied.status_code == 200
        assert denied.json() == {
            "proposal_id": proposal_id,
            "status": "denied",
            "mutation_performed": False,
        }
        replay = client.post(
            "/internal/v1/proposals",
            content=raw,
            headers={"Content-Type": "application/json", "X-OA-Delegation-Signature": signature},
        )
        assert replay.json()["proposal_id"] == proposal_id
        assert replay.json()["status"] == "denied"
