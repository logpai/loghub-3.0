from __future__ import annotations

from pathlib import Path

import pytest

from agent_control_service.policy import ToolPolicy, validate_target
from agent_control_service.store import Store


ROOT = Path(__file__).resolve().parents[3]


def test_tool_policy_requires_role_and_approval() -> None:
    policy = ToolPolicy(
        ROOT / "deploy/config/llm/tools.yaml", ROOT / "deploy/config/llm/agent-policy.yaml"
    )
    assert policy.authorize("get_request", {"oa_ai_user"}).mode == "read-only"
    assert policy.authorize("create_draft", {"oa_ai_user"}).requires_human_approval
    with pytest.raises(PermissionError):
        policy.authorize("create_draft", {"oa_employee"})
    with pytest.raises(PermissionError):
        policy.authorize("shell", {"oa_platform_admin"})


def test_idempotency_denial_and_replay_conflict(tmp_path: Path) -> None:
    store = Store(tmp_path / "control.sqlite3")
    body = {
        "idempotency_key": "key-1",
        "actor": {"sub": "alice", "tenant": "acme"},
        "tool_name": "create_draft",
        "arguments": {"request_type": "leave"},
        "arguments_digest": "sha256:" + "0" * 64,
    }
    row = store.create("p1", body, {"mutation": True}, "pending_approval")
    replay = store.create("p2", body, {"mutation": True}, "pending_approval")
    assert replay["id"] == row["id"]
    assert store.decision("p1", "denied", "reviewer")
    assert store.get("p1")["status"] == "denied"  # type: ignore[index]
    changed = body | {"arguments_digest": "sha256:" + "1" * 64}
    with pytest.raises(ValueError, match="OA_IDEMPOTENCY_CONFLICT"):
        store.create("p3", changed, {"mutation": True}, "pending_approval")


def test_tool_target_blocks_path_traversal_and_link_local() -> None:
    with pytest.raises(ValueError):
        validate_target("http://integration:8080", "/internal/../admin")
    with pytest.raises(ValueError):
        validate_target("http://169.254.169.254", "/metadata")
    assert validate_target("http://integration:8080", "/internal/v1/tools/get-request") == (
        "http://integration:8080/internal/v1/tools/get-request"
    )
