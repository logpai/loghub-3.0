from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import httpx

from llm_gateway_service.config import get_settings
from llm_gateway_service.main import create_app, principal
from llm_gateway_service.provider import ModelProvider
from llm_gateway_service.security import Principal, content_digest, redact, safe_excerpt
from llm_gateway_service.store import Store


ROOT = Path(__file__).resolve().parents[3]


def configure(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    prompt = ROOT / "prompts/registry.yaml"
    values = {
        "OA_ENVIRONMENT": "test",
        "OA_KEYCLOAK_ISSUER": "http://keycloak.test/realms/oa",
        "OA_JWT_AUDIENCE": "oa-apisix-api",
        "OA_LLM_APPLICATION_ALLOWLIST_FILE": str(ROOT / "deploy/config/llm/applications.yaml"),
        "OA_LLM_DEFAULT_APPLICATION": "dify",
        "OA_LLM_ACTIVE_APPLICATION": "dify",
        "OA_MODEL_LOCK_FILE": str(ROOT / "third_party/models.lock.yaml"),
        "OA_COMPONENT_LOCK_FILE": str(ROOT / "third_party/versions.lock.yaml"),
        "OA_PROMPT_REGISTRY_FILE": str(prompt),
        "OA_PROMPT_BUNDLE_DIGEST": "sha256:" + hashlib.sha256(prompt.read_bytes()).hexdigest(),
        "OA_AGENT_POLICY_FILE": str(ROOT / "deploy/config/llm/agent-policy.yaml"),
        "OA_TOOL_CATALOG_FILE": str(ROOT / "deploy/config/llm/tools.yaml"),
        "OA_EGRESS_POLICY_FILE": str(ROOT / "deploy/config/llm/egress-policy.yaml"),
        "OA_REDACTION_POLICY_FILE": str(ROOT / "deploy/config/llm/redaction-policy.yaml"),
        "OA_POLICY_LOCK_FILE": str(ROOT / "deploy/config/llm/policy.lock.yaml"),
        "OA_KNOWLEDGE_SNAPSHOT_ROOT": str(tmp_path / "knowledge"),
        "OA_LLM_PROVIDER": "mock",
        "OA_LLM_API_BASE_URL": "http://model.test/v1",
        "OA_LLM_MODEL": "qwen2.5:0.5b-instruct-q4_K_M",
        "OA_AGENT_CONTROL_URL": "http://agent-control.test",
        "OA_SERVICE_DELEGATION_SECRET": "test-service-secret",
        "OA_VERSION_PROFILE_ID": "vp-test",
        "OA_EVENTS_ENABLED": "false",
        "OA_OTEL_ENABLED": "false",
        "OA_DATABASE_PATH": str(tmp_path / "gateway.sqlite3"),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


def test_normalized_generate_catalog_rag_and_session_isolation(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    configure(monkeypatch, tmp_path)
    actor = [Principal("alice", "acme", frozenset({"oa_ai_user"}), frozenset({"legal"}))]

    async def identity() -> Principal:
        return actor[0]

    app = create_app()
    app.dependency_overrides[principal] = identity
    with TestClient(app) as client:
        catalog = client.get("/v1/applications").json()
        assert len(catalog["items"]) == 13
        assert all(item["version"] for item in catalog["items"])
        conversation = client.post("/v1/conversations", json={"application_id": "dify"})
        assert conversation.status_code == 201
        conversation_id = conversation.json()["conversation_id"]
        indexed = client.post(
            "/internal/v1/knowledge/chunks",
            headers={"X-OA-Service-Secret": "test-service-secret"},
            json={
                "chunk_id": "chunk-1",
                "snapshot_id": "snapshot-1",
                "document_id": "policy-1",
                "etag": "v1",
                "tenant": "acme",
                "departments": ["legal"],
                "actor_subs": [],
                "coordinates": "page=1",
                "content": "Synthetic leave policy permits twelve days of annual leave.",
            },
        )
        assert indexed.status_code == 201
        body = {
            "application_id": "dify",
            "conversation_id": conversation_id,
            "task_class": "leave_policy_qa",
            "prompt_template_id": "oa.leave.policy-qa",
            "prompt_revision": "1.0.0",
            "user_content": "What does the leave policy permit? <script>alert(1)</script>",
            "allowed_knowledge_scope": ["snapshot-1"],
            "output_class": "informational",
        }
        response = client.post("/v1/responses", json=body)
        assert response.status_code == 200
        result = response.json()
        assert result["citations"][0]["document_id"] == "policy-1"
        assert "<script>" not in result["content"]
        assert result["version_evidence"]["application"] == "1.10.1-fix.1"
        evidence = client.get(f"/v1/runs/{result['run_id']}/evidence").json()
        assert "user_content" not in evidence
        assert evidence["request_digest"].startswith("sha256:")

        actor[0] = Principal("mallory", "acme", frozenset({"oa_ai_user"}), frozenset({"sales"}))
        denied = client.post("/v1/responses", json=body)
        assert denied.status_code == 404
        assert client.get(f"/v1/runs/{result['run_id']}/evidence").status_code == 404


def test_acl_and_deletion_propagation(tmp_path: Path) -> None:
    store = Store(tmp_path / "store.sqlite3")
    store.upsert_chunk(
        {
            "chunk_id": "c1",
            "snapshot_id": "s1",
            "document_id": "d1",
            "etag": "e1",
            "tenant": "acme",
            "departments": ["finance"],
            "actor_subs": [],
            "coordinates": "p1",
            "content": "expense policy evidence",
            "content_hash": content_digest("expense policy evidence"),
        }
    )
    assert not store.retrieve("acme", "alice", frozenset({"legal"}), "expense policy", ["s1"])
    assert not store.retrieve("acme", "bob", frozenset({"finance"}), "expense policy", ["s2"])
    assert store.retrieve("acme", "bob", frozenset({"finance"}), "expense policy", ["s1"])
    assert store.delete_document("d1", "e1") == 1
    assert not store.retrieve("acme", "bob", frozenset({"finance"}), "expense policy", ["s1"])


def test_redaction_and_render_encoding() -> None:
    assert "top-secret" not in redact("api_key=top-secret")
    assert safe_excerpt("<img src=x onerror=alert(1)>").startswith("&lt;img")


def test_all_thirteen_adapters_share_normalized_contract(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    configure(monkeypatch, tmp_path)

    async def identity() -> Principal:
        return Principal("builder", "acme", frozenset({"oa_ai_builder"}), frozenset({"lab"}))

    cases = {
        "dify": ("contract_summary", "oa.contract.summary", "informational"),
        "langflow": ("expense_explanation", "oa.expense.explanation", "recommendation"),
        "open-webui": ("contract_summary", "oa.contract.summary", "informational"),
        "anythingllm": ("contract_summary", "oa.contract.summary", "informational"),
        "librechat": ("contract_summary", "oa.contract.summary", "informational"),
        "ragflow": ("contract_summary", "oa.contract.summary", "informational"),
        "onyx": ("contract_summary", "oa.contract.summary", "informational"),
        "lobehub": ("contract_summary", "oa.contract.summary", "informational"),
        "langgraph": ("expense_explanation", "oa.expense.explanation", "recommendation"),
        "praisonai": ("research_report", "oa.research.report", "draft"),
        "langroid": ("research_report", "oa.research.report", "draft"),
        "n8n": ("approval_comment_draft", "oa.approval.comment-draft", "draft"),
        "autogen-studio": ("research_report", "oa.research.report", "draft"),
    }
    app = create_app()
    app.dependency_overrides[principal] = identity
    with TestClient(app) as client:
        for application_id, (task_class, prompt_id, output_class) in cases.items():
            conversation = client.post(
                "/v1/conversations", json={"application_id": application_id}
            ).json()["conversation_id"]
            response = client.post(
                "/v1/responses",
                json={
                    "application_id": application_id,
                    "conversation_id": conversation,
                    "task_class": task_class,
                    "prompt_template_id": prompt_id,
                    "prompt_revision": "1.0.0",
                    "user_content": "Perform the synthetic OA laboratory task in English.",
                    "output_class": output_class,
                },
            )
            assert response.status_code == 200, (application_id, response.text)
            result = response.json()
            assert result["version_evidence"]["application"]
            assert result["notice"].startswith("AI-generated")


def test_three_application_comparison_has_independent_runs(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    configure(monkeypatch, tmp_path)

    async def identity() -> Principal:
        return Principal("reviewer", "acme", frozenset({"oa_ai_reviewer"}), frozenset())

    app = create_app()
    app.dependency_overrides[principal] = identity
    with TestClient(app) as client:
        response = client.post(
            "/v1/comparisons",
            json={
                "application_ids": ["dify", "open-webui", "anythingllm"],
                "task_class": "contract_summary",
                "prompt_template_id": "oa.contract.summary",
                "prompt_revision": "1.0.0",
                "user_content": "Compare this synthetic contract task.",
                "output_class": "informational",
            },
        )
        assert response.status_code == 200
        result = response.json()
        assert len({item["run_id"] for item in result["results"]}) == 3
        assert result["evaluator_metadata"]["probabilistic_judge_used"] is False


def test_cancellation_stops_the_active_model_task(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    configure(monkeypatch, tmp_path)

    async def identity() -> Principal:
        return Principal("alice", "acme", frozenset({"oa_ai_user"}), frozenset())

    started = threading.Event()

    class SlowProvider:
        async def generate(self, messages, max_tokens):  # type: ignore[no-untyped-def]
            started.set()
            await asyncio.sleep(30)

    app = create_app()
    app.dependency_overrides[principal] = identity
    with TestClient(app) as client:
        app.state.provider = SlowProvider()
        conversation = client.post(
            "/v1/conversations", json={"application_id": "dify"}
        ).json()["conversation_id"]
        response_holder = []

        def generate() -> None:
            response_holder.append(
                client.post(
                    "/v1/responses",
                    json={
                        "application_id": "dify",
                        "conversation_id": conversation,
                        "task_class": "contract_summary",
                        "prompt_template_id": "oa.contract.summary",
                        "prompt_revision": "1.0.0",
                        "user_content": "Synthetic cancellation test.",
                        "output_class": "informational",
                    },
                )
            )

        worker = threading.Thread(target=generate)
        worker.start()
        assert started.wait(3)
        row = app.state.store.connection.execute(
            "SELECT id FROM runs WHERE actor_sub=? AND status='running'", ("alice",)
        ).fetchone()
        assert row
        cancelled = client.post(f"/v1/runs/{row['id']}/cancel")
        assert cancelled.json()["status"] == "cancelled"
        worker.join(3)
        assert not worker.is_alive()
        assert response_holder[0].status_code == 409


def test_external_provider_readiness_rejects_authentication_failure() -> None:
    async def check() -> None:
        transport = httpx.MockTransport(lambda request: httpx.Response(401))
        async with httpx.AsyncClient(transport=transport) as client:
            provider = ModelProvider(
                "openai-compatible", "https://provider.test/v1", "bad-key", "model", 10, client
            )
            assert await provider.health() is False

    asyncio.run(check())
