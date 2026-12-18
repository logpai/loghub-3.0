from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ConversationRequest(BaseModel):
    application_id: str


class GenerateRequest(BaseModel):
    application_id: str
    conversation_id: str
    task_class: Literal[
        "contract_summary",
        "expense_explanation",
        "leave_policy_qa",
        "approval_comment_draft",
        "document_summary",
        "research_report",
    ]
    prompt_template_id: str
    prompt_revision: str
    user_content: str = Field(min_length=1, max_length=32768)
    allowed_knowledge_scope: list[str] = Field(default_factory=list)
    allowed_tool_scopes: list[str] = Field(default_factory=list)
    output_class: Literal["informational", "draft", "recommendation", "proposed_tool_action"]
    timeout_seconds: float | None = Field(default=None, gt=0, le=3600)
    max_output_tokens: int | None = Field(default=None, ge=1, le=32768)
    scenario_id: str | None = None


class ToolProposal(BaseModel):
    tool_name: str
    arguments: dict[str, object]
    idempotency_key: str


class KnowledgeChunk(BaseModel):
    chunk_id: str
    snapshot_id: str
    document_id: str
    etag: str
    tenant: str
    departments: list[str]
    actor_subs: list[str]
    coordinates: str
    content: str = Field(min_length=1, max_length=100_000)


class KnowledgeDelete(BaseModel):
    document_id: str
    etag: str


class ComparisonRequest(BaseModel):
    application_ids: list[str] = Field(min_length=3, max_length=13)
    task_class: Literal[
        "contract_summary",
        "expense_explanation",
        "leave_policy_qa",
        "approval_comment_draft",
        "document_summary",
        "research_report",
    ]
    prompt_template_id: str
    prompt_revision: str
    user_content: str = Field(min_length=1, max_length=32768)
    output_class: Literal["informational", "draft", "recommendation"]
    scenario_id: str | None = None
