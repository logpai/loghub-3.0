from __future__ import annotations

from typing import Any

import httpx

from oa_integration_service.config import Settings
from oa_integration_service.observability.context import outbound_headers
from oa_integration_service.resilience import CircuitBreaker, CircuitOpenError, resilient_call


class FrappeDependencyError(RuntimeError):
    pass


class FrappeClient:
    def __init__(self, settings: Settings, client: httpx.AsyncClient) -> None:
        self.settings = settings
        self.client = client
        self.breaker = CircuitBreaker(
            "frappe", settings.CIRCUIT_FAILURE_THRESHOLD, settings.CIRCUIT_RECOVERY_SECONDS
        )

    async def call(self, method: str, data: dict[str, Any]) -> dict[str, Any]:
        url = f"{str(self.settings.FRAPPE_BASE_URL).rstrip('/')}/api/method/{method}"
        try:
            response = await resilient_call(
                "frappe",
                lambda: self.client.post(
                    url,
                    data=data,
                    headers={
                        **outbound_headers(),
                        "Authorization": (
                            f"token {self.settings.FRAPPE_API_KEY.get_secret_value()}:"
                            f"{self.settings.FRAPPE_API_SECRET.get_secret_value()}"
                        ),
                        "Host": "oa.localhost",
                    },
                    timeout=self.settings.HTTP_TIMEOUT_SECONDS,
                ),
                breaker=self.breaker,
                attempts=self.settings.DEPENDENCY_MAX_ATTEMPTS,
                retry_base_seconds=self.settings.DEPENDENCY_RETRY_BASE_SECONDS,
            )
        except (httpx.HTTPError, CircuitOpenError) as exc:
            raise FrappeDependencyError("OA_DEPENDENCY_UNAVAILABLE: Frappe request failed") from exc
        if response.status_code >= 500:
            raise FrappeDependencyError("OA_DEPENDENCY_UNAVAILABLE: Frappe request failed")
        if response.status_code >= 400:
            raise PermissionError("OA_PERMISSION_DENIED: Frappe rejected the operation")
        body = response.json()
        if not isinstance(body.get("message"), dict):
            raise FrappeDependencyError("OA_DEPENDENCY_UNAVAILABLE: invalid Frappe response")
        return dict(body["message"])

    async def resolve_acl(self, doctype: str, name: str, actor_sub: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.permissions.resolve",
            {"parent_doctype": doctype, "parent_name": name, "actor_sub": actor_sub},
        )

    async def reserve_attachment(self, payload: dict[str, Any], key: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.attachments.register",
            {**payload, "idempotency_key_value": key},
        )

    async def update_attachment(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self.call("oa_hub.api.v1.attachments.update_sync", payload)

    async def attachment_metadata(self, attachment_id: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.attachments.get_metadata", {"attachment_id": attachment_id}
        )

    async def export_attachments(
        self, *, cursor: str | None = None, page_size: int = 100
    ) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.attachments.export_for_reconciliation",
            {"cursor": cursor or "", "page_size": page_size},
        )

    async def claim_outbox(self, limit: int = 50) -> list[dict[str, Any]]:
        response = await self.call("oa_hub.api.v1.outbox.claim_batch", {"limit": limit})
        return [dict(item) for item in response.get("items", [])]

    async def complete_outbox(self, event_id: str, success: bool, error: str = "") -> None:
        await self.call(
            "oa_hub.api.v1.outbox.complete",
            {"event_id": event_id, "success": int(success), "error": error[:500]},
        )

    async def deliver_notification(self, event_id: str, payload_json: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.notifications.deliver",
            {"event_id": event_id, "payload_json": payload_json},
        )

    async def resend_notification(self, event_id: str, idempotency_key: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.notifications.resend",
            {"event_id": event_id, "idempotency_key_value": idempotency_key},
        )

    async def search_document(self, doctype: str, name: str) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.search.get_document",
            {"parent_doctype": doctype, "parent_name": name},
        )

    async def export_search_documents(
        self,
        *,
        request_type: str | None = None,
        from_date: str | None = None,
        cursor: str | None = None,
        page_size: int = 100,
    ) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.search.export_documents",
            {
                "request_type": request_type or "",
                "from_date": from_date or "",
                "cursor": cursor or "",
                "page_size": page_size,
            },
        )

    async def search_event_processed(self, event_id: str) -> bool:
        result = await self.call("oa_hub.api.v1.search.event_status", {"event_id": event_id})
        return bool(result.get("processed"))

    async def complete_search_event(
        self, event_id: str, aggregate_version: int, result: str
    ) -> None:
        await self.call(
            "oa_hub.api.v1.search.complete_event",
            {
                "event_id": event_id,
                "aggregate_version": aggregate_version,
                "result": result,
            },
        )

    async def ready(self) -> bool:
        try:
            response = await self.client.get(
                f"{str(self.settings.FRAPPE_BASE_URL).rstrip('/')}/api/method/ping",
                headers={"Host": "oa.localhost"},
                timeout=self.settings.HTTP_TIMEOUT_SECONDS,
            )
            return response.status_code == 200
        except httpx.HTTPError:
            return False

    async def agent_tool(
        self, tool_name: str, actor_sub: str, arguments: dict[str, Any], idempotency_key: str
    ) -> dict[str, Any]:
        return await self.call(
            "oa_hub.api.v1.agent_tools.invoke",
            {
                "tool_name": tool_name,
                "actor_sub": actor_sub,
                "arguments": arguments,
                "idempotency_key_value": idempotency_key,
            },
        )
