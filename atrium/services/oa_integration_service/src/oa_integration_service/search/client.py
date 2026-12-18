from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from prometheus_client import Counter, Histogram

from oa_integration_service.config import Settings
from oa_integration_service.domain.files import Principal
from oa_integration_service.observability.context import outbound_headers
from oa_integration_service.resilience import CircuitBreaker, CircuitOpenError, resilient_call
from oa_integration_service.search.policy import escaped_highlights, search_body


INDEXED = Counter("oa_search_indexed_total", "Indexed search documents", ["result"])
STALE = Counter("oa_search_stale_events_total", "Discarded lower aggregate versions")
SEARCH_DURATION = Histogram("oa_search_query_duration_seconds", "OpenSearch query duration")
ACL_DENIALS = Counter("oa_search_acl_empty_total", "Searches returning no ACL-visible result")


class SearchDependencyError(RuntimeError):
    pass


class SearchClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = httpx.AsyncClient(
            base_url=str(settings.OPENSEARCH_URL).rstrip("/"),
            verify=str(settings.OPENSEARCH_CA_FILE),
            auth=(settings.OPENSEARCH_USER, settings.OPENSEARCH_PASSWORD.get_secret_value()),
            timeout=httpx.Timeout(settings.OPENSEARCH_TIMEOUT_SECONDS, connect=3.0),
        )
        self.mapping = json.loads(Path(settings.SEARCH_MAPPING_FILE).read_text(encoding="utf-8"))
        self.schema_ready = False
        self.breaker = CircuitBreaker(
            "opensearch",
            settings.CIRCUIT_FAILURE_THRESHOLD,
            settings.CIRCUIT_RECOVERY_SECONDS,
        )

    async def close(self) -> None:
        await self.client.aclose()

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            headers = {**outbound_headers(), **kwargs.pop("headers", {})}
            response = await resilient_call(
                "opensearch",
                lambda: self.client.request(method, path, headers=headers, **kwargs),
                breaker=self.breaker,
                attempts=self.settings.DEPENDENCY_MAX_ATTEMPTS,
                retry_base_seconds=self.settings.DEPENDENCY_RETRY_BASE_SECONDS,
            )
        except (httpx.HTTPError, CircuitOpenError) as exc:
            self.schema_ready = False
            raise SearchDependencyError(
                "OA_DEPENDENCY_UNAVAILABLE: OpenSearch request failed"
            ) from exc
        return response

    async def ensure_schema(self) -> None:
        template = await self.request("PUT", "/_index_template/oa-requests-v1", json=self.mapping)
        if template.status_code >= 300:
            raise SearchDependencyError(f"OpenSearch template failed: {template.status_code}")
        alias = await self.request("HEAD", "/oa-requests")
        if alias.status_code == 404:
            created = await self.request(
                "PUT",
                "/oa-requests-v1-000001",
                json={"aliases": {"oa-requests": {"is_write_index": True}}},
            )
            if created.status_code not in {200, 201}:
                raise SearchDependencyError(
                    f"OpenSearch index creation failed: {created.status_code}"
                )
        elif alias.status_code >= 300:
            raise SearchDependencyError(f"OpenSearch alias check failed: {alias.status_code}")
        self.schema_ready = True

    async def ready(self) -> bool:
        try:
            response = await self.request("GET", "/_cluster/health")
            if response.status_code != 200 or response.json().get("status") == "red":
                return False
            if not self.schema_ready:
                await self.ensure_schema()
            return True
        except (SearchDependencyError, ValueError):
            return False

    async def index_document(self, document: dict[str, Any], *, index: str = "oa-requests") -> str:
        if not self.schema_ready:
            await self.ensure_schema()
        version = int(document["aggregate_version"])
        request_id = str(document["request_id"])
        response = await self.request(
            "PUT",
            f"/{index}/_doc/{request_id}",
            params={"version": version, "version_type": "external_gte", "refresh": "wait_for"},
            json=document,
        )
        if response.status_code == 409:
            STALE.inc()
            INDEXED.labels(result="stale").inc()
            return "stale"
        if response.status_code not in {200, 201}:
            raise SearchDependencyError(f"OpenSearch indexing failed: {response.status_code}")
        INDEXED.labels(result="indexed").inc()
        return "indexed"

    async def create_rebuild_index(self) -> str:
        if not self.schema_ready:
            await self.ensure_schema()
        name = f"oa-requests-v1-{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}"
        response = await self.request("PUT", f"/{name}")
        if response.status_code not in {200, 201}:
            raise SearchDependencyError(f"OpenSearch rebuild index failed: {response.status_code}")
        return name

    async def activate_rebuild_index(self, name: str) -> None:
        current = await self.request("GET", "/oa-requests/_alias")
        if current.status_code not in {200, 404}:
            raise SearchDependencyError(f"OpenSearch alias read failed: {current.status_code}")
        removals = [
            {"remove": {"index": index_name, "alias": "oa-requests"}}
            for index_name in (current.json().keys() if current.status_code == 200 else [])
        ]
        response = await self.request(
            "POST",
            "/_aliases",
            json={
                "actions": [
                    *removals,
                    {"add": {"index": name, "alias": "oa-requests", "is_write_index": True}},
                ]
            },
        )
        if response.status_code != 200:
            raise SearchDependencyError(f"OpenSearch alias switch failed: {response.status_code}")

    async def get_versions(self, request_ids: list[str]) -> dict[str, int]:
        if not request_ids:
            return {}
        response = await self.request("POST", "/oa-requests/_mget", json={"ids": request_ids})
        if response.status_code != 200:
            raise SearchDependencyError(f"OpenSearch verification failed: {response.status_code}")
        return {
            str(item["_id"]): int(item.get("_source", {}).get("aggregate_version", -1))
            for item in response.json().get("docs", [])
            if item.get("found")
        }

    @SEARCH_DURATION.time()
    async def search(
        self,
        *,
        principal: Principal,
        query: str,
        request_type: str | None,
        department: str | None,
        page: int,
        page_size: int,
    ) -> dict[str, Any]:
        if not self.schema_ready:
            await self.ensure_schema()
        response = await self.request(
            "POST",
            "/oa-requests/_search",
            json=search_body(
                principal=principal,
                query=query,
                request_type=request_type,
                department=department,
                page=page,
                page_size=page_size,
            ),
        )
        if response.status_code != 200:
            raise SearchDependencyError(f"OpenSearch search failed: {response.status_code}")
        raw = response.json()
        hits = raw.get("hits", {})
        total_value = hits.get("total", {}).get("value", 0)
        items = []
        for hit in hits.get("hits", []):
            source = dict(hit.get("_source", {}))
            items.append(
                {
                    key: source[key]
                    for key in (
                        "request_id",
                        "request_type",
                        "title",
                        "status",
                        "department_id",
                        "classification",
                        "updated_at",
                        "aggregate_version",
                    )
                }
                | {"highlights": escaped_highlights(hit.get("highlight"))}
            )
        if not items:
            ACL_DENIALS.inc()
        return {
            "items": items,
            "total": int(total_value),
            "page": page,
            "page_size": page_size,
            "aggregations": raw.get("aggregations", {}),
        }
