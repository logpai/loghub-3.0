from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import json
from pathlib import PurePosixPath
import resource
import statistics
import time
from typing import AsyncIterator, Any
import uuid

import httpx

from oa_integration_service.config import Settings
from oa_integration_service.domain.files import Principal
from oa_integration_service.nextcloud.client import NextcloudClient
from oa_integration_service.search.client import SearchClient
from oa_integration_service.search.policy import search_body


MIB = 1024 * 1024
OA_RECORD_COUNT = 100_000
AUDIT_EVENT_COUNT = 1_000_000


def _p95(values: list[float]) -> float:
    return sorted(values)[max(0, int(len(values) * 0.95) - 1)]


async def _fifty_mib() -> AsyncIterator[bytes]:
    chunk = b"P" * MIB
    for _ in range(50):
        yield chunk


async def run_performance_smoke(
    settings: Settings,
    http: httpx.AsyncClient,
    nextcloud: NextcloudClient,
    search: SearchClient,
) -> dict[str, Any]:
    http_latencies: list[float] = []

    async def live_request() -> None:
        started = time.monotonic()
        response = await http.get("http://127.0.0.1:8080/health/live", timeout=3)
        response.raise_for_status()
        http_latencies.append(time.monotonic() - started)

    for _ in range(5):
        await asyncio.gather(*(live_request() for _ in range(10)))

    principal = Principal(
        sub="phase1-alice-stable-sub",
        username="alice.phase6",
        email="alice.phase6@example.test",
        groups=("/org/acme/legal",),
        department_ids=("LEGAL",),
        roles=frozenset({"oa_employee"}),
    )
    search_latencies: list[float] = []
    for _ in range(20):
        started = time.monotonic()
        await search.search(
            principal=principal,
            query="Phase",
            request_type=None,
            department=None,
            page=1,
            page_size=20,
        )
        search_latencies.append(time.monotonic() - started)

    path = f"/OA/{settings.TENANT_ID}/_performance/{uuid.uuid4()}/stream-50m.dat"
    directory = str(PurePosixPath(path).parent)
    rss_before_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    started = time.monotonic()
    await nextcloud.ensure_directory(directory)
    remote = await nextcloud.upload(path, _fifty_mib())
    upload_seconds = time.monotonic() - started
    rss_after_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    await nextcloud.delete(path)
    if remote.size_bytes != 50 * MIB:
        raise RuntimeError("50 MiB streaming upload size mismatch")
    search_p95_ms = round(_p95(search_latencies) * 1000, 3)
    rss_growth_mib = round(max(0, rss_after_kib - rss_before_kib) / 1024, 3)

    result: dict[str, Any] = {
        "version_profile_id": settings.VERSION_PROFILE_ID,
        "dataset": {"search_documents": "current-authoritative", "upload_bytes": 50 * MIB},
        "resources": {"profile": "Docker Desktop laboratory", "service_replicas": 1},
        "http": {
            "requests": len(http_latencies),
            "concurrency": 10,
            "p95_ms": round(_p95(http_latencies) * 1000, 3),
            "mean_ms": round(statistics.mean(http_latencies) * 1000, 3),
        },
        "search": {
            "requests": len(search_latencies),
            "page_size": 20,
            "p95_ms": search_p95_ms,
        },
        "upload": {
            "bytes": remote.size_bytes,
            "seconds": round(upload_seconds, 3),
            "throughput_mib_s": round(50 / upload_seconds, 3),
            "rss_growth_mib": rss_growth_mib,
        },
    }
    if search_p95_ms >= 1000:
        raise RuntimeError("search p95 exceeded one second")
    if rss_growth_mib >= 25:
        raise RuntimeError("streaming upload retained too much memory")
    return result


async def _bulk_documents(
    search: SearchClient,
    *,
    index: str,
    count: int,
    document: Any,
    chunk_size: int = 5_000,
) -> None:
    for offset in range(0, count, chunk_size):
        lines: list[str] = []
        for number in range(offset, min(offset + chunk_size, count)):
            lines.append(json.dumps({"index": {"_index": index, "_id": str(number)}}))
            lines.append(json.dumps(document(number), separators=(",", ":")))
        response = await search.request(
            "POST",
            "/_bulk",
            content="\n".join(lines) + "\n",
            headers={"content-type": "application/x-ndjson"},
            timeout=30,
        )
        if response.status_code != 200 or response.json().get("errors"):
            raise RuntimeError(f"benchmark bulk indexing failed at offset {offset}")


def _cgroup_resources() -> dict[str, str]:
    result: dict[str, str] = {"profile": "Docker Desktop laboratory", "service_replicas": "1"}
    for key, path in {
        "memory_max": "/sys/fs/cgroup/memory.max",
        "cpu_max": "/sys/fs/cgroup/cpu.max",
    }.items():
        try:
            result[key] = __import__("pathlib").Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            result[key] = "unavailable"
    return result


async def run_performance_full(
    settings: Settings,
    http: httpx.AsyncClient,
    nextcloud: NextcloudClient,
    search: SearchClient,
) -> dict[str, Any]:
    """Run the Specification dataset without retaining synthetic benchmark data."""
    run_token = uuid.uuid4().hex[:12]
    oa_index = f"oa-benchmark-records-{run_token}"
    audit_index = f"oa-benchmark-audit-{run_token}"
    now = datetime.now(UTC).isoformat()
    created: list[str] = []
    try:
        for index, properties in (
            (
                oa_index,
                {
                    "request_id": {"type": "keyword"},
                    "request_type": {"type": "keyword"},
                    "title": {"type": "text"},
                    "status": {"type": "keyword"},
                    "requester_sub": {"type": "keyword"},
                    "department_id": {"type": "keyword"},
                    "participant_subs": {"type": "keyword"},
                    "viewer_group_ids": {"type": "keyword"},
                    "viewer_role_ids": {"type": "keyword"},
                    "department_role_ids": {"type": "keyword"},
                    "global_viewer_role_ids": {"type": "keyword"},
                    "aggregate_version": {"type": "long"},
                    "is_deleted": {"type": "boolean"},
                    "created_at": {"type": "date"},
                    "updated_at": {"type": "date"},
                    "classification": {"type": "keyword"},
                    "summary": {"type": "text"},
                    "attachment_names": {"type": "text"},
                },
            ),
            (
                audit_index,
                {
                    "event_id": {"type": "keyword"},
                    "request_id": {"type": "keyword"},
                    "actor_sub_hash": {"type": "keyword"},
                    "operation": {"type": "keyword"},
                    "result": {"type": "keyword"},
                    "timestamp": {"type": "date"},
                },
            ),
        ):
            response = await search.request(
                "PUT",
                f"/{index}",
                json={
                    "settings": {
                        "number_of_shards": 1,
                        "number_of_replicas": 0,
                        "refresh_interval": "-1",
                    },
                    "mappings": {"dynamic": "strict", "properties": properties},
                },
            )
            if response.status_code not in {200, 201}:
                raise RuntimeError(f"cannot create benchmark index {index}: {response.status_code}")
            created.append(index)

        dataset_started = time.monotonic()
        await _bulk_documents(
            search,
            index=oa_index,
            count=OA_RECORD_COUNT,
            document=lambda number: {
                "request_id": f"BENCH-OA-{number:06d}",
                "request_type": ("contract", "expense", "leave")[number % 3],
                "title": f"English benchmark request {number:06d}",
                "status": "APPROVED",
                "requester_sub": "phase1-alice-stable-sub",
                "department_id": "LEGAL" if number % 2 == 0 else "FINANCE",
                "participant_subs": ["phase1-alice-stable-sub"],
                "viewer_group_ids": ["/org/acme/legal"],
                "viewer_role_ids": [],
                "department_role_ids": [],
                "global_viewer_role_ids": [],
                "aggregate_version": 1,
                "is_deleted": False,
                "created_at": now,
                "updated_at": now,
                "classification": "INTERNAL",
                "summary": "Synthetic English OA performance record",
                "attachment_names": [],
            },
        )
        await _bulk_documents(
            search,
            index=audit_index,
            count=AUDIT_EVENT_COUNT,
            document=lambda number: {
                "event_id": f"BENCH-EVT-{number:07d}",
                "request_id": f"BENCH-OA-{number % OA_RECORD_COUNT:06d}",
                "actor_sub_hash": f"synthetic-{number % 100:03d}",
                "operation": "benchmark.audit.recorded",
                "result": "success",
                "timestamp": now,
            },
        )
        for index in created:
            refreshed = await search.request("POST", f"/{index}/_refresh")
            refreshed.raise_for_status()
        dataset_seconds = time.monotonic() - dataset_started
        counts: dict[str, int] = {}
        for index in created:
            response = await search.request("GET", f"/{index}/_count")
            response.raise_for_status()
            counts[index] = int(response.json()["count"])
        if counts[oa_index] != OA_RECORD_COUNT or counts[audit_index] != AUDIT_EVENT_COUNT:
            raise RuntimeError(f"benchmark count mismatch: {counts}")

        authorization = (
            f"token {settings.FRAPPE_API_KEY.get_secret_value()}:"
            f"{settings.FRAPPE_API_SECRET.get_secret_value()}"
        )
        core_latencies: list[float] = []
        core_errors = 0
        for _ in range(100):
            started = time.monotonic()
            response = await http.post(
                f"{str(settings.FRAPPE_BASE_URL).rstrip('/')}/api/method/oa_hub.api.v1.search.export_documents",
                headers={"Authorization": authorization, "Host": "oa.localhost"},
                data={"page_size": "1"},
                timeout=settings.HTTP_TIMEOUT_SECONDS,
            )
            core_latencies.append(time.monotonic() - started)
            core_errors += int(response.status_code >= 400)

        principal = Principal(
            sub="phase1-alice-stable-sub",
            username="alice.benchmark",
            email="alice.benchmark@example.test",
            groups=("/org/acme/legal",),
            department_ids=("LEGAL",),
            roles=frozenset({"oa_employee"}),
        )
        search_latencies: list[float] = []
        body = search_body(
            principal=principal,
            query="English benchmark",
            request_type=None,
            department=None,
            page=1,
            page_size=20,
        )
        for _ in range(100):
            started = time.monotonic()
            response = await search.request("POST", f"/{oa_index}/_search", json=body)
            response.raise_for_status()
            search_latencies.append(time.monotonic() - started)

        index_write_latencies: list[float] = []
        for number in range(20):
            event_id = f"BENCH-VISIBLE-{run_token}-{number}"
            started = time.monotonic()
            response = await search.request(
                "PUT",
                f"/{audit_index}/_doc/{event_id}",
                params={"refresh": "true"},
                json={
                    "event_id": event_id,
                    "request_id": f"BENCH-OA-{number:06d}",
                    "actor_sub_hash": "synthetic-visibility",
                    "operation": "benchmark.event.visible",
                    "result": "success",
                    "timestamp": now,
                },
                timeout=15,
            )
            response.raise_for_status()
            visible = await search.request("GET", f"/{audit_index}/_doc/{event_id}")
            visible.raise_for_status()
            index_write_latencies.append(time.monotonic() - started)

        streaming = await run_performance_smoke(settings, http, nextcloud, search)
        core_p95_ms = round(_p95(core_latencies) * 1000, 3)
        core_error_rate = core_errors / len(core_latencies)
        search_p95_ms = round(_p95(search_latencies) * 1000, 3)
        index_write_p95_ms = round(_p95(index_write_latencies) * 1000, 3)
        result: dict[str, Any] = {
            "version_profile_id": settings.VERSION_PROFILE_ID,
            "dataset": {
                "oa_records": counts[oa_index],
                "audit_events": counts[audit_index],
                "language": "en-US",
                "generation_seconds": round(dataset_seconds, 3),
            },
            "resources": _cgroup_resources(),
            "core_api": {
                "requests": len(core_latencies),
                "p95_ms": core_p95_ms,
                "error_rate": core_error_rate,
            },
            "search": {"requests": len(search_latencies), "page_size": 20, "p95_ms": search_p95_ms},
            "index_write_visible": {
                "requests": len(index_write_latencies),
                "p95_ms": index_write_p95_ms,
            },
            "upload": streaming["upload"],
        }
        failures = []
        if core_p95_ms >= 800 or core_error_rate >= 0.01:
            failures.append("core API target failed")
        if search_p95_ms >= 1000:
            failures.append("search target failed")
        if index_write_p95_ms >= 10_000:
            failures.append("index write visibility target failed")
        if failures:
            raise RuntimeError("; ".join(failures) + ": " + json.dumps(result))
        return result
    finally:
        for index in created:
            try:
                await search.request("DELETE", f"/{index}")
            except Exception:
                pass
