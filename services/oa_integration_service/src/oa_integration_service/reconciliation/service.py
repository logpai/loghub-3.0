from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import logging
from pathlib import PurePosixPath
from typing import Any
import uuid

from prometheus_client import Counter, Gauge

from oa_integration_service.frappe.client import FrappeClient, FrappeDependencyError
from oa_integration_service.nextcloud.client import (
    NextcloudClient,
    NextcloudDependencyError,
    NextcloudMissingError,
)
from oa_integration_service.search.client import SearchClient, SearchDependencyError


RECONCILIATION_RUNS = Counter("oa_reconciliation_runs_total", "Reconciliation runs", ["status"])
RECONCILIATION_DISCREPANCIES = Counter(
    "oa_reconciliation_discrepancies_total", "Reconciliation discrepancies", ["kind"]
)
RECONCILIATION_ERRORS = Gauge(
    "oa_reconciliation_last_errors", "Errors in the last reconciliation run"
)


def _timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass(slots=True)
class ReconciliationReport:
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: str = field(default_factory=_timestamp)
    completed_at: str = ""
    status: str = "verified"
    scanned: int = 0
    repaired: int = 0
    missing: int = 0
    orphaned: int = 0
    share_repairs: int = 0
    index_mismatches: int = 0
    errors: int = 0
    discrepancies: list[dict[str, str]] = field(default_factory=list)

    def add(self, kind: str, resource_id: str, action: str) -> None:
        self.discrepancies.append({"kind": kind, "resource_id": resource_id, "action": action})
        RECONCILIATION_DISCREPANCIES.labels(kind=kind).inc()

    def finish(self) -> dict[str, Any]:
        self.completed_at = _timestamp()
        self.status = "degraded" if self.errors else "repaired" if self.repaired else "verified"
        RECONCILIATION_RUNS.labels(status=self.status).inc()
        RECONCILIATION_ERRORS.set(self.errors)
        return asdict(self)


class Reconciler:
    def __init__(
        self, frappe: FrappeClient, nextcloud: NextcloudClient, search: SearchClient
    ) -> None:
        self.frappe = frappe
        self.nextcloud = nextcloud
        self.search = search

    async def _attachments(self, maximum: int | None) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        cursor: str | None = None
        while maximum is None or len(records) < maximum:
            page_size = min(500, maximum - len(records)) if maximum else 500
            response = await self.frappe.export_attachments(cursor=cursor, page_size=page_size)
            records.extend(dict(item) for item in response.get("items", []))
            if not response.get("next_cursor"):
                break
            cursor = str(response["next_cursor"])
        return records[:maximum] if maximum else records

    async def reconcile_attachments(
        self, report: ReconciliationReport, *, maximum: int | None = None
    ) -> None:
        records = await self._attachments(maximum)
        canonical_paths = {str(record["path"]) for record in records}
        report.scanned += len(records)
        for record in records:
            attachment_id = str(record["attachment_id"])
            path = str(record["path"])
            try:
                remote = await self.nextcloud.stat(path)
            except NextcloudMissingError:
                await self.frappe.update_attachment(
                    {
                        "attachment_id": attachment_id,
                        "sync_status": "MISSING",
                        "sync_error": "MISSING",
                    }
                )
                report.missing += 1
                report.repaired += 1
                report.add("missing", attachment_id, "marked_missing")
                continue
            except NextcloudDependencyError:
                report.errors += 1
                report.add("dependency", attachment_id, "left_unchanged")
                continue

            metadata_drift = any(
                (
                    str(record.get("sync_status") or "") != "SYNCED",
                    str(record.get("nextcloud_file_id") or "") != remote.file_id,
                    str(record.get("etag") or "") != remote.etag,
                    int(record.get("size_bytes") or 0) != remote.size_bytes,
                )
            )
            if metadata_drift:
                await self.frappe.update_attachment(
                    {
                        "attachment_id": attachment_id,
                        "sync_status": "SYNCED",
                        "nextcloud_file_id": remote.file_id,
                        "etag": remote.etag,
                        "size_bytes": remote.size_bytes,
                    }
                )
                report.repaired += 1
                report.add("metadata", attachment_id, "metadata_synchronized")

            directory = str(PurePosixPath(path).parent)
            for viewer_sub in record.get("viewer_subs", []):
                try:
                    if await self.nextcloud.share_directory(directory, str(viewer_sub)):
                        report.share_repairs += 1
                        report.repaired += 1
                        report.add("share", attachment_id, "share_created")
                except NextcloudDependencyError:
                    report.errors += 1
                    report.add("dependency", attachment_id, "share_left_unchanged")

        if maximum is not None:
            return
        root = f"/OA/{self.nextcloud.settings.TENANT_ID}"
        for orphan in await self.nextcloud.list_files(root):
            if orphan in canonical_paths or "/_orphaned/" in orphan:
                continue
            destination = f"/_orphaned/{datetime.now(UTC).date().isoformat()}{orphan}"
            await self.nextcloud.move(orphan, destination)
            report.orphaned += 1
            report.repaired += 1
            report.add("orphan", orphan, "moved_to_orphan_quarantine")

    async def reconcile_search(
        self, report: ReconciliationReport, *, maximum: int | None = None
    ) -> None:
        documents: list[dict[str, Any]] = []
        cursor: str | None = None
        while maximum is None or len(documents) < maximum:
            response = await self.frappe.export_search_documents(
                cursor=cursor,
                page_size=min(500, maximum - len(documents)) if maximum else 500,
            )
            documents.extend(dict(item) for item in response.get("items", []))
            if not response.get("next_cursor"):
                break
            cursor = str(response["next_cursor"])
        documents = documents[:maximum] if maximum else documents
        versions = await self.search.get_versions(
            [str(document["request_id"]) for document in documents]
        )
        for document in documents:
            request_id = str(document["request_id"])
            if versions.get(request_id) == int(document["aggregate_version"]):
                continue
            report.index_mismatches += 1
            report.add("index", request_id, "document_reindexed")
            await self.search.index_document(document)
            report.repaired += 1

    async def run(self, *, maximum: int | None = None) -> dict[str, Any]:
        report = ReconciliationReport()
        try:
            await self.reconcile_attachments(report, maximum=maximum)
            await self.reconcile_search(report, maximum=maximum)
        except (FrappeDependencyError, NextcloudDependencyError, SearchDependencyError):
            report.errors += 1
            report.add("dependency", "reconciliation", "run_incomplete")
        return report.finish()


class ReconciliationScheduler:
    def __init__(self, reconciler: Reconciler, interval_seconds: int) -> None:
        self.reconciler = reconciler
        self.interval_seconds = interval_seconds
        self.task: asyncio.Task[None] | None = None
        self.stop_event = asyncio.Event()

    def start(self) -> None:
        self.task = asyncio.create_task(self._run(), name="oa-reconciliation-scheduler")

    async def stop(self) -> None:
        self.stop_event.set()
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task

    async def _run(self) -> None:
        while not self.stop_event.is_set():
            await asyncio.sleep(self.interval_seconds)
            try:
                result = await self.reconciler.run()
                logging.getLogger(__name__).info(
                    "Scheduled reconciliation completed",
                    extra={"operation": "reconcile", "result": str(result["status"])},
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logging.getLogger(__name__).exception("Scheduled reconciliation failed")
