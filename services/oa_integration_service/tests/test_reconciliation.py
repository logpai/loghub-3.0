import asyncio
from io import BytesIO
from typing import Any, cast

from fastapi import HTTPException, UploadFile

from oa_integration_service.api.files import upload_attachment
from oa_integration_service.domain.files import Principal
from oa_integration_service.nextcloud.client import (
    NextcloudDependencyError,
    NextcloudMissingError,
    RemoteFile,
)
from oa_integration_service.reconciliation.service import Reconciler


class FakeFrappe:
    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []

    async def export_attachments(self, **_: Any) -> dict[str, Any]:
        return {
            "items": [
                {
                    "attachment_id": "synced",
                    "path": "/OA/acme/contract/2026/one/a.pdf",
                    "sync_status": "SYNCED",
                    "nextcloud_file_id": "10",
                    "etag": "same",
                    "size_bytes": 5,
                    "viewer_subs": ["viewer-1"],
                },
                {
                    "attachment_id": "missing",
                    "path": "/OA/acme/contract/2026/two/b.pdf",
                    "viewer_subs": [],
                },
                {
                    "attachment_id": "unavailable",
                    "path": "/OA/acme/contract/2026/three/c.pdf",
                    "viewer_subs": [],
                },
            ],
            "next_cursor": None,
        }

    async def update_attachment(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.updates.append(payload)
        return payload

    async def export_search_documents(self, **_: Any) -> dict[str, Any]:
        return {
            "items": [{"request_id": "request-1", "aggregate_version": 2}],
            "next_cursor": None,
        }


class FakeNextcloud:
    def __init__(self) -> None:
        self.settings = type("Settings", (), {"TENANT_ID": "acme"})()
        self.moves: list[tuple[str, str]] = []

    async def stat(self, path: str) -> RemoteFile:
        if path.endswith("b.pdf"):
            raise NextcloudMissingError("missing")
        if path.endswith("c.pdf"):
            raise NextcloudDependencyError("unavailable")
        return RemoteFile(file_id="10", etag="same", size_bytes=5)

    async def share_directory(self, *_: Any) -> bool:
        return True

    async def list_files(self, _: str) -> list[str]:
        return [
            "/OA/acme/contract/2026/one/a.pdf",
            "/OA/acme/contract/2026/orphan/lost.pdf",
        ]

    async def move(self, source: str, destination: str) -> None:
        self.moves.append((source, destination))


class FakeSearch:
    def __init__(self) -> None:
        self.indexed: list[str] = []

    async def get_versions(self, _: list[str]) -> dict[str, int]:
        return {"request-1": 1}

    async def index_document(self, document: dict[str, Any]) -> str:
        self.indexed.append(str(document["request_id"]))
        return "indexed"


def test_reconciliation_repairs_drift_but_does_not_mark_outage_as_missing() -> None:
    frappe = FakeFrappe()
    nextcloud = FakeNextcloud()
    search = FakeSearch()
    reconciler = Reconciler(cast(Any, frappe), cast(Any, nextcloud), cast(Any, search))

    report = asyncio.run(reconciler.run())

    assert report["status"] == "degraded"
    assert report["missing"] == 1
    assert report["orphaned"] == 1
    assert report["share_repairs"] == 1
    assert report["index_mismatches"] == 1
    assert {update["attachment_id"] for update in frappe.updates} == {"missing"}
    assert frappe.updates[0]["sync_status"] == "MISSING"
    assert nextcloud.moves[0][0].endswith("lost.pdf")
    assert search.indexed == ["request-1"]


class UploadFrappe:
    def __init__(self) -> None:
        self.keys: list[str] = []
        self.updates: list[dict[str, Any]] = []

    async def resolve_acl(self, *_: Any) -> dict[str, bool]:
        return {"can_write": True}

    async def reserve_attachment(self, _: dict[str, Any], key: str) -> dict[str, str]:
        self.keys.append(key)
        return {
            "attachment_id": "att-retry",
            "path": "/OA/acme/contract/2026/request/retry.pdf",
        }

    async def update_attachment(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.updates.append(payload)
        return {
            "attachment_id": payload["attachment_id"],
            "etag": payload.get("etag"),
            "status": payload["sync_status"],
        }


class UploadNextcloud:
    def __init__(self) -> None:
        self.attempts = 0

    async def ensure_directory(self, _: str) -> None:
        return None

    async def upload(self, _: str, content: Any) -> RemoteFile:
        async for _ in content:
            pass
        self.attempts += 1
        if self.attempts == 1:
            raise NextcloudDependencyError("outage")
        return RemoteFile(file_id="44", etag="retry-etag", size_bytes=9)

    async def share_directory(self, *_: Any) -> bool:
        return True


def _upload() -> UploadFile:
    return UploadFile(
        file=BytesIO(b"%PDF-ok!"),
        filename="retry.pdf",
        size=9,
        headers=cast(Any, {"content-type": "application/pdf"}),
    )


def test_same_idempotency_key_recovers_after_nextcloud_outage() -> None:
    frappe = UploadFrappe()
    nextcloud = UploadNextcloud()
    request = type(
        "Request",
        (),
        {
            "app": type(
                "App",
                (),
                {
                    "state": type(
                        "State",
                        (),
                        {
                            "settings": type(
                                "Settings",
                                (),
                                {
                                    "UPLOAD_MAX_BYTES": 100,
                                    "FILES_PUBLIC_URL": "https://files.example.test",
                                },
                            )(),
                            "frappe": frappe,
                            "nextcloud": nextcloud,
                        },
                    )()
                },
            )()
        },
    )()
    principal = Principal(
        sub="user-1",
        username="user",
        email="user@example.test",
        groups=(),
        department_ids=("dep-1",),
        roles=frozenset(),
    )

    try:
        asyncio.run(
            upload_attachment(
                "contract",
                "request-1",
                cast(Any, request),
                principal,
                "same-idempotency-key",
                _upload(),
                "INTERNAL",
            )
        )
    except HTTPException as exc:
        assert exc.status_code == 503
    else:
        raise AssertionError("first upload must report the dependency outage")

    result = asyncio.run(
        upload_attachment(
            "contract",
            "request-1",
            cast(Any, request),
            principal,
            "same-idempotency-key",
            _upload(),
            "INTERNAL",
        )
    )

    assert frappe.keys == ["same-idempotency-key", "same-idempotency-key"]
    assert [update["sync_status"] for update in frappe.updates] == ["ERROR", "SYNCED"]
    assert result["attachment_id"] == "att-retry"
    assert result["status"] == "SYNCED"
