from __future__ import annotations

from dataclasses import dataclass
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote, urlparse
import xml.etree.ElementTree as ET

import httpx

from oa_integration_service.config import Settings
from oa_integration_service.observability.context import outbound_headers
from oa_integration_service.resilience import CircuitBreaker, CircuitOpenError, resilient_call


class NextcloudDependencyError(RuntimeError):
    pass


class NextcloudMissingError(NextcloudDependencyError):
    pass


@dataclass(frozen=True, slots=True)
class RemoteFile:
    file_id: str
    etag: str
    size_bytes: int


class NextcloudClient:
    def __init__(self, settings: Settings, client: httpx.AsyncClient) -> None:
        self.settings = settings
        self.client = client
        self.auth = (
            settings.NEXTCLOUD_USER,
            settings.NEXTCLOUD_PASSWORD.get_secret_value(),
        )
        self.breaker = CircuitBreaker(
            "nextcloud",
            settings.CIRCUIT_FAILURE_THRESHOLD,
            settings.CIRCUIT_RECOVERY_SECONDS,
        )

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            return await resilient_call(
                "nextcloud",
                lambda: self.client.request(method, url, **kwargs),
                breaker=self.breaker,
                attempts=self.settings.DEPENDENCY_MAX_ATTEMPTS,
                retry_base_seconds=self.settings.DEPENDENCY_RETRY_BASE_SECONDS,
            )
        except (httpx.HTTPError, CircuitOpenError) as exc:
            raise NextcloudDependencyError(
                "OA_DEPENDENCY_UNAVAILABLE: Nextcloud request failed"
            ) from exc

    def _dav_url(self, path: str) -> str:
        encoded = "/".join(quote(part, safe="") for part in path.split("/") if part)
        base = str(self.settings.NEXTCLOUD_URL).rstrip("/")
        user = quote(self.settings.NEXTCLOUD_USER, safe="")
        return f"{base}/remote.php/dav/files/{user}/{encoded}"

    async def ensure_directory(self, directory: str) -> None:
        current = ""
        for segment in [part for part in directory.split("/") if part]:
            current += f"/{segment}"
            response = await self._request(
                "MKCOL",
                self._dav_url(current),
                auth=self.auth,
                headers=outbound_headers(),
                timeout=self.settings.HTTP_TIMEOUT_SECONDS,
            )
            if response.status_code not in {201, 405}:
                raise NextcloudDependencyError(
                    "OA_DEPENDENCY_UNAVAILABLE: directory creation failed"
                )

    async def upload(self, path: str, content: AsyncIterator[bytes]) -> RemoteFile:
        response = await self._request(
            "PUT",
            self._dav_url(path),
            content=content,
            auth=self.auth,
            headers=outbound_headers(),
            timeout=httpx.Timeout(self.settings.UPLOAD_TIMEOUT_SECONDS, connect=3.0),
        )
        if response.status_code not in {201, 204}:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: WebDAV upload failed")
        return await self.stat(path)

    async def stat(self, path: str) -> RemoteFile:
        response = await self._request(
            "PROPFIND",
            self._dav_url(path),
            headers={**outbound_headers(), "Depth": "0"},
            content=(
                '<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
                "<d:prop><d:getetag/><d:getcontentlength/><oc:fileid/></d:prop></d:propfind>"
            ),
            auth=self.auth,
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        if response.status_code == 404:
            raise NextcloudMissingError("OA_NOT_FOUND: WebDAV resource is missing")
        if response.status_code != 207:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: WebDAV metadata failed")
        root = ET.fromstring(response.content)
        etag = root.findtext(".//{DAV:}getetag") or ""
        length = root.findtext(".//{DAV:}getcontentlength") or "0"
        file_id = root.findtext(".//{http://owncloud.org/ns}fileid") or ""
        if not etag or not file_id:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: incomplete WebDAV metadata")
        return RemoteFile(file_id=file_id, etag=etag, size_bytes=int(length))

    async def delete(self, path: str) -> None:
        response = await self._request(
            "DELETE",
            self._dav_url(path),
            auth=self.auth,
            headers=outbound_headers(),
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        if response.status_code not in {204, 404}:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: WebDAV delete failed")

    async def share_directory(self, directory: str, user_id: str, permissions: int = 15) -> bool:
        base = str(self.settings.NEXTCLOUD_URL).rstrip("/")
        response = await self._request(
            "POST",
            f"{base}/ocs/v2.php/apps/files_sharing/api/v1/shares",
            data={
                "path": directory,
                "shareType": 0,
                "shareWith": user_id,
                "permissions": permissions,
            },
            headers={
                **outbound_headers(),
                "OCS-APIRequest": "true",
                "Accept": "application/json",
            },
            auth=self.auth,
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        if response.status_code not in {100, 200}:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: OCS share failed")
        try:
            status_code = int(response.json()["ocs"]["meta"]["statuscode"])
        except (KeyError, TypeError, ValueError):
            raise NextcloudDependencyError(
                "OA_DEPENDENCY_UNAVAILABLE: invalid OCS share response"
            ) from None
        if status_code not in {100, 403}:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: OCS share failed")
        return status_code == 100

    async def list_files(self, directory: str) -> list[str]:
        response = await self._request(
            "PROPFIND",
            self._dav_url(directory),
            headers={**outbound_headers(), "Depth": "infinity"},
            content=(
                '<?xml version="1.0"?><d:propfind xmlns:d="DAV:">'
                "<d:prop><d:resourcetype/></d:prop></d:propfind>"
            ),
            auth=self.auth,
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        if response.status_code == 404:
            return []
        if response.status_code != 207:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: WebDAV listing failed")
        root = ET.fromstring(response.content)
        marker = f"/remote.php/dav/files/{quote(self.settings.NEXTCLOUD_USER, safe='')}/"
        paths: list[str] = []
        for item in root.findall("{DAV:}response"):
            href = unquote(urlparse(item.findtext("{DAV:}href") or "").path)
            collection = item.find(".//{DAV:}resourcetype/{DAV:}collection") is not None
            if marker in href and not collection:
                paths.append("/" + href.split(marker, 1)[1].lstrip("/"))
        return sorted(set(paths))

    async def move(self, source: str, destination: str) -> None:
        destination_directory = str(destination.rsplit("/", 1)[0])
        await self.ensure_directory(destination_directory)
        response = await self._request(
            "MOVE",
            self._dav_url(source),
            auth=self.auth,
            headers={
                **outbound_headers(),
                "Destination": self._dav_url(destination),
                "Overwrite": "F",
            },
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        if response.status_code not in {201, 204, 412}:
            raise NextcloudDependencyError("OA_DEPENDENCY_UNAVAILABLE: WebDAV move failed")

    async def ready(self) -> bool:
        try:
            response = await self._request(
                "GET",
                f"{str(self.settings.NEXTCLOUD_URL).rstrip('/')}/status.php",
                headers=outbound_headers(),
                timeout=self.settings.HTTP_TIMEOUT_SECONDS,
            )
            return response.status_code == 200 and bool(response.json().get("installed"))
        except (NextcloudDependencyError, ValueError):
            return False
