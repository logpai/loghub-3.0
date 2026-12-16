from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Application:
    id: str
    name: str
    functional_slice: str
    resource_class: str
    transport: str
    endpoint: str | None
    enabled: bool


class ApplicationCatalog:
    def __init__(self, path: Path):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        rows = document.get("applications", [])
        self.applications = {
            str(row["id"]): Application(
                id=str(row["id"]),
                name=str(row["name"]),
                functional_slice=str(row["functionalSlice"]),
                resource_class=str(row["resourceClass"]),
                transport=str(row["transport"]),
                endpoint=str(row["endpoint"]) if row.get("endpoint") else None,
                enabled=bool(row.get("enabled", True)),
            )
            for row in rows
        }
        if len(self.applications) != 13:
            raise ValueError("LLM application allowlist must contain exactly 13 applications")

    def get(self, application_id: str) -> Application:
        application = self.applications.get(application_id)
        if not application or not application.enabled:
            raise KeyError(application_id)
        return application

    def public_rows(
        self, versions: dict[str, Any], active_application: str
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": app.id,
                "name": app.name,
                "functional_slice": app.functional_slice,
                "resource_class": app.resource_class,
                "transport": app.transport,
                "status": (
                    "running"
                    if app.enabled and app.id == active_application
                    else "locked-inactive" if app.enabled else "disabled"
                ),
                "version": versions.get(app.id, {}).get("version"),
            }
            for app in self.applications.values()
        ]
