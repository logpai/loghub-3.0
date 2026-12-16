from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

import yaml


PROHIBITED_TOOLS = {
    "delete",
    "role_change",
    "payment",
    "secret_management",
    "shell",
    "sql",
    "http_fetch",
    "code_execution",
}


@dataclass(frozen=True)
class Tool:
    name: str
    mode: str
    endpoint: str
    required_roles: frozenset[str]
    requires_human_approval: bool
    timeout_seconds: float
    max_attempts: int


class ToolPolicy:
    def __init__(self, catalog_path: Path, policy_path: Path):
        catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        self.tools = {
            str(row["name"]): Tool(
                name=str(row["name"]),
                mode=str(row["mode"]),
                endpoint=str(row["endpoint"]),
                required_roles=frozenset(str(role) for role in row.get("requiredRoles", [])),
                requires_human_approval=bool(row.get("requiresHumanApproval", False)),
                timeout_seconds=float(row.get("timeoutSeconds", 10)),
                max_attempts=int(row.get("maxAttempts", 1)),
            )
            for row in catalog.get("tools", [])
        }
        if PROHIBITED_TOOLS.intersection(self.tools):
            raise ValueError("tool catalog contains a prohibited default tool")
        self.max_tool_calls = int(policy.get("limits", {}).get("maxToolCallsPerRun", 8))

    def authorize(self, tool_name: str, actor_roles: set[str]) -> Tool:
        tool = self.tools.get(tool_name)
        if not tool:
            raise PermissionError("OA_TOOL_NOT_ALLOWED")
        if tool.required_roles and not tool.required_roles.intersection(actor_roles):
            raise PermissionError("OA_TOOL_ROLE_REQUIRED")
        return tool


def validate_target(base_url: str, endpoint: str) -> str:
    if not endpoint.startswith("/") or endpoint.startswith("//") or ".." in endpoint:
        raise ValueError("OA_TOOL_ENDPOINT_INVALID")
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("OA_TOOL_TARGET_INVALID")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        address = None
    if address and (address.is_link_local or address.is_multicast or address.is_unspecified):
        raise ValueError("OA_TOOL_TARGET_DENIED")
    return base_url.rstrip("/") + endpoint
