#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2026-22252."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


TARGET = Path("packages/data-provider/src/mcp.ts")


def inspect_source(source: str) -> dict[str, object]:
    user_schema_start = source.find("export const MCPServerUserInputSchema")
    user_schema = source[user_schema_start : user_schema_start + 900]
    accepts_stdio = "omitServerManagedFields(StdioOptionsSchema)" in user_schema
    documents_exclusion = "Stdio transport is intentionally excluded from user input" in source
    if accepts_stdio:
        state = "vulnerable"
    elif user_schema_start >= 0 and documents_exclusion:
        state = "fixed"
    else:
        state = "indeterminate"
    return {
        "state": state,
        "userSchemaAcceptsStdio": accepts_stdio,
        "documentsStdioExclusion": documents_exclusion,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()
    target = arguments.checkout.resolve() / TARGET
    content = target.read_bytes()
    result = inspect_source(content.decode("utf-8"))
    result.update(
        {
            "advisory": "CVE-2026-22252 / GHSA-cxhj-j78r-p88f",
            "target": TARGET.as_posix(),
            "sourceSha256": "sha256:" + hashlib.sha256(content).hexdigest(),
            "expected": arguments.expect,
            "passed": result["state"] == arguments.expect,
        }
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
