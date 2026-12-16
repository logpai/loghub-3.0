#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2026-58503."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


TARGET = Path("frappe/core/doctype/user/user.py")


def inspect_source(source: str) -> dict[str, object]:
    exposes_not_found = 'return "not found"' in source and 'http_status_code"] = 404' in source
    generic_response = "regardless of whether the user" in source and "except frappe.DoesNotExistError" in source
    if exposes_not_found and not generic_response:
        state = "vulnerable"
    elif generic_response and not exposes_not_found:
        state = "fixed"
    else:
        state = "indeterminate"
    return {
        "state": state,
        "exposesNotFound": exposes_not_found,
        "usesGenericResponse": generic_response,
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
            "advisory": "CVE-2026-58503 / GHSA-3vqc-c545-w7jg",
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
