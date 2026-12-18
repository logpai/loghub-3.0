#!/usr/bin/env python3
"""Non-destructive source probe for GHSA-wc5v-g79p-7hch."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


TARGET = Path("api/apps/tenant_app.py")


def inspect_source(source: str) -> dict[str, object]:
    owner_checks = source.count("current_user.id != tenant_id")
    auth_error = "RetCode.AUTHENTICATION_ERROR" in source
    if owner_checks >= 3 and auth_error:
        state = "fixed"
    elif owner_checks == 0 and not auth_error:
        state = "vulnerable"
    else:
        state = "indeterminate"
    return {"state": state, "tenantOwnerChecks": owner_checks, "usesAuthError": auth_error}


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
            "advisory": "GHSA-wc5v-g79p-7hch",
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
