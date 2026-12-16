#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2025-62505."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


TARGET = Path("packages/web-crawler/src/crawImpl/naive.ts")


def inspect_source(source: str) -> dict[str, object]:
    raw_fetch = "fetch(url, {" in source and "ssrfSafeFetch(url, {" not in source
    safe_fetch = "ssrfSafeFetch(url, {" in source and "from 'ssrf-safe-fetch'" in source
    if raw_fetch:
        state = "vulnerable"
    elif safe_fetch:
        state = "fixed"
    else:
        state = "indeterminate"
    return {"state": state, "usesRawFetch": raw_fetch, "usesSsrfSafeFetch": safe_fetch}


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
            "advisory": "CVE-2025-62505 / GHSA-fgx4-p8xf-qhp9",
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
