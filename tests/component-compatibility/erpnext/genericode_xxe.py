#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2026-44445."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


TARGET = Path("erpnext/edi/doctype/code_list/code_list_import.py")


def inspect_source(source: str) -> dict[str, object]:
    unsafe_parser = "etree.XMLParser(remove_blank_text=True)" in source
    safe_parser = "resolve_entities=False" in source and "no_network=True" in source
    if unsafe_parser and not safe_parser:
        state = "vulnerable"
    elif safe_parser and not unsafe_parser:
        state = "fixed"
    else:
        state = "indeterminate"
    return {"state": state, "usesUnsafeParser": unsafe_parser, "usesSafeParser": safe_parser}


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
            "advisory": "CVE-2026-44445 / GHSA-mhm9-75w7-423r",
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
