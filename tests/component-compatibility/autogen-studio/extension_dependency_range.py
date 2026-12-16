#!/usr/bin/env python3
"""Read-only package-source probe for microsoft/autogen#6580."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()
    matches = list(arguments.checkout.resolve().glob("autogenstudio-*/pyproject.toml"))
    if len(matches) != 1:
        raise RuntimeError(f"expected one package pyproject, found {len(matches)}")
    content = matches[0].read_bytes()
    source = content.decode("utf-8")
    old_range = all(
        marker in source
        for marker in ("autogen-core>=0.4.9.2,<0.5", "autogen-ext[magentic-one, openai, azure]>=0.4.2,<0.5")
    )
    compatible_range = all(
        marker in source
        for marker in ("autogen-core>=0.4.9.2,<0.6", "autogen-ext[magentic-one, openai, azure]>=0.4.2,<0.6")
    )
    state = "fixed" if compatible_range else "vulnerable" if old_range else "indeterminate"
    result = {
        "advisory": "microsoft/autogen#6580",
        "state": state,
        "expected": arguments.expect,
        "target": matches[0].relative_to(arguments.checkout.resolve()).as_posix(),
        "sourceSha256": "sha256:" + hashlib.sha256(content).hexdigest(),
        "passed": state == arguments.expect,
    }
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


raise SystemExit(main())
