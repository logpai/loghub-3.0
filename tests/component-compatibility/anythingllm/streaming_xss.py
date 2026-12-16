#!/usr/bin/env python3
"""Non-destructive source probe for GHSA-rrmw-2j6x-4mf2."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re


TARGET = Path(
    "frontend/src/components/WorkspaceChat/ChatContainer/ChatHistory/PromptReply/index.jsx"
)


def inspect_source(source: str) -> dict[str, object]:
    imports_purifier = bool(
        re.search(r'import\s+DOMPurify\s+from\s+["\']@/utils/chat/purify["\']', source)
    )
    raw_render = bool(
        re.search(r"__html\s*:\s*renderMarkdown\(\s*contentRef\.current\s*\)", source)
    )
    sanitized_render = bool(
        re.search(
            r"__html\s*:\s*DOMPurify\.sanitize\(\s*"
            r"renderMarkdown\(\s*contentRef\.current\s*\)\s*\)",
            source,
        )
    )
    if raw_render and not sanitized_render:
        state = "vulnerable"
    elif imports_purifier and sanitized_render and not raw_render:
        state = "fixed"
    else:
        state = "indeterminate"
    return {
        "state": state,
        "importsPurifier": imports_purifier,
        "rawStreamingRender": raw_render,
        "sanitizedStreamingRender": sanitized_render,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()
    target = arguments.checkout.resolve() / TARGET
    if not target.is_file():
        parser.error(f"target source file is missing: {target}")
    content = target.read_bytes()
    result = inspect_source(content.decode("utf-8"))
    result.update(
        {
            "advisory": "GHSA-rrmw-2j6x-4mf2",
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
