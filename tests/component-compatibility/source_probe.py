"""Shared runner for non-destructive source-boundary probes."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Sequence


def run_probe(
    *,
    advisory: str,
    targets: Sequence[tuple[Path, Sequence[str], Sequence[str]]],
) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()

    details: list[dict[str, object]] = []
    vulnerable_checks: list[bool] = []
    fixed_checks: list[bool] = []
    for relative, vulnerable_markers, fixed_markers in targets:
        target = arguments.checkout.resolve() / relative
        content = target.read_bytes()
        source = content.decode("utf-8")
        vulnerable = all(marker in source for marker in vulnerable_markers)
        fixed = all(marker in source for marker in fixed_markers)
        vulnerable_checks.append(vulnerable)
        fixed_checks.append(fixed)
        details.append(
            {
                "target": relative.as_posix(),
                "sourceSha256": "sha256:" + hashlib.sha256(content).hexdigest(),
                "vulnerableMarkersPresent": vulnerable,
                "fixedMarkersPresent": fixed,
            }
        )

    if all(fixed_checks):
        state = "fixed"
    elif all(vulnerable_checks):
        state = "vulnerable"
    else:
        state = "indeterminate"
    result = {
        "advisory": advisory,
        "state": state,
        "expected": arguments.expect,
        "targets": details,
        "passed": state == arguments.expect,
    }
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1
