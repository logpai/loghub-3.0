#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2026-65015.

The probe checks the immutable agent-runtime authorization path and does not
start n8n, access credentials, invoke a node, or execute a command.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


RUNTIME = Path(
    "packages/cli/src/modules/agents/agent-runtime-reconstruction.service.ts"
)
EXECUTOR = Path("packages/cli/src/node-execution/ephemeral-node-executor.ts")


def inspect_checkout(checkout: Path) -> dict[str, object]:
    runtime_path = checkout / RUNTIME
    executor_path = checkout / EXECUTOR
    if not runtime_path.is_file() or not executor_path.is_file():
        raise FileNotFoundError(f"missing probe targets below {checkout}")
    runtime = runtime_path.read_bytes()
    executor = executor_path.read_bytes()
    runtime_source = runtime.decode("utf-8")
    executor_source = executor.decode("utf-8")
    checks = {
        "filtersToolsForInteractiveUser": "filterToolsForUser(" in runtime_source,
        "requiresWorkflowExecute": "userHasScopes(user, ['workflow:execute']" in runtime_source,
        "requiresCredentialRead": "'credential:read'" in runtime_source,
        "deniesCommandNode": "n8n-nodes-base.executeCommand" in executor_source,
        "deniesSshNode": "n8n-nodes-base.ssh" in executor_source,
    }
    if all(checks.values()):
        state = "fixed"
    elif not any(checks.values()):
        state = "vulnerable"
    else:
        state = "indeterminate"
    return {
        "state": state,
        **checks,
        "runtimeSourceSha256": "sha256:" + hashlib.sha256(runtime).hexdigest(),
        "executorSourceSha256": "sha256:" + hashlib.sha256(executor).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()
    result = inspect_checkout(arguments.checkout.resolve())
    result.update(
        {
            "advisory": "CVE-2026-65015 / GHSA-x5vx-c2c8-m3w9",
            "targets": [RUNTIME.as_posix(), EXECUTOR.as_posix()],
            "expected": arguments.expect,
            "passed": result["state"] == arguments.expect,
        }
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
