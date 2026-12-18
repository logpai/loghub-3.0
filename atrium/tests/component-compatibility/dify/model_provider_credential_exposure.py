#!/usr/bin/env python3
"""Non-destructive source probe for GHSA-phpv-94hg-fv9g.

The same probe is run against the immutable vulnerable and reference-fixed Dify
checkouts. It does not start Dify, use credentials, or exploit an endpoint. It
checks the response-construction path named by the advisory: the vulnerable
version returns custom model objects containing decrypted credentials, while
the fixed version constructs response-only objects with ``credentials=None``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
from typing import Iterable


TARGET = Path("api/services/model_provider_service.py")


def attribute_path(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return tuple(reversed(parts))


def assigned_names(targets: Iterable[ast.expr]) -> set[str]:
    return {target.id for target in targets if isinstance(target, ast.Name)}


def inspect_source(source: str) -> dict[str, object]:
    tree = ast.parse(source)
    raw_model_names: set[str] = set()
    response_model_names: set[str] = set()
    sanitized_list_names: set[str] = set()
    credentials_are_removed = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = assigned_names(node.targets)
            if attribute_path(node.value)[-3:] == (
                "provider_configuration",
                "custom_configuration",
                "models",
            ):
                raw_model_names.update(names)
            if isinstance(node.value, ast.List) and not node.value.elts:
                sanitized_list_names.update(names)
        elif isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "custom_models" and isinstance(keyword.value, ast.Name):
                    response_model_names.add(keyword.value.id)
            if attribute_path(node.func)[-1:] == ("CustomModelConfiguration",):
                credentials_are_removed |= any(
                    keyword.arg == "credentials"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is None
                    for keyword in node.keywords
                )

    exposes_raw_credentials = bool(raw_model_names & response_model_names)
    uses_sanitized_response = bool(
        response_model_names & sanitized_list_names and credentials_are_removed
    )
    if exposes_raw_credentials == uses_sanitized_response:
        state = "indeterminate"
    elif exposes_raw_credentials:
        state = "vulnerable"
    else:
        state = "fixed"
    return {
        "state": state,
        "rawModelVariables": sorted(raw_model_names),
        "responseModelVariables": sorted(response_model_names),
        "sanitizedListVariables": sorted(sanitized_list_names),
        "credentialsExplicitlyRemoved": credentials_are_removed,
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
            "advisory": "GHSA-phpv-94hg-fv9g",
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
