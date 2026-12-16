#!/usr/bin/env python3
"""Read-only source probe for GHSA-v8hw-mh8c-jxfc."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="GHSA-v8hw-mh8c-jxfc",
        targets=[
            (
                Path("src/backend/base/langflow/agentic/helpers/validation.py"),
                ("component_class = create_class(code, class_name)", "component_class()"),
                (
                    "static analysis only",
                    "tree = ast.parse(code)",
                    'compile(ast.Module(body=tree.body, type_ignores=[]), "<string>", "exec")',
                ),
            )
        ],
    )
)
