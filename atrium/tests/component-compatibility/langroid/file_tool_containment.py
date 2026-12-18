#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-50181."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-50181",
        targets=[
            (
                Path("langroid/agent/tools/file_tools.py"),
                ("chdir(dir)",),
                ("safe_resolve_path",),
            )
        ],
    )
)
