#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-55531."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-55531",
        targets=[
            (
                Path("src/praisonai/praisonai/mcp_server/transports/http_stream.py"),
                ("if body.get(\"method\") == \"initialize\":",),
                ("self._cleanup_sessions()", "max_sessions"),
            )
        ],
    )
)
