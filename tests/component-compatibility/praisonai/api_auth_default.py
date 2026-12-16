#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-47393."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-47393 / GHSA-8444-4fhq-fxpq",
        targets=[
            (
                Path("src/praisonai/api_server.py"),
                ("host='0.0.0.0'", "return token == AUTH_TOKEN"),
                (
                    'os.environ.get("PRAISONAI_API_AUTH", "enabled")',
                    "secrets.compare_digest(token, AUTH_TOKEN)",
                    'os.environ.get("PRAISONAI_API_HOST", "127.0.0.1")',
                ),
            )
        ],
    )
)
