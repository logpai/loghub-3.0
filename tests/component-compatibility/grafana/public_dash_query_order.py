#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-42127."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-42127",
        targets=[
            (
                Path("pkg/services/publicdashboards/api/query.go"),
                ("invalid access token",),
                ("FindByAccessToken", "maxQueryBodySize"),
            )
        ],
    )
)
