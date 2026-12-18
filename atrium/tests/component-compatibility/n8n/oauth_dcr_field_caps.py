#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-86075."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-86075",
        targets=[
            (
                Path("packages/cli/src/modules/oauth-server/oauth-server.service.ts"),
                ("client_name is required", "redirect_uris exceeds maximum count"),
                ("MAX_CLIENT_NAME_LENGTH", "client_name exceeds maximum length"),
            )
        ],
    )
)
