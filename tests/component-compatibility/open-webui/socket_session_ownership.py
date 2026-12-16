#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-59216."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-59216 / GHSA-74h3-cxq7-vc5q",
        targets=[
            (
                Path("backend/open_webui/socket/main.py"),
                ("if session_id not in SESSION_POOL:",),
                ("session = SESSION_POOL.get(session_id)", "session.get('id') != request_info.get('user_id')"),
            )
        ],
    )
)
