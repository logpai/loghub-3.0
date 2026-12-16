#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-88002."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-88002",
        targets=[
            (
                Path("backend/open_webui/utils/misc.py"),
                ("message_id = current_message.get('id')",),
                ("Track the map keys, not the messages' own 'id' field",),
            )
        ],
    )
)
