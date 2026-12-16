#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-55450."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-55450",
        targets=[
            (
                Path("src/backend/base/langflow/api/v1/endpoints.py"),
                ("async def create_upload_file", "flow_id: UUID,"),
                ("Depends(get_flow)", "max_file_size_upload"),
            )
        ],
    )
)
