#!/usr/bin/env python3
"""Read-only source probe for CVE-2024-32638."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2024-32638",
        targets=[
            (
                Path("apisix/plugins/forward-auth.lua"),
                ('["Expect"] = core.request.header(ctx, "expect"),',),
                ('if conf.request_method == "POST" then', '["Content-Encoding"]'),
            )
        ],
    )
)
