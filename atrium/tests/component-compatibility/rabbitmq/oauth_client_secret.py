#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-67410."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-67410 / GHSA-f9f2-q3jf-wfj3",
        targets=[
            (
                Path("deps/rabbitmq_management/src/rabbit_mgmt_wm_auth.erl"),
                ("to_tuple(oauth_client_secret, ManagementProps),",),
                ("adjust_client_secret(V, ManagementProps)", "maps:remove(oauth_client_secret"),
            )
        ],
    )
)
