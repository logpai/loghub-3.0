#!/usr/bin/env python3
"""Read-only release-boundary probe for CVE-2022-35980.

The vulnerable code is in the separately versioned bundled Security plugin, so
this probe verifies the immutable OpenSearch release boundary named by the
upstream advisory instead of claiming the fix lives in the core repository.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2022-35980 / GHSA-f4qr-f4xx-hjxw",
        targets=[
            (
                Path("buildSrc/version.properties"),
                ("opensearch        = 2.1.0",),
                ("opensearch        = 2.2.0",),
            )
        ],
    )
)
