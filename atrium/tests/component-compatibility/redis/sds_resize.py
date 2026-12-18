#!/usr/bin/env python3
"""Read-only source probe for CVE-2023-41056."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2023-41056 / GHSA-xr47-pcmx-fq2m",
        targets=[
            (
                Path("src/sds.c"),
                ("if (use_realloc && !alloc_already_optimal)",),
                ("if (use_realloc) {", "int alloc_already_optimal = 0;"),
            )
        ],
    )
)
