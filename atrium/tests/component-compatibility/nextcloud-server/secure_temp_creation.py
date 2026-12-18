#!/usr/bin/env python3
"""Read-only source probe for CVE-2025-47794."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2025-47794 / GHSA-q568-2933-gcjq",
        targets=[
            (
                Path("lib/private/TempManager.php"),
                ("$file = tempnam($this->tmpBaseDir, self::TMP_PREFIX);",),
                ("generateTemporaryPath", "fopen($path, 'x')"),
            )
        ],
    )
)
