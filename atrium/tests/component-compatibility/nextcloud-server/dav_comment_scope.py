#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-45810."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-45810 / GHSA-285v-p9x9-cjhj",
        targets=[
            (
                Path("apps/dav/lib/Comments/EntityCollection.php"),
                (
                    "$this->commentsManager->get($name);\n\t\t\treturn true;",
                ),
                (
                    "$comment = $this->commentsManager->get($name);",
                    "getObjectType() === $this->name",
                ),
            )
        ],
    )
)
