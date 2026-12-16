#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-41318 / GHSA-4q6m-qh3w-9gf5."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


TARGET = Path(
    "frontend/src/components/WorkspaceChat/ChatContainer/ChatHistory/Chartable/index.jsx"
)

raise SystemExit(
    run_probe(
        advisory="CVE-2026-41318 / GHSA-4q6m-qh3w-9gf5",
        targets=[
            (
                TARGET,
                ("__html: renderMarkdown(content.caption),",),
                (
                    'import DOMPurify from "dompurify";',
                    "__html: DOMPurify.sanitize(renderMarkdown(content.caption)),",
                ),
            )
        ],
    )
)
