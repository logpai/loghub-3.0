#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-40179."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-40179 / GHSA-vffh-x6r8-xx99",
        targets=[
            (
                Path("web/ui/mantine-ui/src/pages/query/uPlotChartHelpers.ts"),
                ('labels.__name__ + ": "',),
                ('escapeHTML(labels.__name__) + ": "',),
            ),
            (
                Path("web/ui/react-app/src/pages/graph/MetricsExplorer.tsx"),
                ("shouldSort: true });",),
                ("shouldSort: true, escapeHTML: true",),
            ),
        ],
    )
)
