#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-25879."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-25879 / GHSA-mxfr-6hcw-j9rq",
        targets=[
            (
                Path("langroid/agent/special/sql/sql_chat_agent.py"),
                ("query_result = session.execute(text(query))",),
                (
                    "allowed_statement_types: List[str]",
                    "def _validate_query(self, query: str)",
                    "rejection = self._validate_query(query)",
                ),
            )
        ],
    )
)
