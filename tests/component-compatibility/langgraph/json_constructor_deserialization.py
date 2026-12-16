#!/usr/bin/env python3
"""Read-only source probe for GHSA-wwqv-p2pp-99h5."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="GHSA-wwqv-p2pp-99h5",
        targets=[
            (
                Path("libs/checkpoint/langgraph/checkpoint/serde/jsonplus.py"),
                ("return json.loads(data, object_hook=self._reviver)",),
                ("allowed_json_modules", "Refused to deserialize JSON constructor"),
            )
        ],
    )
)
