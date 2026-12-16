#!/usr/bin/env python3
"""Read-only source probe for MDEV-29362."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="MDEV-29362",
        targets=[
            (
                Path("sql/item_cmpfunc.cc"),
                ("bool Item_in_optimizer::invisible_mode()",),
                ("bool Item_in_optimizer::walk(Item_processor processor",),
            )
        ],
    )
)
