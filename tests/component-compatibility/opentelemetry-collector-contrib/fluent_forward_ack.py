#!/usr/bin/env python3
"""Read-only source probe for GitHub issue #46973."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="GitHub-46973",
        targets=[
            (
                Path("receiver/fluentforwardreceiver/collector.go"),
                ("eventCh          <-chan event",),
                ("eventCh          <-chan eventWithACK", "c.completeACKs(ackChs, err)"),
            ),
            (
                Path("receiver/fluentforwardreceiver/server.go"),
                ("outCh            chan<- event\n",),
                ("outCh            chan<- eventWithACK", "ackWaitTimeout"),
            ),
        ],
    )
)
