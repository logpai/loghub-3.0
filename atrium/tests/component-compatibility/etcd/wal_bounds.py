#!/usr/bin/env python3
"""Read-only source probe for CVE-2020-15114."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2020-15114 / GHSA-p4g4-wgrh-qrg2",
        targets=[
            (
                Path("wal/wal.go"),
                ("ents = append(ents[:e.Index-w.start.Index-1], e)",),
                ("ErrSliceOutOfRange", "if up > uint64(len(ents))"),
            ),
            (
                Path("wal/decoder.go"),
                ("recBytes, padBytes := decodeFrameSize(l)\n\n\tdata := make",),
                ("maxWALEntrySizeLimit", "if recBytes >= maxWALEntrySizeLimit-padBytes"),
            ),
        ],
    )
)
