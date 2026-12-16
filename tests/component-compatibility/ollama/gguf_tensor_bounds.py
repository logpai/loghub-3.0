#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-7482."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-7482 / GHSA-x8qc-fggm-mpqg",
        targets=[
            (
                Path("fs/ggml/gguf.go"),
                ("llm.tensorOffset = uint64(offset + padding)",),
                ("fileSize, err := rs.Seek(0, io.SeekEnd)", "tensorEnd > uint64(fileSize)"),
            )
        ],
    )
)
