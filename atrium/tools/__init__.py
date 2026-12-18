"""Atrium utilities and compatibility with the original tools.* reader imports."""

from pathlib import Path

# The development workspace mounts the same sibling directory read-only.
__path__.append(str(Path(__file__).resolve().parents[2] / "benchmark"))
