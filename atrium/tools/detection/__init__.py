"""Keep platform monitors local and share the benchmark's analysis modules."""

from pathlib import Path

__path__.append(str(Path(__file__).resolve().parents[3] / "benchmark" / "detection"))
