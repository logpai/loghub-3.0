from __future__ import annotations

import pytest

from oa_hub.testing.performance_verification import _percentile_95


def test_percentile_95_uses_nearest_rank() -> None:
    assert _percentile_95([float(value) for value in range(1, 21)]) == 19.0


def test_percentile_95_requires_a_sample() -> None:
    with pytest.raises(ValueError, match="at least one"):
        _percentile_95([])
