"""Unit tests for the D2e-h traditional-ML family and the loglizer ports."""

from __future__ import annotations

from collections import Counter

import numpy as np

from benchmark.detection.d2_traditional_ml import _im_vocabulary, _vector
from benchmark.detection.loglizer_port.invariants_miner import InvariantsMiner
from benchmark.detection.loglizer_port.log_clustering import LogClustering
from benchmark.detection.loglizer_port.pca import PCA


def _normal_matrix(rows: int, features: int = 6, seed: int = 7) -> np.ndarray:
    rng = np.random.default_rng(seed)
    base = np.abs(rng.normal(loc=10.0, scale=2.0, size=(rows, features)))
    if features >= 3:
        base[:, 2] = base[:, 0] + base[:, 1]  # correlated structure for PCA
    return base


class TestPca:
    def test_dual_path_matches_verbatim_path(self) -> None:
        X = _normal_matrix(rows=10, features=40)  # V >= n keeps both paths valid
        verbatim = PCA()
        _sigma, P_verbatim, proj_C = verbatim._fit_verbatim(X, 10, 40)
        verbatim.components = P_verbatim
        verbatim.proj_C = proj_C
        verbatim._dual = False
        dual = PCA()
        _sigma, P_dual = dual._fit_dual(X, 10, 40)
        dual.components = P_dual
        dual._dual = True
        probe = _normal_matrix(rows=5, features=40, seed=99)
        np.testing.assert_allclose(verbatim.score(probe), dual.score(probe), rtol=1e-8)

    def test_auto_dual_selected_when_events_exceed_instances(self) -> None:
        X = _normal_matrix(rows=10, features=40)
        model = PCA()
        summary = model.fit(X)
        assert model._dual
        assert summary["nComponents"] >= 1

    def test_out_of_distribution_row_scores_higher(self) -> None:
        X = _normal_matrix(rows=60)
        model = PCA()
        model.fit(X)
        probe = _normal_matrix(rows=5, seed=11)
        anomalous = probe.copy()
        anomalous[0, 5] += 200.0  # far outside the training subspace
        scores = model.score(anomalous)
        assert scores[0] > max(scores[1:])

    def test_q_statistic_threshold_present_on_wellconditioned_input(self) -> None:
        summary = PCA().fit(_normal_matrix(rows=60))
        assert summary["qStatisticThreshold"] is not None
        assert summary["nComponents"] >= 1


class TestInvariantsMiner:
    def test_mines_linear_relation_and_flags_violation(self) -> None:
        rng = np.random.default_rng(3)
        counts = rng.integers(1, 50, size=(80, 3)).astype(float)
        counts[:, 2] = counts[:, 0] + counts[:, 1]  # exact invariant x0+x1-x2=0
        model = InvariantsMiner(longest_invarant=3)
        summary = model.fit(counts)
        assert summary["invariantsMined"] >= 1
        scores = model.score(counts)
        assert max(scores) < 1e-6
        violating = counts[-1].copy()
        violating[2] += 5.0
        assert model.score(violating.reshape(1, -1))[0] > 0

    def test_degenerate_on_unstructured_counts(self) -> None:
        rng = np.random.default_rng(5)
        counts = rng.integers(1, 50, size=(30, 8)).astype(float)
        model = InvariantsMiner(longest_invarant=2)
        summary = model.fit(counts)
        scores = model.score(counts)
        assert summary["invariantsMined"] >= 0
        assert len(scores) == 30


class TestLogClustering:
    def test_off_manifold_row_scores_higher(self) -> None:
        rng = np.random.default_rng(13)
        cluster_a = np.abs(rng.normal(loc=10.0, scale=0.5, size=(20, 4)))
        cluster_b = np.abs(rng.normal(loc=1.0, scale=0.1, size=(20, 4)))
        model = LogClustering()
        model.fit(np.vstack([cluster_a, cluster_b]))
        probe = np.vstack(
            [
                np.abs(rng.normal(loc=10.0, scale=0.5, size=(3, 4))),
                np.abs(rng.normal(loc=1.0, scale=0.1, size=(3, 4))),
            ]
        )
        off_manifold = np.array([[50.0, 1.0, 50.0, 1.0]])  # distinct direction, not collinear
        scores = model.score(np.vstack([probe, off_manifold]))
        assert scores[-1] > max(scores[:-1])


class TestFeatureHelpers:
    def test_rate_vector_normalizes_by_seconds(self) -> None:
        counter = Counter({"tpl_a": 10, "tpl_b": 4})
        raw = _vector(counter, ["tpl_a", "tpl_b"], None)
        rated = _vector(counter, ["tpl_a", "tpl_b"], 2.0)
        np.testing.assert_allclose(raw, [10.0, 4.0])
        np.testing.assert_allclose(rated, [5.0, 2.0])

    def test_out_of_vocabulary_templates_dropped(self) -> None:
        vec = _vector(Counter({"known": 3, "novel": 9}), ["known"], None)
        np.testing.assert_allclose(vec, [3.0])

    def test_im_vocabulary_ladder_is_deterministic(self) -> None:
        pool = [Counter({"a": 1, "b": 1}) for _ in range(5)] + [Counter({"c": 1})]  # a,b x5; c x1
        vocab, tier, full = _im_vocabulary(pool)
        assert full == 3
        if tier == 1:  # only when the full vocabulary fits the cap
            assert vocab == ["a", "b", "c"]
