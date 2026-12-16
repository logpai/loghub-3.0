"""D2e: loglizer PCA, vendored port (official implementation, minimal adaptation).

Source: logpai/loglizer ``loglizer/models/PCA.py`` (Apache-2.0), implementing
Wei Xu et al., "Large-Scale System Problems Detection by Mining Console Logs"
(SOSP 2009). The fit math (covariance spectrum, variance-ratio component
count, residual-space projection, Q-statistic threshold) is upstream
verbatim.

Adaptation notes (benchmark specification obligation), none algorithmic:

1. Upstream ``print`` calls stripped; fit diagnostics returned as a dict
   instead (the frozen harness writes its own report tables).
2. The Q-statistic SPE threshold is computed exactly as upstream (kept so the
   official operating point is available for comparison), but the frozen
   protocol (benchmark specification/020) does NOT use it for verdicts: thresholds are derived
   from fixed-channel control scores only. The upstream formula assumes the
   covariance spectrum is well-conditioned; on rank-deficient spectra the phi
   sums degenerate, so the block is guarded and reports
   ``qStatisticThreshold: null`` instead of crashing. SPE itself is unaffected.
3. ``score(X)`` returns the per-row squared prediction error — the exact
   quantity upstream ``predict`` compares against the threshold — as a
   continuous score, which is what the frozen evaluation (AUC,
   threshold-from-controls) consumes.
4. Dual computation path, selected automatically when ``num_events`` exceeds
   ``num_instances`` (this corpus: ~480 training rows vs a template vocabulary
   orders of magnitude larger, where the upstream V-by-V covariance matrix
   and identity are memory-infeasible). The n-by-n Gram matrix
   ``X X^T / N`` shares its nonzero spectrum with the upstream covariance
   ``X^T X / N``, so the eigendecomposition yields the same sigma values and
   (via ``p_i = X^T u_i / sqrt(N lambda_i)``) the same right singular vectors
   the upstream SVD would produce. ``score`` uses the projector identity
   ``||(I - P P^T) x||^2 == ||x||^2 - ||P^T x||^2``, algebraically equal to
   the upstream expression, so the projection matrix is never materialized.
   The verbatim path is retained for the small-V case and both paths agree
   on synthetic fixtures (unit-tested).

Defaults (``n_components=0.95``, ``c_alpha=3.2905``) are upstream defaults,
untuned.
"""
from __future__ import annotations

import math
from typing import Any

import numpy as np

_EIGENVALUE_FLOOR = 1e-12


class PCA:
    """Upstream loglizer PCA; see module docstring for adaptation notes."""

    def __init__(self, n_components: float = 0.95, c_alpha: float = 3.2905) -> None:
        self.proj_C: np.ndarray | None = None  # verbatim path only
        self.components: np.ndarray | None = None
        self.n_components = n_components
        self.c_alpha = c_alpha
        self.threshold: float | None = None
        self._resolved_components = 0
        self._dual = False

    def fit(self, X: np.ndarray) -> dict[str, Any]:
        num_instances, num_events = X.shape
        self._dual = num_events > num_instances
        if self._dual:
            sigma, P = self._fit_dual(X, num_instances, num_events)
        else:
            sigma, P, proj_C = self._fit_verbatim(X, num_instances, num_events)
            self.proj_C = proj_C
        self.components = P
        self._resolved_components = int(P.shape[1])
        self.threshold = self._q_statistic_threshold(sigma, self._resolved_components, num_events)
        return {
            "numInstances": num_instances,
            "numEvents": num_events,
            "nComponents": self._resolved_components,
            "qStatisticThreshold": self.threshold,
            "dualPath": self._dual,
        }

    def score(self, X: np.ndarray) -> np.ndarray:
        """Per-row squared prediction error (upstream predict's criterion)."""
        assert self.components is not None, "PCA model needs to be trained before scoring."
        P = self.components
        scores = np.zeros(X.shape[0])
        for i in range(X.shape[0]):
            x = X[i, :]
            if self._dual:
                # ||(I - P P^T) x||^2 == ||x||^2 - ||P^T x||^2 (orthogonal projector)
                projection = np.dot(P.T, x)
                scores[i] = float(np.dot(x, x) - np.dot(projection, projection))
            else:
                assert self.proj_C is not None
                y_a = np.dot(self.proj_C, x)
                scores[i] = np.dot(y_a, y_a)
        return scores

    # -- upstream verbatim path -------------------------------------------------

    def _fit_verbatim(
        self, X: np.ndarray, num_instances: int, num_events: int
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        X_cov = np.dot(X.T, X) / float(num_instances)
        U, sigma, _V = np.linalg.svd(X_cov)
        k = self._select_components(sigma, num_events)
        P = U[:, :k]
        identity = np.identity(num_events, int)
        proj_C = identity - np.dot(P, P.T)
        return sigma, P, proj_C

    # -- computational dual of the verbatim path (see docstring note 4) ---------

    def _fit_dual(self, X: np.ndarray, num_instances: int, num_events: int) -> tuple[np.ndarray, np.ndarray]:
        gram = np.dot(X, X.T) / float(num_instances)
        eigvals, eigvecs = np.linalg.eigh(gram)
        order = np.argsort(eigvals)[::-1]
        eigvals = eigvals[order]
        eigvecs = eigvecs[:, order]
        sigma = np.concatenate([eigvals, np.zeros(num_events - len(eigvals))])
        k = self._select_components(sigma, num_events)
        cols = []
        for i in range(k):
            if eigvals[i] <= _EIGENVALUE_FLOOR:
                break  # rank tail: contributes nothing to the projector
            p = np.dot(X.T, eigvecs[:, i]) / math.sqrt(num_instances * eigvals[i])
            cols.append(p)
        return sigma, np.stack(cols, axis=1) if cols else np.zeros((num_events, 0))

    # -- shared upstream math ----------------------------------------------------

    def _select_components(self, sigma: np.ndarray, num_events: int) -> int:
        if self.n_components >= 1:
            return int(self.n_components)
        total_variance = float(np.sum(sigma))
        variance = 0.0
        chosen = num_events
        for i in range(num_events):
            variance += sigma[i]
            if total_variance and variance / total_variance >= self.n_components:
                chosen = i + 1
                break
        return chosen

    def _q_statistic_threshold(self, sigma: np.ndarray, k: int, num_events: int) -> float | None:
        # Upstream verbatim, guarded against the rank-deficient degenerate case
        # (see module docstring, note 2); not used by the frozen protocol.
        phi = np.zeros(3)
        for i in range(3):
            for j in range(k, num_events):
                phi[i] += np.power(sigma[j], i + 1)
        if phi[0] <= 0 or phi[1] <= 0:
            return None
        h0 = 1.0 - 2 * phi[0] * phi[2] / (3.0 * phi[1] * phi[1])
        if h0 <= 0:
            return None
        return float(
            phi[0]
            * np.power(
                self.c_alpha * math.sqrt(2 * phi[1] * h0 * h0) / phi[0]
                + 1.0
                + phi[1] * h0 * (h0 - 1) / (phi[0] * phi[0]),
                1.0 / h0,
            )
        )
