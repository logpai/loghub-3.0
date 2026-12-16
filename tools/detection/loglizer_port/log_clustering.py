"""D2g: loglizer LogClustering, vendored port (official implementation).

Source: logpai/loglizer ``loglizer/models/LogClustering.py`` (Apache-2.0),
implementing Qingwei Lin et al., "Log Clustering based Problem Identification
for Online Service Systems" (ICSE 2016). The cosine-based distance metric,
complete-linkage hierarchical clustering, representative extraction and the
online-update path are upstream verbatim (scipy for pdist/linkage/fcluster).

Adaptation notes (benchmark specification obligation), none algorithmic:

1. Upstream ``print`` calls stripped; fit diagnostics returned as a dict.
2. ``score(X)`` returns the per-row minimum cluster distance — the exact
   quantity upstream ``predict`` compares against ``anomaly_threshold`` — as
   a continuous score; the frozen protocol derives thresholds from
   fixed-channel control scores only, so the upstream default
   ``anomaly_threshold=0.3`` is carried but unused for verdicts.

Defaults (``max_dist=0.3``, ``anomaly_threshold=0.3``, ``mode='online'``,
``num_bootstrap_samples=1000``) are upstream defaults, untuned. On a training
pool smaller than ``num_bootstrap_samples`` the upstream online path reduces
to pure offline clustering over the whole pool (bootstrap slice == X, no
online remainder).
"""
from __future__ import annotations

from typing import Any

import numpy as np
from numpy import linalg as LA
from scipy.cluster.hierarchy import fcluster, linkage
from scipy.spatial.distance import pdist


class LogClustering:
    """Upstream loglizer LogClustering; see module docstring for notes."""

    def __init__(
        self,
        max_dist: float = 0.3,
        anomaly_threshold: float = 0.3,
        mode: str = "online",
        num_bootstrap_samples: int = 1000,
    ) -> None:
        self.max_dist = max_dist
        self.anomaly_threshold = anomaly_threshold
        self.mode = mode
        self.num_bootstrap_samples = num_bootstrap_samples
        self.representatives: list[np.ndarray] = []
        self.cluster_size_dict: dict[int, int] = {}

    def fit(self, X: np.ndarray) -> dict[str, Any]:
        if self.mode == "offline":
            self._offline_clustering(X)
        elif self.mode == "online":
            # Bootstrapping phase
            if self.num_bootstrap_samples > 0:
                X_bootstrap = X[0 : self.num_bootstrap_samples, :]
                self._offline_clustering(X_bootstrap)
            # Online learning phase
            if X.shape[0] > self.num_bootstrap_samples:
                self._online_clustering(X)
        return {
            "numInstances": int(X.shape[0]),
            "numEvents": int(X.shape[1]),
            "clustersFound": len(self.representatives),
            "mode": self.mode,
        }

    def score(self, X: np.ndarray) -> np.ndarray:
        """Minimum distance to any cluster representative per row."""
        scores = np.zeros(X.shape[0])
        for i in range(X.shape[0]):
            min_dist, _min_index = self._get_min_cluster_dist(X[i, :])
            scores[i] = min_dist
        return scores

    def _offline_clustering(self, X: np.ndarray) -> None:
        p_dist = pdist(X, metric=self._distance_metric)
        Z = linkage(p_dist, "complete")
        cluster_index = fcluster(Z, self.max_dist, criterion="distance")
        self._extract_representatives(X, cluster_index)

    def _extract_representatives(self, X: np.ndarray, cluster_index: np.ndarray) -> None:
        num_clusters = len(set(cluster_index))
        for clu in range(num_clusters):
            clu_idx = np.argwhere(cluster_index == clu + 1)[:, 0]
            self.cluster_size_dict[clu] = clu_idx.shape[0]
            repre_center = np.average(X[clu_idx, :], axis=0)
            self.representatives.append(repre_center)

    def _online_clustering(self, X: np.ndarray) -> None:
        for i in range(self.num_bootstrap_samples, X.shape[0]):
            instance_vec = X[i, :]
            if len(self.representatives) > 0:
                min_dist, clu_id = self._get_min_cluster_dist(instance_vec)
                if min_dist <= self.max_dist:
                    self.cluster_size_dict[clu_id] += 1
                    self.representatives[clu_id] = self.representatives[clu_id] + (
                        instance_vec - self.representatives[clu_id]
                    ) / self.cluster_size_dict[clu_id]
                    continue
            self.cluster_size_dict[len(self.representatives)] = 1
            self.representatives.append(instance_vec)

    def _distance_metric(self, x1: np.ndarray, x2: np.ndarray) -> float:
        norm = LA.norm(x1) * LA.norm(x2)
        distance = 1 - np.dot(x1, x2) / (norm + 1e-8)
        if distance < 1e-8:
            distance = 0
        return float(distance)

    def _get_min_cluster_dist(self, instance_vec: np.ndarray) -> tuple[float, int]:
        min_index = -1
        min_dist = float("inf")
        for i in range(len(self.representatives)):
            cluster_rep = self.representatives[i]
            dist = self._distance_metric(instance_vec, cluster_rep)
            if dist < 1e-8:
                min_dist = 0
                min_index = i
                break
            elif dist < min_dist:
                min_dist = dist
                min_index = i
        return min_dist, min_index
