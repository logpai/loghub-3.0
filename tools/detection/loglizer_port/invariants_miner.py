"""D2f: loglizer InvariantsMiner, vendored port (official implementation).

Source: logpai/loglizer ``loglizer/models/InvariantsMiner.py`` (Apache-2.0),
implementing Jian-Guang Lou et al., "Mining Invariants from Console Logs for
System Problem Detection" (USENIX ATC 2010). The invariant-space estimation,
the Apriori-style candidate join/prune search, the eigenvector theta
computation and the integer scaling validity check are upstream verbatim.

Adaptation notes (benchmark specification obligation), none algorithmic:

1. Upstream ``print`` calls stripped; fit diagnostics returned as a dict.
2. ``score(X)`` returns the upstream ``predict`` quantity ``y_sum`` (sum of
   absolute invariant violations over the mined set) as a continuous score;
   upstream's binary verdict is ``y_sum > 1e-6``, which the frozen protocol
   replaces with thresholds derived from fixed-channel control scores only.
3. ``longest_invarant`` (upstream default ``None`` = unbounded search depth):
   the corpus run passes a cap because this corpus's template vocabulary is
   orders of magnitude larger than HDFS's ~30 event types and the candidate
   join is combinatorial in the vocabulary; the cap restricts search depth
   only, not the validity criterion. The cap value is recorded in the run
   summary.
4. The mutable default ``scale_list=[1, 2, 3]`` became ``None`` -> default
   (repo lint policy); semantics identical.

Defaults (``percentage=0.98``, ``epsilon=0.5``, ``scale_list=[1, 2, 3]``) are
upstream defaults, untuned.
"""
from __future__ import annotations

from itertools import combinations
from typing import Any

import numpy as np


class InvariantsMiner:
    """Upstream loglizer InvariantsMiner; see module docstring for notes."""

    def __init__(
        self,
        percentage: float = 0.98,
        epsilon: float = 0.5,
        longest_invarant: int | None = None,
        scale_list: list[int] | None = None,
    ) -> None:
        self.percentage = percentage
        self.epsilon = epsilon
        self.longest_invarant = longest_invarant
        self.scale_list = scale_list if scale_list is not None else [1, 2, 3]
        self.invariants_dict: dict[tuple[int, ...], list[int]] | None = None
        self.invariant_space_dim = 0

    def fit(self, X: np.ndarray) -> dict[str, Any]:
        invar_dim = self._estimate_invarant_space(X)
        self.invariant_space_dim = invar_dim
        self._invariants_search(X, invar_dim)
        return {
            "numInstances": int(X.shape[0]),
            "numEvents": int(X.shape[1]),
            "invariantSpaceDim": invar_dim,
            "invariantsMined": len(self.invariants_dict or {}),
            "longestInvarantCap": self.longest_invarant,
        }

    def score(self, X: np.ndarray) -> np.ndarray:
        """Sum of absolute invariant violations per row (upstream y_sum)."""
        assert self.invariants_dict is not None, "model needs to be trained first"
        y_sum = np.zeros(X.shape[0])
        for cols, theta in self.invariants_dict.items():
            y_sum += np.fabs(np.dot(X[:, list(cols)], np.array(theta)))
        return y_sum

    def _estimate_invarant_space(self, X: np.ndarray) -> int:
        covariance_matrix = np.dot(X.T, X)
        U, _sigma, _V = np.linalg.svd(covariance_matrix)  # SVD decomposition
        num_instances, num_events = X.shape
        r = 0
        for i in range(num_events - 1, -1, -1):
            zero_count = int(sum(abs(np.dot(X, U[:, i])) < self.epsilon))
            if zero_count / float(num_instances) < self.percentage:
                break
            r += 1
        return r

    def _invariants_search(self, X: np.ndarray, r: int) -> None:
        num_events = X.shape[1]
        invariants_dict: dict[tuple[int, ...], list[int]] = {}
        search_space: list[list[int]] = []

        init_cols = sorted([[item] for item in range(num_events)])
        for col in init_cols:
            search_space.append(col)
        init_col_list = init_cols[:]
        for col in init_cols:
            if np.count_nonzero(X[:, col]) == 0:
                invariants_dict[tuple(col)] = [1]
                search_space.remove(col)
                init_col_list.remove(col)

        item_list = init_col_list
        length = 2
        flag_break_loop = False
        while len(item_list) != 0:
            if self.longest_invarant and len(item_list[0]) >= self.longest_invarant:
                break
            joined_item_list = self._join_set(item_list, length)
            for items in joined_item_list:
                if self._check_candi_valid(items, length, search_space):
                    search_space.append(items)
            item_list = []
            for item in joined_item_list:
                if tuple(item) in invariants_dict:
                    continue
                if item not in search_space:
                    continue
                if not self._check_candi_valid(tuple(item), length, search_space) and length > 2:
                    search_space.remove(item)
                    continue  # an item must be superset of all other subitems in searchSpace
                validity, scaled_theta = self._check_invar_validity(X, item)
                if validity:
                    self._prune(list(invariants_dict.keys()), set(item), search_space)
                    invariants_dict[tuple(item)] = [int(x) for x in scaled_theta.tolist()]
                    search_space.remove(item)
                else:
                    item_list.append(item)
                if len(invariants_dict) >= r:
                    flag_break_loop = True
                    break
            if flag_break_loop:
                break
            length += 1
        self.invariants_dict = invariants_dict

    def _compute_eigenvector(self, X: np.ndarray) -> tuple[np.ndarray, bool]:
        flag_contain_zero = False
        dot_result = np.dot(X.T, X)
        U, _S, _V = np.linalg.svd(dot_result)
        min_vec = U[:, -1]
        count_zero = int(sum(np.fabs(min_vec) < 1e-6))
        if count_zero != 0:
            flag_contain_zero = True
        return min_vec, flag_contain_zero

    def _check_invar_validity(self, X: np.ndarray, selected_columns: list[int]) -> tuple[bool, np.ndarray]:
        sub_matrix = X[:, selected_columns]
        inst_num = X.shape[0]
        validity = False
        min_theta, flag_contain_zero = self._compute_eigenvector(sub_matrix)
        abs_min_theta = [np.fabs(it) for it in min_theta]
        if flag_contain_zero:
            return validity, np.array([])
        scaled_theta = np.array([])
        for i in self.scale_list:
            min_index = int(np.argmin(abs_min_theta))
            scale = float(i) / min_theta[min_index]
            scaled_theta = np.array([round(item * scale) for item in min_theta])
            scaled_theta[min_index] = i
            scaled_theta = scaled_theta.T
            if 0 in np.fabs(scaled_theta):
                continue
            dot_submat_theta = np.dot(sub_matrix, scaled_theta)
            count_zero = 0
            for j in dot_submat_theta:
                if np.fabs(j) < 1e-8:
                    count_zero += 1
            if count_zero >= self.percentage * inst_num:
                validity = True
                break
        return validity, scaled_theta

    def _prune(self, valid_cols: list[tuple[int, ...]], new_item_set: set[int], search_space: list[list[int]]) -> None:
        if len(valid_cols) == 0:
            return
        for se in valid_cols:
            intersection = set(se) & new_item_set
            if len(intersection) == 0:
                continue
            union = set(se) | new_item_set
            for item in list(intersection):
                diff = sorted(list(union - set([item])))
                if diff in search_space:
                    search_space.remove(diff)

    def _join_set(self, item_list: list[list[int]], length: int) -> list[list[int]]:
        set_len = len(item_list)
        return_list: list[list[int]] = []
        for i in range(set_len):
            for j in range(i + 1, set_len):
                i_set = set(item_list[i])
                j_set = set(item_list[j])
                if len(i_set.union(j_set)) == length:
                    joined = sorted(list(i_set.union(j_set)))
                    if joined not in return_list:
                        return_list.append(joined)
        return_list = sorted(return_list)
        return return_list

    def _check_candi_valid(self, item: tuple[int, ...] | list[int], length: int, search_space: list[list[int]]) -> bool:
        for sub_item in combinations(item, length - 1):
            if sorted(list(sub_item)) not in search_space:
                return False
        return True
