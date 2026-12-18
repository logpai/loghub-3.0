"""Unit tests for the benchmark specification derived-metrics engine and experiment IO."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmark.detection.derive_metrics import (
    average_precision,
    best_f1,
    derive,
    holm_adjust,
    mcnemar_exact,
    threshold_at_fpr,
)
from benchmark.detection.experiment_io import ExperimentDir


class TestThresholds:
    def test_zero_fpr_is_max_control(self) -> None:
        assert threshold_at_fpr([1.0, 5.0, 3.0], 0.0) == 5.0

    def test_five_percent_quantile_matches_harness_formula(self) -> None:
        controls = [float(i) for i in range(20)]  # 0..19
        assert threshold_at_fpr(controls, 0.05) == controls[min(int(0.95 * 20), 19)]


class TestAveragePrecision:
    def test_perfect_separation_is_one(self) -> None:
        assert average_precision([10.0, 9.0], [1.0, 0.5]) == 1.0

    def test_reverse_separation_below_half(self) -> None:
        ap = average_precision([1.0, 0.5], [10.0, 9.0])
        assert ap < 0.5

    def test_known_hand_computed_value(self) -> None:
        # ranking 9(P), 8(N), 7(P): recall steps at the two positives
        # contribute 0.5*1 + 0.5*(2/3) = 5/6 (sklearn-consistent)
        assert abs(average_precision([9.0, 7.0], [8.0]) - (0.5 + 1 / 3)) < 1e-9

    def test_ties_cut_as_one_group(self) -> None:
        # tie group {5.0: 1 case, 1 control} then lower controls: case admitted at group precision 1/2
        ap = average_precision([5.0], [5.0, 1.0, 1.0])
        assert abs(ap - 0.5) < 1e-9


class TestMcNemarHolm:
    def test_discordant_zero_is_one(self) -> None:
        assert mcnemar_exact(0, 0) == 1.0

    def test_extreme_imbalance_is_small(self) -> None:
        assert mcnemar_exact(20, 0) < 1e-4

    def test_symmetric_discordance_is_one(self) -> None:
        assert mcnemar_exact(5, 5) == 1.0

    def test_holm_is_monotone_and_capped(self) -> None:
        adjusted = holm_adjust({"a": 0.001, "b": 0.02, "c": 0.5})
        assert adjusted["a"] <= adjusted["b"] <= adjusted["c"] <= 1.0
        assert adjusted["a"] == pytest.approx(0.003)  # 3 * 0.001
        assert adjusted["c"] == pytest.approx(0.5)


class TestBestF1Diagnostic:
    def test_flags_diagnostic_only(self) -> None:
        result = best_f1([3.0, 2.0], [1.0, 0.0])
        assert result["diagnosticOnly"] is True
        assert result["f1"] == 1.0

    def test_empty_cases(self) -> None:
        assert best_f1([], [1.0])["f1"] == 0.0


def _write_experiment(tmp_path: Path, rows: list[dict], labels: dict | None = None) -> Path:
    config = {
        "family": "test",
        "methods": ["m1", "m2"],
        "bootstrapRounds": 50,
        "bootstrapSeed": 20261119,
        "fprGrid": [0.0, 0.01, 0.05],
    }
    exp = ExperimentDir(tmp_path, "test-exp", config, {"metadataSha256": "0" * 64})
    for row in rows:
        exp.write_score_row(row)
    exp.write_labels(labels or {"s1": {"cwe": ["CWE-1"], "category": "cat"}, "s2": {"cwe": ["CWE-2"], "category": "cat"}})
    exp.close()
    return exp.path


class TestDeriveEndToEnd:
    def test_scores_only_recompute_and_output_files(self, tmp_path: Path) -> None:
        rows = []
        # scenario s1: 2 vulnerable windows high scores, 2 controls low
        for instance, channel, score in [
            ("v1", "current", 9.0),
            ("v2", "current", 8.0),
            ("c1", "referenceFixed", 1.0),
            ("c2", "referenceFixed", 2.0),
            ("v3", "current", 7.0),
            ("c3", "referenceFixed", 3.0),
        ]:
            rows.append(
                {
                    "instanceId": instance,
                    "scenarioId": "s1" if instance in ("v1", "v2", "c1", "c2") else "s2",
                    "round": 1,
                    "channel": channel,
                    "component": "comp",
                    "markers": {},
                    "scores": {"m1": score, "m2": score - 1.0, "floor": 1.0},
                }
            )
        exp_dir = _write_experiment(tmp_path, rows)
        full = derive(exp_dir)
        assert (exp_dir / "metrics" / "full.json").exists()
        assert (exp_dir / "metrics" / "headline.md").exists()
        assert full["methods"]["m1"]["scenariosDetected"] >= 1
        # m1 controls are 1.0/2.0/3.0 -> the zero-FP threshold is their max
        assert full["methods"]["m1"]["thresholds"]["fpr0.00"] == 3.0
        # m1 perfect separation -> AP 1.0
        assert full["methods"]["m1"]["prAuc"] == 1.0
        assert len(full["pairwise"]) == 1
        assert "aggregations" in full and full["aggregations"]["cwe"]

    def test_non_numeric_score_keys_are_skipped_not_crashed(self, tmp_path: Path) -> None:
        # regression: the legacy statistical rows carried a string instanceId
        # inside the scores dict; derive must ignore it, not float() it
        rows = [
            {
                "instanceId": "v1",
                "scenarioId": "s1",
                "round": 1,
                "channel": "current",
                "component": "comp",
                "markers": {},
                "scores": {"m1": 5.0, "instanceId": "9d90c7b5-26e3-488c-8ea7-5047121c8707"},
            },
            {
                "instanceId": "c1",
                "scenarioId": "s1",
                "round": 1,
                "channel": "referenceFixed",
                "component": "comp",
                "markers": {},
                "scores": {"m1": 1.0, "instanceId": "aaaa1111-2222-3333-4444-555555555555"},
            },
        ]
        exp_dir = _write_experiment(tmp_path, rows)
        full = derive(exp_dir)
        assert "instanceId" not in full["methods"]
        assert full["methods"]["m1"]["auc"] == 1.0

    def test_append_only_guard(self, tmp_path: Path) -> None:
        _write_experiment(tmp_path, [])
        with pytest.raises(FileExistsError):
            ExperimentDir(tmp_path, "test-exp", {})

    def test_manifest_hashes_every_file(self, tmp_path: Path) -> None:
        exp_dir = _write_experiment(tmp_path, [])
        manifest = json.loads((exp_dir / "MANIFEST.json").read_text(encoding="utf-8"))
        names = set(manifest["files"])
        assert {"config.json", "scores.jsonl", "labels.json", "environment.json", "timings.json"} <= names
