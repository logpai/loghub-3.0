"""Small offline examples for the reader-facing evaluation API."""

from collections import Counter
from pathlib import Path
import sys

import pytest
import yaml

from benchmark import evaluation as ev
import evaluate as cli
from benchmark.detection.breakdown import LOUD_SCENARIOS, NON_NETWORKED, table4_breakdown
from benchmark.detection.d1_template_diff import DEFAULT_EXCLUDED_SERVICES


@pytest.mark.parametrize("args", [[], ["--all"]])
def test_command_reads_all_log_messages(monkeypatch, tmp_path, args):
    calls = []

    def record(score, **kwargs):
        assert score({"a": ["one", "two"], "b": ["three"]}) == 3
        calls.append(kwargs)
        return {}

    monkeypatch.setattr(cli, "evaluate", record)
    monkeypatch.setattr(cli, "print_report", lambda report: None)
    monkeypatch.setattr(sys, "argv", ["evaluate.py", "--cache-dir", str(tmp_path), *args])
    cli.main()
    assert len(calls) == 1
    assert calls[0]["inputs"] == "logs"
    assert calls[0]["all_conditions"] is True
    assert calls[0]["cache_dir"] == str(tmp_path)


def test_metrics_use_all_combinations_and_strict_cutoffs():
    # The positive tie with the strongest control is a miss at zero false positives.
    report = ev._metrics([(4, 3), (3, 1)], threshold=3, scenarios=["a", "b"])
    assert report["auroc"] == 0.875
    assert report["recall_at_zero_fp"] == 0.5
    assert report["f1"] == pytest.approx(2 / 3)
    assert report["fpr"] == 0
    report = ev._metrics([(1, 1), (1, 1)], threshold=0, scenarios=["a", "b"])
    assert report["auroc"] == 0.5 and report["hits"] == 0
    assert report["fpr"] == 1


@pytest.fixture
def tables(monkeypatch):
    runs = []
    services = []
    for split, role, count in [
        ("base", "exploited", 2),
        ("base", "blocked", 1),
        ("faults", "fault", 3),
        ("faults", "sham", 4),
    ]:
        run = dict(split=split, scenario="same", round=1, role=role)
        runs.append(
            {**run, "component": "example", "version": "hidden", "source_revision": "hidden"}
        )
        for name in ("app", "integration", "otel-collector"):
            services.append(
                dict(
                    **run,
                    service=name,
                    trigger_log_lines=count if name == "app" else 1,
                    log_lines=999,
                )
            )
    monkeypatch.setattr(ev, "load_runs", lambda: runs)
    monkeypatch.setattr(ev, "load_services", lambda: services)
    monkeypatch.setattr(
        ev, "manifest", lambda: {"splits": {"base": {"runs": 2}, "faults": {"runs": 2}}}
    )
    return runs, services


def test_independent_runs_and_fault_labels(tables, monkeypatch, capsys):
    monkeypatch.setattr(ev, "_recordings", lambda *_: pytest.fail("Unexpected download"))
    seen = []

    def score(counts):
        assert list(counts) == ["app", "integration"]
        seen.append(counts["app"])
        return counts["app"]

    report = ev.evaluate(score, threshold=2)
    assert sorted(seen) == [1, 2]
    assert list(report) == ["base"]
    seen.clear()
    extended = ev.evaluate(score, threshold=2, all_conditions=True)
    assert extended["base"] == report["base"]
    report = extended
    assert sorted(seen) == [1, 2, 3, 4]
    assert report["base"]["auroc"] == report["base"]["recall_at_zero_fp"] == 1
    assert report["faults"]["auroc"] == report["faults"]["recall_at_zero_fp"] == 0
    ev.print_report(report)
    output = capsys.readouterr().out
    assert "Evaluated 4 runs across 2 pairs" in output
    assert all(
        s in output
        for s in ("AUROC", "Recall@0FP", "F1", "FPR", "Default benchmark", "Injected faults")
    )


def test_raw_log_windows_match_counts(tables, monkeypatch, tmp_path):
    class Dataset:
        def iter_instances(self):
            return iter(self.rows)

        def evidence_dir(self, uid):
            return tmp_path / uid

    datasets = {}
    for row in tables[0]:
        split, uid = row["split"], row["role"]
        if split not in datasets:
            datasets[split] = Dataset()
            datasets[split].rows = []
        datasets[split].rows.append(
            dict(
                instanceId=uid,
                scenarioId=row["scenario"],
                round=row["round"],
                role=uid,
                markers={
                    "TRIGGER_START": "2026-01-01T00:00:01Z",
                    "TRIGGER_END": "2026-01-01T00:00:02Z",
                },
            )
        )
        logs = tmp_path / uid / "logs"
        logs.mkdir(parents=True)
        count = next(r["trigger_log_lines"] for r in tables[1] if r["role"] == uid)
        (logs / "app.log").write_text(
            "2026-01-01T00:00:00Z before\n"
            + "2026-01-01T00:00:01Z message\n" * (count - 1)
            + "2026-01-01T00:00:02Z message\n"
            + "2026-01-01T00:00:03Z after\nno timestamp\n"
        )
        (logs / "integration.log").write_text("2026-01-01T00:00:01Z client\n")
    monkeypatch.setattr(ev.Loghub3Dataset, "open_all", lambda **_: datasets)

    def score(logs):
        assert list(logs) == ["app", "integration"] and set(logs["app"]) == {"message"}
        assert logs["integration"] == ["client"]
        return len(logs["app"])

    assert ev.evaluate(score, inputs="logs", threshold=1) == ev.evaluate(
        lambda counts: counts["app"], threshold=1
    )
    tables[1][0]["trigger_log_lines"] += 1
    with pytest.raises(ValueError, match="disagrees"):
        ev.evaluate(score, inputs="logs")


def test_reject_bad_inputs(tables):
    with pytest.raises(ValueError, match="finite"):
        ev.evaluate(lambda _: float("nan"))
    with pytest.raises(ValueError, match="threshold"):
        ev.evaluate(lambda _: 0, threshold=float("inf"))
    tables[0].pop()
    with pytest.raises(ValueError, match="Incomplete"):
        ev.evaluate(lambda _: 1)


def test_automatic_cutoff_uses_all_controls_within_the_condition():
    pairs = [(7, 10), (8, 11), (12, 2), (6, 1)]
    scenarios = ["A", "A", "B", "B"]
    result = ev._metrics(pairs, None, scenarios=scenarios)
    assert result["threshold_mode"] == "global"
    assert result["fpr"] == 0
    assert result["f1"] == pytest.approx(2 / 5)
    assert result["recall_at_zero_fp"] == 0.25
    assert result["zero_fp_threshold"] == 11
    fixed = ev._metrics(pairs, 8, scenarios=scenarios)
    assert fixed["threshold_mode"] == "fixed"
    assert fixed["f1"] == pytest.approx(2 / 7)
    for metric in ("auroc", "recall_at_zero_fp", "recall_at_five_fp", "hits"):
        assert fixed[metric] == result[metric]


def test_paper_cutoffs_use_zero_based_index_and_strict_comparison():
    pairs = [(score, i) for i, score in enumerate([120, 119, 115, 114] + [0] * 116)]
    result = ev._metrics(pairs, None, scenarios=[i // 3 for i in range(120)])
    assert result["zero_fp_threshold"] == 119
    assert result["five_fp_threshold"] == result["threshold"] == 114
    assert result["recall_at_zero_fp"] == 1 / 120
    assert result["recall_at_five_fp"] == 3 / 120
    assert result["fpr"] == 5 / 120
    assert result["f1"] == pytest.approx(6 / 128)


def test_three_round_rule_and_threshold_ties():
    pairs = [(4, 2), (3, 2), (2, 2), (4, 2), (2, 2), (1, 2)]
    report = ev._metrics(pairs, None, scenarios=["a", "a", "a", "b", "b", "b"])
    assert report["hits"] == 3
    assert report["scenarios_at_zero_fp"] == 1
    assert report["scenarios"] == 2


def test_boolean_detector_uses_its_own_decisions(tables, capsys):
    report = ev.evaluate(lambda counts: counts["app"] >= 2, all_conditions=True)
    assert report["base"]["threshold_mode"] == "boolean"
    assert report["base"]["f1"] == 1
    assert report["faults"]["fpr"] == 1
    assert report["faults"]["f1"] == pytest.approx(2 / 3)
    assert report["faults"]["auroc"] == 0.5
    assert report["faults"]["recall_at_zero_fp"] == 0
    ev.print_report(report)
    assert "True/False" in capsys.readouterr().out
    with pytest.raises(TypeError, match="consistently"):
        ev.evaluate(lambda counts: True if counts["app"] == 1 else 3.0)


def test_automatic_evaluation_returns_all_four_metrics(tables, capsys):
    runs, services = tables
    for row in runs + services:
        row["split"] = "base"
        if row["role"] in ("fault", "sham"):
            row["scenario"] = "different"
            row["role"] = "exploited" if row["role"] == "fault" else "blocked"
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(ev, "manifest", lambda: {"splits": {"base": {"runs": 4}}})
        report = ev.evaluate(lambda counts: counts["app"])
    assert {"auroc", "f1", "fpr", "recall_at_zero_fp"} <= set(report["base"])
    ev.print_report(report)
    assert "global 5% cutoff" in capsys.readouterr().out


def test_paper_groups_match_release_catalog():
    root = Path(__file__).resolve().parents[2]
    plan = yaml.safe_load((root / "atrium" / "security-lab/triggerability-plan.yaml").read_text())
    labels = {s["id"]: s.get("executionPath") for s in plan["spec"]["scenarios"]}
    assert {
        k for k, path in labels.items() if path in ("native-library-worker", "build-time")
    } == NON_NETWORKED
    assert ev._EXCLUDED == DEFAULT_EXCLUDED_SERVICES
    assert len(labels) == 40 and len(labels.keys() - NON_NETWORKED) == 34
    assert len(set(LOUD_SCENARIOS) & labels.keys()) == 10
    runs = ev.load_runs()
    assert len(runs) == 698
    base = [r for r in runs if r["split"] == "base"]
    assert len(base) == 240 and len({r["component"] for r in base}) == 27
    assert Counter((r["scenario"], r["role"]) for r in base) == {
        (name, role): 3 for name in labels for role in ("exploited", "blocked")
    }


def test_network_reuses_global_threshold_and_components_have_their_own():
    quiet = next(iter(NON_NETWORKED - set(LOUD_SCENARIOS)))
    loud = next(iter(set(LOUD_SCENARIOS) - NON_NETWORKED))
    result = table4_breakdown([(10, 10), (9, 1)], [quiet, loud], {quiet: "x", loud: "y"}, 10)
    assert result["network_recall_at_zero_fp"] == 0
    assert result["component_recall_at_zero_fp"] == 0.5
    assert result["component_lift"] == 0.25
    assert result["within_component_auroc"] == 0.75
    assert result["loud_pr_auc"] == 1 and result["quiet_pr_auc"] == 0.5


def test_all_conditions_keep_default_order_and_results(capsys):
    seen = []

    def score(counts):
        seen.append(sum(counts.values()))
        return seen[-1]

    report = ev.evaluate(score)
    assert len(seen) == 240
    assert list(report) == ["base"] and report["base"]["scenarios"] == 40
    expected = seen.copy()
    seen.clear()
    extended = ev.evaluate(score, all_conditions=True)
    assert seen[:240] == expected and len(seen) == 698
    assert report["base"] == extended["base"]
    assert {k: v["runs"] for k, v in extended.items()} == {
        "base": 240,
        "traces": 90,
        "live": 80,
        "faults": 216,
        "matched": 72,
    }
    ev.print_report(report)
    output = capsys.readouterr().out
    assert (
        "Default benchmark details (240 runs)" in output and "240 runs across 120 pairs" in output
    )
    assert "paper" not in output.lower() and "Table 4" not in output
    assert "Injected faults" not in output
