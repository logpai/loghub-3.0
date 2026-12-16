"""Offline checks for the public scenario catalog."""

import csv

import pytest

from tools.defect_lab.runner import (
    CATALOG_DIR,
    ROOT,
    DefectLabError,
    load_yaml,
    validate_manifest,
)


def test_every_recording_has_a_matching_manifest():
    with (ROOT / "data/runs.csv").open() as source:
        scenarios = {(r["scenario"], r["component"]) for r in csv.DictReader(source)}
    assert len(scenarios) == 40
    for name, component in scenarios:
        doc = load_yaml(CATALOG_DIR / f"{name}.yaml")
        assert doc["metadata"]["id"] == name
        assert doc["spec"]["component"] == component


def test_unknown_operation_fails_validation():
    with (ROOT / "data/runs.csv").open() as source:
        name = next(csv.DictReader(source))["scenario"]
    path = CATALOG_DIR / f"{name}.yaml"
    doc = load_yaml(path)
    validate_manifest(doc, path)
    doc["spec"]["trigger"]["operation"] = "unrecorded"
    with pytest.raises(DefectLabError):
        validate_manifest(doc, path)


def test_offline_expectations_and_isolated_state(tmp_path):
    import time

    from tools.defect_lab import testing
    from tools.defect_lab.executors import ExecutionContext
    from tools.defect_lab.runner import _evaluate_expectations

    expectation = {
        "observables": [{"name": "invocation_count", "condition": "equals", "value": "1"}]
    }
    for side in ("current", "referenceFixed"):
        work = tmp_path / side
        work.mkdir()
        context = ExecutionContext(
            scenario_id="isolation",
            channel=side,
            fixture={},
            trigger={},
            state_dir=work,
            deadline_epoch=time.time() + 10,
            max_output_bytes=4096,
            allowed_hosts=frozenset(),
        )
        for expected in ("passed", "failed"):
            result = testing.test_state_counter(context)
            assert _evaluate_expectations(expectation, result.observables)[0]["status"] == expected
