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
