"""Read and validate the recorded scenario catalog without deploying any systems."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from .schema import validate as validate_against_schema

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "contracts" / "experiments"
CATALOG_DIR = ROOT / "security-lab" / "catalog"
PLAN_PATH = ROOT / "security-lab" / "triggerability-plan.yaml"
DEFECT_CATALOG_PATH = ROOT / "security-lab" / "expected-vulnerabilities.yaml"
LOCK_PATH = ROOT / "third_party" / "versions.lock.yaml"
RUN_ROOT = ROOT / ".runtime" / "defect-runs"
FIXTURE_MAX_BYTES = 16384
CLEANUP_ASSERTIONS = {
    "state-directory-removed",
    "run-directory-contains-only-evidence",
    "executor-reports-scenario-state-removed",
}
_BUILTIN_REDACTIONS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9]{8,}"),
)
_REDACTED = "[REDACTED]"


class DefectLabError(RuntimeError):
    """Raised for validation, approval, isolation, or evidence failures."""


def load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise DefectLabError(f"expected a YAML object: {path}")
    return value


def load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def validate_document(value: dict[str, Any], schema_name: str) -> list[str]:
    return validate_against_schema(value, load_schema(schema_name))


def _redact(text: str, manifest: dict[str, Any]) -> str:
    patterns = [
        _BUILTIN_REDACTIONS,
        manifest.get("spec", {}).get("redaction", {}).get("patterns", []),
    ]
    for group in patterns:
        for pattern in group:
            text = (
                pattern.sub(_REDACTED, text)
                if isinstance(pattern, re.Pattern)
                else re.sub(pattern, _REDACTED, text)
            )
    return text


def validate_manifest(manifest: dict[str, Any], manifest_path: Path | None = None) -> None:
    errors = validate_document(manifest, "defect-scenario.schema.json")
    if errors:
        raise DefectLabError("invalid defect scenario manifest: " + "; ".join(errors[:8]))
    spec = manifest["spec"]
    unknown_assertions = [
        expression
        for expression in spec["cleanup"]["assertions"]
        if expression not in CLEANUP_ASSERTIONS
    ]
    if unknown_assertions:
        raise DefectLabError(f"unsupported cleanup assertions: {unknown_assertions}")
    for pattern in spec["redaction"]["patterns"]:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise DefectLabError(f"invalid redaction pattern {pattern!r}: {exc}") from exc
    if spec["controlChannel"] in spec["affectedChannels"]:
        raise DefectLabError("controlChannel must not appear in affectedChannels")
    if (
        spec["safetyClass"] in {"disruptive", "build-time"}
        and spec["approvalPolicy"] != "explicit-approval"
    ):
        raise DefectLabError(
            f"safetyClass {spec['safetyClass']} requires approvalPolicy explicit-approval"
        )
    if spec["safetyClass"] == "build-time" and spec["executionPath"] != "build-time":
        raise DefectLabError("build-time scenarios must use the build-time execution path")
    recorded = load_yaml(ROOT / "security-lab" / "recorded-operations.yaml")
    expected = recorded.get(manifest["metadata"]["id"])
    if expected != [spec["executor"], spec["trigger"]["operation"]]:
        raise DefectLabError("operation does not match the recorded scenario")
    declared = set(spec["observables"])
    for side in ("vulnerableExpectation", "fixedExpectation"):
        for entry in spec[side]["observables"]:
            if entry["name"] not in declared:
                raise DefectLabError(
                    f"expectation observable {entry['name']!r} is not declared in spec.observables"
                )
    runtime = spec.get("runtime") or {}
    for entry in runtime.get("logObservables") or []:
        if entry["name"] not in declared:
            raise DefectLabError(
                f"log observable {entry['name']!r} is not declared in spec.observables"
            )
        try:
            re.compile(entry["pattern"])
        except re.error as exc:
            raise DefectLabError(
                f"invalid log observable pattern {entry['pattern']!r}: {exc}"
            ) from exc
        if entry["service"] not in (runtime.get("logServices") or []):
            raise DefectLabError(
                f"log observable service {entry['service']!r} is not declared in runtime.logServices"
            )
    if len(json.dumps(spec["fixture"]["data"], sort_keys=True).encode("utf-8")) > FIXTURE_MAX_BYTES:
        raise DefectLabError(f"fixture.data exceeds the {FIXTURE_MAX_BYTES} byte bound")
    if manifest.get("metadata", {}).get("labels", {}).get("purpose") == "synthetic-demonstration":
        return
    runtime = spec.get("runtime") or {}
    if (
        runtime.get("mode", "synthetic") == "single-target-profile"
        and spec["component"] not in load_yaml(LOCK_PATH)["spec"]["components"]
    ):
        raise DefectLabError(
            "single-target-profile runtime requires a component in the deployment lock"
        )
    lock = load_yaml(LOCK_PATH)
    if spec["component"] not in lock["spec"]["components"]:
        raise DefectLabError(f"component is not in the deployment lock: {spec['component']}")
    plan = load_yaml(PLAN_PATH)
    entry = next(
        (item for item in plan["spec"]["scenarios"] if item["id"] == manifest["metadata"]["id"]),
        None,
    )
    if entry is None:
        raise DefectLabError("scenario id is not present in security-lab/triggerability-plan.yaml")
    if entry["component"] != spec["component"]:
        raise DefectLabError(
            f"manifest component {spec['component']!r} differs from the planned "
            f"{entry['component']!r}"
        )
    if set(entry["defectRefs"]) != set(spec["defectRefs"]):
        raise DefectLabError("manifest defectRefs differ from the planned defect references")
    if entry["artifactStatus"] == "verified":
        catalog = load_yaml(DEFECT_CATALOG_PATH)
        known = {
            record["bugRef"]
            for record in catalog["spec"]["records"]
            if record["component"] == spec["component"]
        }
        # The catalog keys canonical advisories (CVE/MDEV/GH-*); GHSA aliases
        # in the plan do not all appear as catalog records.
        if not set(spec["defectRefs"]) & known:
            raise DefectLabError(
                f"no defect reference matches the expected-defect catalog records: {sorted(known)}"
            )


def resolve_scenario(reference: str) -> Path:
    candidate = Path(reference)
    if candidate.suffix in {".yaml", ".yml"}:
        return candidate.resolve()
    manifest_path = CATALOG_DIR / f"{reference}.yaml"
    if not manifest_path.exists():
        raise DefectLabError(f"scenario is not in the catalog: {reference}")
    return manifest_path.resolve()


def catalog_report() -> dict[str, Any]:
    plan = load_yaml(PLAN_PATH)
    plan_errors = validate_document(plan, "triggerability-plan.schema.json")
    scenarios = plan["spec"]["scenarios"]
    category_counts = Counter(str(item["category"]) for item in scenarios)
    category_product_counts = {
        category: len(
            {str(item["component"]) for item in scenarios if item["category"] == category}
        )
        for category in ("traditional-supporting", "llm-agent-application")
    }
    if category_product_counts != {"traditional-supporting": 14, "llm-agent-application": 13}:
        plan_errors.append(
            f"category product counts must be traditional-supporting 14 and llm-agent-application 13, got {category_product_counts}"
        )
    planned_ids = {str(item["id"]) for item in scenarios}
    catalog_errors: list[str] = []
    entries: list[dict[str, Any]] = []
    for item in scenarios:
        manifest_path = CATALOG_DIR / f"{item['id']}.yaml"
        manifest_present = manifest_path.exists()
        executor: str | None = None
        if manifest_present:
            try:
                manifest = load_yaml(manifest_path)
                validate_manifest(manifest, manifest_path)
                executor = str(manifest["spec"]["executor"])
            except DefectLabError as exc:
                catalog_errors.append(f"{item['id']}: {exc}")
        entries.append(
            {
                "id": item["id"],
                "component": item["component"],
                "category": item["category"],
                "safetyClass": item["safetyClass"],
                "executionPath": item["executionPath"],
                "artifactStatus": item["artifactStatus"],
                "runtimeStatus": item["runtimeStatus"],
                "reachabilityStatus": item["reachabilityStatus"],
                "differentialStatus": item["differentialStatus"],
                "decision": item["decision"],
                "manifestPresent": manifest_present,
                "operationRecorded": executor is not None,
                "executor": executor,
            }
        )
    demonstrations: list[dict[str, Any]] = []
    if CATALOG_DIR.exists():
        for manifest_path in sorted(CATALOG_DIR.glob("*.yaml")):
            manifest = load_yaml(manifest_path)
            if (
                manifest.get("metadata", {}).get("labels", {}).get("purpose")
                != "synthetic-demonstration"
            ):
                continue
            try:
                validate_manifest(manifest, manifest_path)
            except DefectLabError as exc:
                catalog_errors.append(f"{manifest_path.name}: {exc}")
                continue
            demonstrations.append(
                {
                    "id": manifest["metadata"]["id"],
                    "executor": manifest["spec"]["executor"],
                    "safetyClass": manifest["spec"]["safetyClass"],
                }
            )
    coverage_gaps = sorted(
        item["id"] for item in scenarios if not (CATALOG_DIR / f"{item['id']}.yaml").exists()
    )
    return {
        "planValid": not plan_errors,
        "planErrors": plan_errors,
        "expectedProducts": plan["spec"]["expectedProducts"],
        "expectedScenarios": plan["spec"]["expectedScenarios"],
        "categoryCounts": {
            "traditional-supporting": category_counts["traditional-supporting"],
            "llm-agent-application": category_counts["llm-agent-application"],
        },
        "categoryProductCounts": category_product_counts,
        "plannedScenarioIds": sorted(planned_ids),
        "scenarios": entries,
        "demonstrations": demonstrations,
        "coverageGaps": coverage_gaps,
        "catalogErrors": catalog_errors,
    }


def _evaluate_expectations(
    expectation: dict[str, Any], observables: dict[str, str]
) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for entry in expectation["observables"]:
        name = entry["name"]
        condition = entry["condition"]
        expected = str(entry.get("value", ""))
        actual = observables.get(name)
        if condition == "absent":
            passed = actual is None
        elif actual is None:
            passed = False
        elif condition == "equals":
            passed = actual == expected
        elif condition == "not-equals":
            passed = actual != expected
        elif condition == "contains":
            passed = expected in actual
        else:
            passed = False
        records.append(
            {
                "name": name,
                "condition": condition,
                "expected": expected,
                "actual": "" if actual is None else actual,
                "status": "passed" if passed else "failed",
            }
        )
    return records
