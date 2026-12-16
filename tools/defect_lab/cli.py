"""Command-line interface for the Defect Scenario Lab."""

from __future__ import annotations

from pathlib import Path
import argparse
import json
import sys

from .runner import DefectLabError, catalog_report, load_yaml, validate_manifest


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="defectctl")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="validate one DefectScenario manifest")
    validate.add_argument("manifest")
    commands.add_parser(
        "validate-catalog", help="validate the triggerability plan and scenario catalog"
    )
    commands.add_parser("list", help="list planned scenarios and their verification states")
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            manifest_path = Path(args.manifest).resolve()
            manifest = load_yaml(manifest_path)
            validate_manifest(manifest, manifest_path)
            _print_json({"status": "valid", "scenario": manifest["metadata"]["id"]})
            return 0
        if args.command == "validate-catalog":
            report = catalog_report()
            report["valid"] = bool(report["planValid"] and not report["catalogErrors"])
            _print_json(report)
            return 0 if report["valid"] else 1
        if args.command == "list":
            _print_json(catalog_report())
            return 0
    except (DefectLabError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0
