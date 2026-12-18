"""Command-line interface for the Defect Scenario Lab."""
from __future__ import annotations

from pathlib import Path
import argparse
import json
import sys

from . import runner
from .runner import DefectLabError, catalog_report, load_yaml, run_channel, run_comparison, validate_manifest


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="defectctl")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="validate one DefectScenario manifest")
    validate.add_argument("manifest")
    commands.add_parser("validate-catalog", help="validate the triggerability plan and scenario catalog")
    commands.add_parser("list", help="list planned scenarios and their verification states")
    run = commands.add_parser("run", help="run one channel of a defect scenario")
    run.add_argument("scenario")
    run.add_argument("--channel", choices=("current", "referenceFixed"), required=True)
    run.add_argument("--run-id")
    compare = commands.add_parser("compare", help="run the vulnerable/fixed differential")
    compare.add_argument("scenario")
    compare.add_argument("--run-id")
    hidden = commands.add_parser("_execute_channel", help=argparse.SUPPRESS)
    hidden.add_argument("manifest")
    hidden.add_argument("channel")
    hidden.add_argument("run_dir")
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
            report["valid"] = bool(
                report["planValid"] and not report["catalogErrors"]
            )
            _print_json(report)
            return 0 if report["valid"] else 1
        if args.command == "list":
            _print_json(catalog_report())
            return 0
        if args.command == "run":
            manifest_path = runner.resolve_scenario(args.scenario)
            run_dir, record = run_channel(manifest_path, args.channel, args.run_id)
            _print_json(
                {
                    "status": record["status"],
                    "runId": record["runId"],
                    "channel": record["channel"],
                    "path": str(run_dir),
                }
            )
            return 0 if record["status"] == "passed" else 1
        if args.command == "compare":
            manifest_path = runner.resolve_scenario(args.scenario)
            comparison_dir, record = run_comparison(manifest_path, args.run_id)
            _print_json(
                {
                    "status": record["status"],
                    "comparisonId": record["comparisonId"],
                    "path": str(comparison_dir),
                }
            )
            return 0 if record["status"] == "differential-verified" else 1
        if args.command == "_execute_channel":
            code = runner._execute_channel_command(
                Path(args.manifest).resolve(), args.channel, Path(args.run_dir)
            )
            return code
        raise DefectLabError(f"unsupported command: {args.command}")
    except (DefectLabError, OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
