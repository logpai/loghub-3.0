from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from .core import ComponentError, ComponentManager


def repository_root() -> Path:
    return Path(__file__).resolve().parents[2]


def manager() -> ComponentManager:
    configured = os.environ.get("OA_THIRD_PARTY_ROOT")
    third_party = Path(configured) if configured else None
    return ComponentManager(repository_root(), third_party)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="componentctl", description="Manage immutable OA component versions"
    )
    root.add_argument("--version", action="version", version="componentctl 0.2.0")
    commands = root.add_subparsers(dest="command", required=True)
    bootstrap = commands.add_parser(
        "bootstrap", help="Generate or refresh the Specification's 26-product inventory"
    )
    bootstrap.add_argument(
        "--refresh",
        action="store_true",
        help="Replace active catalog metadata and selections from the authoritative seed",
    )
    commands.add_parser("list", help="List selected component versions")
    commands.add_parser("summary", help="Show top-level category counts and LLM ratio")
    show = commands.add_parser("show", help="Show a component version catalog")
    show.add_argument("component")
    select = commands.add_parser("select", help="Change only the selection pointer")
    select.add_argument("component")
    select.add_argument("version")
    set_current = commands.add_parser(
        "set-current", help="Make a verified buggy version the catalog default"
    )
    set_current.add_argument("component")
    set_current.add_argument("version")
    restore = commands.add_parser(
        "restore", help="Restore one or all selections to catalog current"
    )
    restore.add_argument("component", nargs="?")
    validate = commands.add_parser(
        "validate", help="Validate catalogs or a strict deployment profile"
    )
    validate.add_argument("--profile")
    resolve_source = commands.add_parser(
        "resolve-source", help="Resolve and record a source ref commit"
    )
    resolve_source.add_argument("component")
    resolve_source.add_argument("version")
    resolve_image = commands.add_parser(
        "resolve-image", help="Resolve and record an OCI manifest digest"
    )
    resolve_image.add_argument("component")
    resolve_image.add_argument("version")
    evidence = commands.add_parser(
        "record-evidence", help="Record corrected defect evidence as candidate"
    )
    evidence.add_argument("component")
    evidence.add_argument("version")
    evidence.add_argument("--evidence", required=True)
    evidence.add_argument("--bug-ref", action="append", required=True)
    evidence.add_argument("--fixed-in", action="append", required=True)
    fix_evidence = commands.add_parser(
        "record-fix-evidence", help="Attach immutable fix evidence to a reference version"
    )
    fix_evidence.add_argument("component")
    fix_evidence.add_argument("version")
    fix_evidence.add_argument("--evidence", required=True)
    fix_evidence.add_argument("--fix-ref", action="append", required=True)
    fix_evidence.add_argument("--fix-commit", required=True)
    reproduction = commands.add_parser(
        "record-reproduction", help="Attach an approved before/after reproduction test"
    )
    reproduction.add_argument("component")
    reproduction.add_argument("version")
    reproduction.add_argument("--test", required=True)
    archive_evidence = commands.add_parser(
        "archive-evidence", help="Archive and hash registered upstream evidence"
    )
    archive_evidence.add_argument("component")
    archive_evidence.add_argument("version")
    archive_evidence.add_argument("--url")
    license_snapshot = commands.add_parser(
        "record-license-snapshot", help="Copy and hash a license from an immutable checkout"
    )
    license_snapshot.add_argument("component")
    license_snapshot.add_argument("version")
    license_snapshot.add_argument("--path")
    add_buggy = commands.add_parser(
        "add-buggy-version", help="Register another evidence-backed buggy version"
    )
    add_buggy.add_argument("component")
    add_buggy.add_argument("version")
    add_buggy.add_argument("--source-ref", required=True)
    add_buggy.add_argument("--evidence", required=True)
    add_buggy.add_argument("--bug-ref", action="append", required=True)
    add_buggy.add_argument("--fixed-in", action="append", required=True)
    add_buggy.add_argument("--image")
    record_image = commands.add_parser(
        "record-image", help="Attach a tagged runtime image to a registered version"
    )
    record_image.add_argument("component")
    record_image.add_argument("version")
    record_image.add_argument("--image", required=True)
    record_image.add_argument(
        "--digest",
        help="record an already verified sha256 digest without resolving the registry tag",
    )
    record_artifact = commands.add_parser(
        "record-artifact", help="Attach an upstream release artifact to a registered version"
    )
    record_artifact.add_argument("component")
    record_artifact.add_argument("version")
    record_artifact.add_argument("--url", required=True)
    runtime_artifact = commands.add_parser(
        "record-runtime-artifact", help="Add or replace one exact runtime-closure artifact"
    )
    runtime_artifact.add_argument("component")
    runtime_artifact.add_argument("version")
    runtime_artifact.add_argument("--id", required=True)
    runtime_artifact.add_argument("--type", required=True)
    runtime_artifact.add_argument("--reference", required=True)
    runtime_artifact.add_argument(
        "--digest", help="Immutable SHA-256 digest; omit only while the closure is candidate"
    )
    resolve_runtime_artifact = commands.add_parser(
        "resolve-runtime-artifact", help="Resolve one registered OCI closure artifact via Buildx"
    )
    resolve_runtime_artifact.add_argument("component")
    resolve_runtime_artifact.add_argument("version")
    resolve_runtime_artifact.add_argument("artifact_id")
    runtime_closure = commands.add_parser(
        "promote-runtime-closure",
        help="Mark a completely digest-pinned runtime closure as verified",
    )
    runtime_closure.add_argument("component")
    runtime_closure.add_argument("version")
    resolve_artifact = commands.add_parser(
        "resolve-artifact", help="Download and SHA-256 lock an upstream release artifact"
    )
    resolve_artifact.add_argument("component")
    resolve_artifact.add_argument("version")
    latest = commands.add_parser("record-latest", help="Record a dated latest-version observation")
    latest.add_argument("component")
    latest.add_argument("version")
    latest.add_argument("--source", required=True)
    latest.add_argument("--verified-at", required=True)
    reference = commands.add_parser(
        "record-reference-fixed", help="Record a corrected reference fixed version"
    )
    reference.add_argument("component")
    reference.add_argument("version")
    reference.add_argument("--source-ref", required=True)
    reference.add_argument("--image")
    reference.add_argument("--evidence", required=True)
    reference.add_argument("--fix-ref", action="append", required=True)
    reference.add_argument("--fix-commit", required=True)
    reference.add_argument("--source-archive")
    reference.add_argument("--source-archive-checksum")
    reference.add_argument("--artifact")
    reference.add_argument("--artifact-digest")
    promote = commands.add_parser(
        "promote-verified", help="Promote a fully checked version to verified"
    )
    promote.add_argument("component")
    promote.add_argument("version")
    promote.add_argument("--result-log", type=Path, required=True)
    approve_license = commands.add_parser(
        "approve-license", help="Apply a scoped, auditable license approval record"
    )
    approve_target = approve_license.add_mutually_exclusive_group(required=True)
    approve_target.add_argument("--component")
    approve_target.add_argument("--all", action="store_true")
    approve_license.add_argument("--approval-record", type=Path, required=True)
    verify_evidence = commands.add_parser(
        "verify-evidence", help="Validate recorded defect/fix and reproduction evidence"
    )
    verify_evidence.add_argument("component")
    verify_evidence.add_argument("version")
    materialize = commands.add_parser(
        "materialize", help="Materialize an exact registered version without selecting it"
    )
    materialize.add_argument("component", nargs="?")
    materialize.add_argument("version", nargs="?")
    target = materialize.add_mutually_exclusive_group()
    target.add_argument("--all", action="store_true")
    target.add_argument("--component", dest="selected_component")
    compatibility = commands.add_parser(
        "test-compatibility-group", help="Run the registered compatibility-group test"
    )
    compatibility.add_argument("component")
    reproduction_test = commands.add_parser(
        "test-reproduction", help="Run the registered non-destructive defect/fix probe"
    )
    reproduction_test.add_argument("component")
    reproduction_test.add_argument("version")
    integrity = commands.add_parser(
        "verify-integrity", help="Verify checkout commits, hashes, and Git state"
    )
    integrity.add_argument("--component")
    integrity.add_argument(
        "--selected-only",
        action="store_true",
        help="Verify only the currently selected version of each target component",
    )
    commands.add_parser(
        "reconcile-integrity-index",
        help="Rebuild the active integrity index from selections and retained materializations",
    )
    render_lock = commands.add_parser(
        "render-lock", help="Generate a strict component deployment lock"
    )
    render_lock.add_argument("--profile", required=True)
    commands.add_parser("render-deploy-values", help="Generate lock-driven deployment values")
    commands.add_parser("verify-lock", help="Verify that the deployment lock matches the inventory")
    runtime = commands.add_parser(
        "verify-runtime", help="Compare a runtime manifest with the component lock"
    )
    runtime.add_argument("--manifest", type=Path, required=True)
    return root


def emit(value: Any) -> None:
    if isinstance(value, str):
        print(value)
    else:
        print(yaml.safe_dump(value, sort_keys=False, allow_unicode=True).rstrip())


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        control = manager()
        if arguments.command == "bootstrap":
            created = control.bootstrap(refresh=arguments.refresh)
            action = "refresh" if arguments.refresh else "bootstrap"
            print(f"Catalog {action} complete: {created} file(s) written")
        elif arguments.command == "list":
            rows = []
            for component_id in control.component_ids():
                selected = control.selected(component_id)
                rows.append(
                    {
                        "component": component_id,
                        "version": selected.record["version"],
                        "channel": selected.channel,
                        "status": selected.record["verificationStatus"],
                        "category": control.component_metadata(component_id)["spec"]["category"],
                    }
                )
            emit({"components": rows})
        elif arguments.command == "summary":
            emit(control.inventory_summary())
        elif arguments.command == "show":
            emit(control.catalog(arguments.component))
        elif arguments.command == "select":
            selected = control.select(arguments.component, arguments.version)
            print(
                f"Selected {selected.component_id} {selected.record['version']} ({selected.channel})"
            )
        elif arguments.command == "set-current":
            selected = control.set_current(arguments.component, arguments.version)
            print(f"Set {selected.component_id} current version to {selected.record['version']}")
        elif arguments.command == "restore":
            restored = control.restore(arguments.component)
            for selected in restored:
                print(f"Restored {selected.component_id} to {selected.record['version']}")
        elif arguments.command == "validate":
            errors = control.validate_catalogs(profile=arguments.profile)
            if errors:
                print("Validation failed:", file=sys.stderr)
                for error in errors:
                    print(f"- {error}", file=sys.stderr)
                return 1
            scope = f"profile {arguments.profile}" if arguments.profile else "catalogs"
            print(f"Validation passed: {scope}")
        elif arguments.command == "resolve-source":
            commit = control.resolve_source(arguments.component, arguments.version)
            print(f"Resolved {arguments.component} {arguments.version} source commit: {commit}")
        elif arguments.command == "resolve-image":
            digest = control.resolve_image(arguments.component, arguments.version)
            print(f"Resolved {arguments.component} {arguments.version} image digest: {digest}")
        elif arguments.command == "record-evidence":
            control.record_evidence(
                arguments.component,
                arguments.version,
                evidence=arguments.evidence,
                bug_refs=arguments.bug_ref,
                fixed_in=arguments.fixed_in,
            )
            print(f"Recorded candidate evidence for {arguments.component} {arguments.version}")
        elif arguments.command == "record-fix-evidence":
            control.record_fix_evidence(
                arguments.component,
                arguments.version,
                evidence=arguments.evidence,
                fix_refs=arguments.fix_ref,
                fix_commit=arguments.fix_commit,
            )
            print(f"Recorded fix evidence for {arguments.component} {arguments.version}")
        elif arguments.command == "record-reproduction":
            control.record_reproduction(arguments.component, arguments.version, arguments.test)
            print(f"Recorded reproduction test for {arguments.component} {arguments.version}")
        elif arguments.command == "archive-evidence":
            snapshot = control.archive_evidence(
                arguments.component, arguments.version, evidence_url=arguments.url
            )
            print(
                f"Archived evidence for {arguments.component} {arguments.version}: "
                f"{snapshot['sha256']}"
            )
        elif arguments.command == "record-license-snapshot":
            snapshot = control.record_license_snapshot(
                arguments.component, arguments.version, license_path=arguments.path
            )
            print(
                f"Recorded license snapshot for {arguments.component} {arguments.version}: "
                f"{snapshot['sha256']}"
            )
        elif arguments.command == "add-buggy-version":
            control.add_buggy_version(
                arguments.component,
                version=arguments.version,
                source_ref=arguments.source_ref,
                evidence=arguments.evidence,
                bug_refs=arguments.bug_ref,
                fixed_in=arguments.fixed_in,
                image=arguments.image,
            )
            print(f"Registered buggy version {arguments.component} {arguments.version}")
        elif arguments.command == "record-image":
            control.record_image(
                arguments.component,
                arguments.version,
                image=arguments.image,
                digest=arguments.digest,
            )
            print(f"Recorded runtime image for {arguments.component} {arguments.version}")
        elif arguments.command == "record-artifact":
            control.record_artifact(arguments.component, arguments.version, artifact=arguments.url)
            print(f"Recorded release artifact for {arguments.component} {arguments.version}")
        elif arguments.command == "record-runtime-artifact":
            control.record_runtime_artifact(
                arguments.component,
                arguments.version,
                artifact_id=arguments.id,
                artifact_type=arguments.type,
                reference=arguments.reference,
                digest=arguments.digest,
            )
            print(f"Recorded runtime artifact for {arguments.component} {arguments.version}")
        elif arguments.command == "resolve-runtime-artifact":
            digest = control.resolve_runtime_artifact(
                arguments.component, arguments.version, arguments.artifact_id
            )
            print(
                f"Resolved runtime artifact for {arguments.component} {arguments.version} "
                f"{arguments.artifact_id}: {digest}"
            )
        elif arguments.command == "promote-runtime-closure":
            control.promote_runtime_closure(arguments.component, arguments.version)
            print(f"Promoted runtime closure for {arguments.component} {arguments.version}")
        elif arguments.command == "resolve-artifact":
            digest, artifact_path = control.resolve_artifact(arguments.component, arguments.version)
            print(
                f"Resolved {arguments.component} {arguments.version} release artifact: "
                f"{digest} ({artifact_path})"
            )
        elif arguments.command == "record-latest":
            control.record_latest(
                arguments.component,
                version=arguments.version,
                source=arguments.source,
                verified_at=arguments.verified_at,
            )
            print(f"Recorded latest snapshot for {arguments.component}: {arguments.version}")
        elif arguments.command == "record-reference-fixed":
            control.record_reference_fixed(
                arguments.component,
                version=arguments.version,
                source_ref=arguments.source_ref,
                image=arguments.image,
                evidence=arguments.evidence,
                fix_refs=arguments.fix_ref,
                fix_commit=arguments.fix_commit,
                source_archive=arguments.source_archive,
                source_archive_checksum=arguments.source_archive_checksum,
                artifact=arguments.artifact,
                artifact_digest=arguments.artifact_digest,
            )
            print(
                f"Recorded reference fixed version for {arguments.component}: {arguments.version}"
            )
        elif arguments.command == "promote-verified":
            control.promote_verified(arguments.component, arguments.version, arguments.result_log)
            print(f"Promoted {arguments.component} {arguments.version} to verified")
        elif arguments.command == "approve-license":
            targets = control.component_ids() if arguments.all else [arguments.component]
            for component_id in targets:
                control.approve_license(component_id, arguments.approval_record)
                print(f"Approved isolated-research license scope: {component_id}")
        elif arguments.command == "verify-evidence":
            errors = control.verify_evidence(arguments.component, arguments.version)
            if errors:
                print("Evidence verification failed:", file=sys.stderr)
                for error in errors:
                    print(f"- {error}", file=sys.stderr)
                return 1
            print(f"Evidence verification passed: {arguments.component} {arguments.version}")
        elif arguments.command == "materialize":
            if arguments.all and (arguments.component or arguments.version):
                raise ComponentError("--all cannot be combined with a component or version")
            if arguments.selected_component and (arguments.component or arguments.version):
                raise ComponentError("--component cannot be combined with positional arguments")
            if arguments.all:
                targets = [(component_id, None) for component_id in control.component_ids()]
            elif arguments.selected_component:
                targets = [(arguments.selected_component, None)]
            elif arguments.component and arguments.version:
                targets = [(arguments.component, arguments.version)]
            else:
                raise ComponentError(
                    "materialize requires COMPONENT VERSION, --component, or --all"
                )
            for component_id, version in targets:
                entry = control.materialize(component_id, version)
                print(f"Materialized {component_id}: {entry['treeSha256']}")
        elif arguments.command == "test-compatibility-group":
            output = control.test_compatibility_group(arguments.component)
            if output:
                print(output)
            print(f"Compatibility group passed: {arguments.component}")
        elif arguments.command == "test-reproduction":
            output = control.test_reproduction(arguments.component, arguments.version)
            if output:
                print(output)
            print(f"Reproduction test passed: {arguments.component} {arguments.version}")
        elif arguments.command == "verify-integrity":
            errors = control.verify_integrity(
                arguments.component, selected_only=arguments.selected_only
            )
            if errors:
                print("Integrity verification failed:", file=sys.stderr)
                for error in errors:
                    print(f"- {error}", file=sys.stderr)
                return 1
            print("Integrity verification passed")
        elif arguments.command == "reconcile-integrity-index":
            count = control.reconcile_integrity_index()
            print(f"Reconciled active integrity index: {count} selected materialization(s)")
        elif arguments.command == "render-lock":
            lock = control.render_lock(arguments.profile)
            print(f"Rendered {control.lock_path}: {lock['metadata']['profileId']}")
        elif arguments.command == "render-deploy-values":
            for path in control.render_deploy_values():
                print(f"Rendered {path.relative_to(control.repository_root)}")
        elif arguments.command == "verify-lock":
            errors = control.verify_checked_lock()
            if errors:
                print("Deployment lock verification failed:", file=sys.stderr)
                for error in errors:
                    print(f"- {error}", file=sys.stderr)
                return 1
            print("Deployment lock matches the active inventory")
        elif arguments.command == "verify-runtime":
            errors = control.verify_runtime_manifest(arguments.manifest)
            if errors:
                print("Runtime verification failed:", file=sys.stderr)
                for error in errors:
                    print(f"- {error}", file=sys.stderr)
                return 1
            print("Runtime manifest matches component lock")
        else:
            raise ComponentError(f"Unsupported command: {arguments.command}")
        return 0
    except ComponentError as exc:
        print(f"componentctl: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
