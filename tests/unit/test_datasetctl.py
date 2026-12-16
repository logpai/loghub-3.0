"""Unit tests for the dataset packer (multi-modal corpus packager).

Builds a synthetic comparison directory with two channel runs, collected
evidence for every modality, and a ledger with one superseded flake line;
pack must dedupe it (last line wins), join plan + CWE labels, and emit
metadata.jsonl, coverage-matrix.md, archived ledgers, and a summary.
"""
from __future__ import annotations

from pathlib import Path
import json

from tools.defect_lab.dataset import main

SCENARIO = "n8n-graphql-credential-egress"
COMPARISON_ID = "11111111-1111-1111-1111-111111111111"
VULN_RUN = "22222222-2222-2222-2222-222222222222"
FIXED_RUN = "33333333-3333-3333-3333-333333333333"


def _write_run(runs_root: Path, run_id: str, channel: str, pcap_bytes: int) -> None:
    run_dir = runs_root / run_id
    (run_dir / "evidence" / "logs").mkdir(parents=True)
    (run_dir / "markers.jsonl").write_text(
        "\n".join(
            json.dumps({"marker": m, "timestamp": f"2026-11-09T00:00:0{i}Z", "channel": channel})
            for i, m in enumerate(("RUN_START", "TRIGGER_START", "TRIGGER_END", "RUN_END"))
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "evidence" / "logs" / "n8n.log").write_text("2026-11-09T00:00:02Z probe hit\n", encoding="utf-8")
    (run_dir / "evidence" / "metrics.jsonl").write_text('{"collectedAt": "t", "containers": []}\n', encoding="utf-8")
    (run_dir / "evidence" / "docker-events.jsonl").write_text('{"Type": "container"}\n', encoding="utf-8")
    pcap = run_dir / "evidence" / "net-oa-internal.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * (pcap_bytes - 4))
    (run_dir / "run-manifest.json").write_text(
        json.dumps(
            {
                "runId": run_id,
                "scenarioId": SCENARIO,
                "channel": channel,
                "status": "passed",
                "assertions": [{"status": "passed"}, {"status": "passed"}],
                "observables": {"credential_egress": "true" if channel == "current" else "false"},
                "notes": [],
                "evidence": [],
            }
        )
        + "\n",
        encoding="utf-8",
    )


def _make_tree(tmp_path: Path, pcap_bytes: int = 2048) -> tuple[Path, Path, Path]:
    runs_root = tmp_path / "runs"
    comparison_dir = runs_root / COMPARISON_ID
    comparison_dir.mkdir(parents=True)
    _write_run(runs_root, VULN_RUN, "current", pcap_bytes)
    _write_run(runs_root, FIXED_RUN, "referenceFixed", pcap_bytes)
    (comparison_dir / "comparison.json").write_text(
        json.dumps(
            {
                "comparisonId": COMPARISON_ID,
                "scenarioId": SCENARIO,
                "status": "differential-verified",
                "cleanupConfirmed": True,
                "vulnerableChannel": "current",
                "fixedChannel": "referenceFixed",
                "vulnerableRun": {"runId": VULN_RUN, "status": "passed"},
                "fixedRun": {"runId": FIXED_RUN, "status": "passed"},
                "differences": [{"name": "credential_egress", "vulnerableValue": "true", "fixedValue": "false", "distinct": True}],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ledger = tmp_path / "ledger-r1.tsv"
    flake = "11111111-1111-1111-1111-111111111110"  # superseded by the retry line below
    ledger.write_text(
        f"1\t{flake}\t{SCENARIO}\tfailed\n1\t{COMPARISON_ID}\t{SCENARIO}\tdifferential-verified\n",
        encoding="utf-8",
    )
    sweep_log = tmp_path / "sweep.log"
    sweep_log.write_text("=== SWEEP-DATASET COMPLETE ===\n", encoding="utf-8")
    return runs_root, ledger, sweep_log


def test_pack_builds_metadata_matrix_and_archives_ledgers(tmp_path: Path) -> None:
    runs_root, ledger, sweep_log = _make_tree(tmp_path)
    out = tmp_path / "dataset"

    rc = main(["pack", "--ledger", str(ledger), "--out", str(out), "--runs-root", str(runs_root), "--sweep-log", str(sweep_log)])
    assert rc == 0

    rows = [json.loads(line) for line in (out / "metadata.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2  # the superseded flake line must not add a third instance
    vuln = next(r for r in rows if r["channel"] == "current")
    fixed = next(r for r in rows if r["channel"] == "referenceFixed")

    assert vuln["scenarioId"] == SCENARIO
    assert vuln["comparisonStatus"] == "differential-verified"
    assert vuln["channelStatus"] == "passed"
    assert vuln["assertionsPassed"] == 2 and vuln["assertionsTotal"] == 2
    assert vuln["modalities"] == {"logs": True, "metrics": True, "events": True, "network": True}
    assert vuln["serviceLogs"] == ["n8n"]
    assert vuln["collectorErrors"] == 0
    assert set(vuln["markers"]) == {"RUN_START", "TRIGGER_START", "TRIGGER_END", "RUN_END"}
    assert vuln["host"] is None  # no --host-collect: the host field stays empty
    assert vuln["cwe"] == ["CWE-863"]  # joined from expected-vulnerabilities via the plan defectRefs
    assert vuln["differences"][0]["distinct"] is True
    assert fixed["observables"]["credential_egress"] == "false"
    assert any(f["path"] == "evidence/logs/n8n.log" and f["sha256"] for f in vuln["files"])

    matrix = (out / "coverage-matrix.md").read_text(encoding="utf-8")
    assert f"| {SCENARIO} | n8n | 2 | 2/2 | 2/2 | 2/2 | 2/2 |" in matrix
    assert "Flagged instances" not in matrix

    summary = json.loads((out / "pack-summary.json").read_text(encoding="utf-8"))
    assert summary["instances"] == 2 and summary["supersededLedgerLines"] == 1
    assert summary["modalityCounts"] == {"logs": 2, "metrics": 2, "events": 2, "network": 2}
    assert (out / "ledgers" / ledger.name).exists()
    assert (out / "ledgers" / sweep_log.name).exists()


def test_pack_flags_empty_network_and_channel_anomalies(tmp_path: Path) -> None:
    runs_root, ledger, _ = _make_tree(tmp_path, pcap_bytes=24)  # header-only pcap = no traffic
    out = tmp_path / "dataset"

    rc = main(["pack", "--ledger", str(ledger), "--out", str(out), "--runs-root", str(runs_root)])
    assert rc == 0

    matrix = (out / "coverage-matrix.md").read_text(encoding="utf-8")
    assert f"| {SCENARIO} | n8n | 2 | 2/2 | 2/2 | 2/2 | 0/2 |" in matrix


def test_pack_slices_host_evidence_into_marker_windows(tmp_path: Path) -> None:
    runs_root, ledger, _ = _make_tree(tmp_path)
    host = tmp_path / "host-collect"
    host.mkdir()
    # RUN window is [00:00:00Z, 00:00:03Z]; in-window, out-of-window and
    # out-of-day lines exercise marker slicing plus the file-date fast path.
    (host / "host-journald-20261108.jsonl").write_text(
        json.dumps({"collectedAt": "2026-11-08T23:59:59Z", "source": "journald", "record": {"MESSAGE": "yesterday"}}) + "\n",
        encoding="utf-8",
    )
    (host / "host-journald-20261109.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"collectedAt": "2026-11-09T00:00:01.5Z", "source": "journald", "record": {"MESSAGE": "in window one"}}),
                json.dumps({"collectedAt": "2026-11-09T00:00:02.5Z", "source": "journald", "record": {"MESSAGE": "in window two"}}),
                json.dumps({"collectedAt": "2026-11-09T00:05:00Z", "source": "journald", "record": {"MESSAGE": "after run end"}}),
                "not json",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (host / "host-docker-stats-20261109.jsonl").write_text(
        json.dumps({"collectedAt": "2026-11-09T00:00:02Z", "source": "docker-stats", "record": {"containers": []}}) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "dataset"

    rc = main(
        ["pack", "--ledger", str(ledger), "--out", str(out), "--runs-root", str(runs_root), "--host-collect", str(host)]
    )
    assert rc == 0

    for run_id in (VULN_RUN, FIXED_RUN):
        journal_slice = out / "host-slices" / run_id / "journald.jsonl"
        rows = [json.loads(line) for line in journal_slice.read_text(encoding="utf-8").splitlines()]
        assert [r["record"]["MESSAGE"] for r in rows] == ["in window one", "in window two"]
        stats_slice = out / "host-slices" / run_id / "docker-stats.jsonl"
        assert stats_slice.exists() and stats_slice.read_text(encoding="utf-8").count("\n") == 1

    rows = [json.loads(line) for line in (out / "metadata.jsonl").read_text(encoding="utf-8").splitlines()]
    for row in rows:
        assert row["host"]["windowStart"] == "2026-11-09T00:00:00Z"
        assert row["host"]["windowEnd"] == "2026-11-09T00:00:03Z"
        assert {s["source"]: s["lines"] for s in row["host"]["slices"]} == {"journald": 2, "docker-stats": 1}
        assert all(s["sha256"] for s in row["host"]["slices"])

    summary = json.loads((out / "pack-summary.json").read_text(encoding="utf-8"))
    assert summary["hostSlices"] == {"instancesWithHost": 2, "sliceFiles": 4, "sliceLines": 6}
    assert summary["warnings"] == []


def test_pack_warns_when_host_collect_dir_missing(tmp_path: Path) -> None:
    runs_root, ledger, _ = _make_tree(tmp_path)
    out = tmp_path / "dataset"

    rc = main(
        ["pack", "--ledger", str(ledger), "--out", str(out), "--runs-root", str(runs_root), "--host-collect", str(tmp_path / "absent")]
    )
    assert rc == 1  # warnings make pack exit non-zero, as documented

    summary = json.loads((out / "pack-summary.json").read_text(encoding="utf-8"))
    assert summary["hostSlices"] == {"instancesWithHost": 0, "sliceFiles": 0, "sliceLines": 0}
    assert any("host-collect dir missing" in w for w in summary["warnings"])
    rows = [json.loads(line) for line in (out / "metadata.jsonl").read_text(encoding="utf-8").splitlines()]
    assert all(row["host"] is None for row in rows)


def test_coverage_rebuilds_matrix_from_metadata(tmp_path: Path) -> None:
    runs_root, ledger, _ = _make_tree(tmp_path)
    out = tmp_path / "dataset"
    main(["pack", "--ledger", str(ledger), "--out", str(out), "--runs-root", str(runs_root)])
    metadata = out / "metadata.jsonl"

    matrix2 = tmp_path / "matrix2.md"
    rc = main(["coverage", "--metadata", str(metadata), "--out", str(matrix2)])
    assert rc == 0

    def stable(text: str) -> list[str]:
        return [line for line in text.splitlines() if not line.startswith("Generated")]

    assert stable(matrix2.read_text(encoding="utf-8")) == stable((out / "coverage-matrix.md").read_text(encoding="utf-8"))
