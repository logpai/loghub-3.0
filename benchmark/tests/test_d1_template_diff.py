"""Unit tests for the D1 differential template baseline."""
from __future__ import annotations

from pathlib import Path
import json

from benchmark.detection import d1_template_diff as d1


SCENARIO = "frappe-password-reset-enumeration"
VULN_RUN = "aaaa1111-0000-0000-0000-000000000001"
FIXED_RUN = "aaaa1111-0000-0000-0000-000000000002"
WINDOW = ("2026-11-09T09:00:00Z", "2026-11-09T09:01:00Z")


def _log(line: str, stamp: str) -> str:
    return f"{stamp} {line}"


def _make_runs(tmp_path: Path, vuln_window: list[str], fixed_window: list[str]) -> tuple[Path, dict[str, str]]:
    runs_root = tmp_path / "runs"
    for run_id, window in ((VULN_RUN, vuln_window), (FIXED_RUN, fixed_window)):
        run_dir = runs_root / run_id
        (run_dir / "evidence" / "logs").mkdir(parents=True)
        (run_dir / "evidence" / "logs" / "frappe.log").write_text(
            "\n".join(_log(line, "2026-11-09T09:00:" + f"{i:02d}" + ".123456Z") for i, line in enumerate(window)) + "\n",
            encoding="utf-8",
        )
        (run_dir / "evidence" / "logs" / "apisix.log").write_text(
            _log("upstream ready", "2026-11-09T09:00:30.000000Z") + "\n",
            encoding="utf-8",
        )
    markers = {
        "RUN_START": "2026-11-09T08:59:00Z",
        "TRIGGER_START": WINDOW[0],
        "TRIGGER_END": WINDOW[1],
        "RUN_END": "2026-11-09T09:02:00Z",
    }
    return runs_root, markers


def _make_metadata(runs_root: Path) -> Path:
    metadata = runs_root.parent / "metadata.jsonl"
    rows = []
    for run_id, channel in ((VULN_RUN, "current"), (FIXED_RUN, "referenceFixed")):
        rows.append(
            {
                "instanceId": run_id,
                "round": 1,
                "comparisonId": "cccc2222-0000-0000-0000-000000000003",
                "scenarioId": SCENARIO,
                "component": "frappe",
                "channel": channel,
                "comparisonStatus": "differential-verified",
                "differences": [{"name": "enum", "distinct": True}],
                "markers": json.loads((runs_root / run_id / "markers.jsonl").read_text().splitlines()[0]) if False else {},
            }
        )
    # markers are attached by the caller (they are shared in this fixture)
    for row in rows:
        row["markers"] = {
            "RUN_START": "2026-11-09T08:59:00Z",
            "TRIGGER_START": WINDOW[0],
            "TRIGGER_END": WINDOW[1],
            "RUN_END": "2026-11-09T09:02:00Z",
        }
    metadata.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n", encoding="utf-8")
    return metadata


def test_builtin_template_masks_values_but_keeps_status_codes() -> None:
    assert d1.builtin_template("POST /api/method/x 200 uid=abc123def456789012345 ip=10.0.0.7") == (
        "POST <PATH> 200 uid=<HEX> ip=<IP>"
    )
    assert d1.builtin_template("timeout after 30s port 5432") == "timeout after <DUR> port <N>"
    assert d1.builtin_template('error "secret payload" at v1.2.3') == "error <STR> at <VER>"
    assert d1.builtin_template("span at 2026-11-09T14:30:00.358Z exported") == "span at <TS> exported"


def test_timestamp_window_filtering() -> None:
    assert d1.parse_docker_timestamp(_log("x", "2026-11-09T09:00:01.500000Z")) is not None
    assert d1.parse_docker_timestamp("no timestamp here") is None


def test_diff_round_discriminates_vulnerable_window(tmp_path: Path) -> None:
    vuln_window = [
        "GET /auth/validate 200 user=admin candidate=ghost",
        "GET /auth/validate 200 user=ghost candidate=ghost",
        "SQLITE_ERROR: no such column: reset_token",
    ]
    fixed_window = ["GET /auth/validate 403 user=guest"]
    runs_root, _ = _make_runs(tmp_path, vuln_window, fixed_window)
    metadata = _make_metadata(runs_root)
    out = tmp_path / "d1"

    summary = d1.run(metadata, runs_root, out)

    results = [json.loads(line) for line in (out / "d1-results.jsonl").read_text().splitlines()]
    assert len(results) == 1
    row = results[0]
    assert row["scenarioId"] == SCENARIO
    assert row["discriminatingTemplates"] >= 2  # candidate probe + sqlite error are novel
    assert row["targetServiceHit"] is True  # frappe.log carries the novel templates
    assert summary["discriminableScenarios"] == 1
    matrix = (out / "d1-summary.md").read_text(encoding="utf-8")
    assert f"| {SCENARIO} | frappe | 1 | yes |" in matrix


def test_identical_windows_are_not_discriminating(tmp_path: Path) -> None:
    same = ["healthcheck ok 200", "GET /api/x 403"]
    runs_root, _ = _make_runs(tmp_path, same, same)
    metadata = _make_metadata(runs_root)
    out = tmp_path / "d1"

    summary = d1.run(metadata, runs_root, out)
    results = [json.loads(line) for line in (out / "d1-results.jsonl").read_text().splitlines()]
    assert results[0]["discriminatingTemplates"] == 0
    assert summary["discriminableScenarios"] == 0
