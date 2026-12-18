"""Unit tests for the window-sensitivity harness .

Covers the decoupled-baseline d2a/d2b calls (baseline_end keeps the
canonical path byte-identical while effect-style windows score residual
effects against pre-trigger knowledge), and the end-to-end harness over a
synthetic two-run corpus: four window definitions per run, fused columns,
and the offline derive with per-definition fixed controls.
"""
from __future__ import annotations

from pathlib import Path
import json

import pytest

from benchmark.detection.d2_single_channel import d2a_score, d2b_score
from benchmark.detection.derive_metrics import derive
from benchmark.detection.window_sensitivity import main

RUN_START = "2026-11-19T00:00:00Z"
TRIGGER_START = "2026-11-19T00:01:00Z"
TRIGGER_END = "2026-11-19T00:01:04Z"
VULN_RUN = "aaaaaaaa-0000-0000-0000-000000000001"
FIXED_RUN = "aaaaaaaa-0000-0000-0000-000000000002"


def _markers() -> str:
    return "\n".join(
        json.dumps({"marker": m, "timestamp": ts})
        for m, ts in (
            ("RUN_START", RUN_START),
            ("TRIGGER_START", TRIGGER_START),
            ("TRIGGER_END", TRIGGER_END),
            ("RUN_END", "2026-11-19T00:03:00Z"),
        )
    ) + "\n"


def _write_run(runs_root: Path, run_id: str, *, faulty: bool) -> None:
    logs = runs_root / run_id / "evidence" / "logs"
    logs.mkdir(parents=True)
    (runs_root / run_id / "markers.jsonl").write_text(_markers(), encoding="utf-8")
    stable = [f"2026-11-19T00:00:{s:02d}Z serving request id=7" for s in range(10, 50, 2)]
    lines = list(stable)
    if faulty:
        # the fault's own signature inside the trigger window ...
        lines += [
            "2026-11-19T00:01:01Z cache ERROR quota exhausted peer=1",
            "2026-11-19T00:01:02Z cache PANIC wedge loop spin",
        ]
        # ... and the same signature persisting well past the trigger
        lines += [
            "2026-11-19T00:01:30Z cache ERROR quota exhausted peer=2",
            "2026-11-19T00:01:50Z cache PANIC wedge loop spin",
        ]
    else:
        lines += ["2026-11-19T00:01:30Z cache checkpoint complete id=9"]
    (logs / "cache.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_metadata(tmp_path: Path) -> Path:
    runs_root = tmp_path / "runs"
    rows = []
    for run_id, channel in ((VULN_RUN, "current"), (FIXED_RUN, "referenceFixed")):
        _write_run(runs_root, run_id, faulty=channel == "current")
        rows.append(
            {
                "instanceId": run_id,
                "scenarioId": "demo-x",
                "round": 1,
                "channel": channel,
                "component": "cache",
                "category": "demo",
                "cwe": ["CWE-400"],
                "vulnerableVersion": "1.0",
                "fixedVersion": "1.1",
                "markers": {
                    "RUN_START": RUN_START,
                    "TRIGGER_START": TRIGGER_START,
                    "TRIGGER_END": TRIGGER_END,
                },
            }
        )
    path = tmp_path / "metadata.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def test_decoupled_baseline_scores_residual_effects(tmp_path: Path) -> None:
    """The effects-only question: with the baseline pinned to pre-trigger
    knowledge, a signature that persists past the trigger stays novel."""
    run_dir = tmp_path / "run"
    logs = run_dir / "evidence" / "logs"
    logs.mkdir(parents=True)
    lines = [
        "2026-11-19T00:00:10Z serving request id=7",
        "2026-11-19T00:00:20Z cache heartbeat ok",  # baseline template
        "2026-11-19T00:01:01Z cache ERROR quota exhausted peer=1",  # trigger
        "2026-11-19T00:01:50Z cache ERROR quota exhausted peer=2",  # residual
        "2026-11-19T00:01:10Z cache heartbeat ok",  # heartbeat rate: 1 -> 4
        "2026-11-19T00:01:20Z cache heartbeat ok",
        "2026-11-19T00:01:30Z cache heartbeat ok",
        "2026-11-19T00:01:40Z cache heartbeat ok",
    ]
    (logs / "cache.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    canonical = d2a_score(run_dir, RUN_START, TRIGGER_START, TRIGGER_END)
    assert canonical["d2a"] == 1.0  # one novel template inside the trigger
    residual = d2a_score(
        run_dir,
        RUN_START,
        "2026-11-19T00:01:04Z",
        "2026-11-19T00:02:04Z",
        baseline_end=TRIGGER_START,
    )
    assert residual["d2a"] == 1.0  # one novel TEMPLATE (the quota-exhausted signature)
    # frequency-shift variant works on the same decoupled bounds: the
    # known heartbeat template jumps from 1 (baseline) to 4 (window)
    shifted = d2b_score(
        run_dir,
        RUN_START,
        "2026-11-19T00:01:04Z",
        "2026-11-19T00:02:04Z",
        baseline_end=TRIGGER_START,
    )
    assert shifted["d2b"] >= 1.0


def test_end_to_end_four_definitions_and_offline_recompute(tmp_path: Path) -> None:
    metadata = _write_metadata(tmp_path)
    exp = tmp_path / "experiments" / "window-sensitivity"
    assert main(
        [
            "--metadata", str(metadata),
            "--runs-root", str(tmp_path / "runs"),
            "--host-slices", str(tmp_path / "host-slices"),  # absent: host methods degrade gracefully
            "--exp", str(exp),
        ]
    ) == 0
    rows = [
        json.loads(line)
        for line in (exp / "scores.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 2  # one row per window, carrying ALL definitions' columns
    vuln_row = next(r for r in rows if r["channel"] == "current")
    assert set(vuln_row["diagnostics"]["windowBounds"]) == {"effect60", "post60", "shift30", "w0"}
    assert len(vuln_row["scores"]) == 4 * 8  # 5 components + 3 fused, per definition
    # persistence is scored: two distinct novel templates in the effects window
    assert vuln_row["scores"]["effect60__d2a"] == 2.0
    assert vuln_row["scores"]["effect60__fuse_L"] >= 2.0
    full = derive(exp)
    # the faulty window fires above the healthy control at every definition
    for definition in ("effect60", "post60", "shift30", "w0"):
        assert full["methods"][f"{definition}__fuse_L"]["hit"]["fpr0.00"] == pytest.approx(1.0)
