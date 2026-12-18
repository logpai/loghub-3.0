"""Unit tests for the D2 single-channel window detector (benchmark specification T2).

Builds a synthetic two-channel corpus with docker-timestamped logs, a
metrics stream and host slices; under test are the frozen evaluation
contract (thresholds from controls only, zero-FP headline), each method's
score reacting to the right kind of evidence, and the T1 oracle row.
"""
from __future__ import annotations

from pathlib import Path
import json

from benchmark.detection.d2_single_channel import main

RUN_START = "2026-11-19T00:00:00Z"
TRIGGER_START = "2026-11-19T00:01:00Z"
TRIGGER_END = "2026-11-19T00:01:04Z"
SCENARIO = "demo-x"
VULN_RUN = "aaaaaaaa-0000-0000-0000-000000000001"
FIXED_RUN = "aaaaaaaa-0000-0000-0000-000000000002"


def _markers() -> str:
    return "\n".join(
        json.dumps({"marker": m, "timestamp": ts})
        for m, ts in (
            ("RUN_START", RUN_START),
            ("TRIGGER_START", TRIGGER_START),
            ("TRIGGER_END", TRIGGER_END),
            ("RUN_END", "2026-11-19T00:02:00Z"),
        )
    ) + "\n"


def _write_run(runs_root: Path, run_id: str, *, novel: bool, spike: bool) -> None:
    run_dir = runs_root / run_id
    logs = run_dir / "evidence" / "logs"
    logs.mkdir(parents=True)
    (run_dir / "markers.jsonl").write_text(_markers(), encoding="utf-8")
    serving = "api serving request id=7"  # one stable template, both segments
    baseline = [f"2026-11-19T00:00:{s:02d}Z {serving}" for s in range(10, 50, 2)]
    trigger = [f"{TRIGGER_START[:-1]}0{z} serving request id=7".replace("Z0Z", "Z0") for z in range(1)]
    trigger = [f"2026-11-19T00:01:0{s}Z {serving}" for s in (1, 2)]
    trigger.append("2026-11-19T00:01:03Z api credential dump path=/etc/shadow" if novel else f"2026-11-19T00:01:03Z {serving}")
    (logs / "api.log").write_text("\n".join(baseline + trigger) + "\n", encoding="utf-8")

    metric_rows = []
    rows_def = [
        ("00:00:30", "10MiB"),
        ("00:00:50", "12MiB"),
        ("00:01:02", "500MiB" if spike else "11MiB"),
        ("00:01:03", "20MiB" if spike else "10.5MiB"),
    ]
    for stamp, mem in rows_def:
        metric_rows.append(
            json.dumps(
                {
                    "collectedAt": f"2026-11-19T{stamp}Z",
                    "containers": [{"Name": "api", "MemUsage": f"{mem} / 1GiB", "CPUPerc": "0.00%"}],
                }
            )
        )
    (run_dir / "evidence" / "metrics.jsonl").write_text("\n".join(metric_rows) + "\n", encoding="utf-8")


def _make_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    runs_root = tmp_path / "runs"
    _write_run(runs_root, VULN_RUN, novel=True, spike=True)
    _write_run(runs_root, FIXED_RUN, novel=False, spike=False)
    host = tmp_path / "host-slices"
    vuln_slice = host / VULN_RUN
    vuln_slice.mkdir(parents=True)
    rows = [
        {"collectedAt": "2026-11-19T00:00:40Z", "source": "journald", "record": {"MESSAGE": "sshd accepted"}} ,
        {"collectedAt": "2026-11-19T00:01:02Z", "source": "journald", "record": {"MESSAGE": "kernel oom unusual-event"}},
    ]
    (vuln_slice / "host-journald-20261119.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    stats_rows = [
        {"collectedAt": "2026-11-19T00:00:20Z", "source": "docker-stats", "record": {"containers": [{"Name": f"oa-experiment-{VULN_RUN}-api-1", "MemUsage": "10MiB / 1GiB"}]}},
        {"collectedAt": "2026-11-19T00:00:45Z", "source": "docker-stats", "record": {"containers": [{"Name": f"oa-experiment-{VULN_RUN}-api-1", "MemUsage": "12MiB / 1GiB"}]}},
        {"collectedAt": "2026-11-19T00:01:02Z", "source": "docker-stats", "record": {"containers": [{"Name": f"oa-experiment-{VULN_RUN}-api-1", "MemUsage": "400MiB / 1GiB"}]}},
    ]
    (vuln_slice / "docker-stats.jsonl").write_text("\n".join(json.dumps(r) for r in stats_rows) + "\n", encoding="utf-8")
    fixed_slice = host / FIXED_RUN
    fixed_slice.mkdir(parents=True)
    (fixed_slice / "host-journald-20261119.jsonl").write_text(
        json.dumps({"collectedAt": "2026-11-19T00:01:02Z", "source": "journald", "record": {"MESSAGE": "sshd accepted"}}) + "\n",
        encoding="utf-8",
    )
    (fixed_slice / "docker-stats.jsonl").write_text(
        "\n".join(
            json.dumps({"collectedAt": t, "source": "docker-stats", "record": {"containers": [{"Name": f"oa-experiment-{FIXED_RUN}-api-1", "MemUsage": m + " / 1GiB"}]}})
            for t, m in (("2026-11-19T00:00:20Z", "10MiB"), ("2026-11-19T00:00:45Z", "12MiB"), ("2026-11-19T00:01:02Z", "11MiB"))
        )
        + "\n",
        encoding="utf-8",
    )
    metadata = tmp_path / "metadata.jsonl"
    rows_meta = []
    for run_id, channel in ((VULN_RUN, "current"), (FIXED_RUN, "referenceFixed")):
        rows_meta.append(
            {
                "instanceId": run_id,
                "scenarioId": SCENARIO,
                "round": 1,
                "channel": channel,
                "component": "api",
                "markers": {"RUN_START": RUN_START, "TRIGGER_START": TRIGGER_START, "TRIGGER_END": TRIGGER_END},
            }
        )
    metadata.write_text("\n".join(json.dumps(r) for r in rows_meta) + "\n", encoding="utf-8")
    return runs_root, host, metadata


def test_d2_methods_scores_and_frozen_evaluation(tmp_path: Path, capsys) -> None:
    runs_root, host, metadata = _make_tree(tmp_path)
    out = tmp_path / "d2"

    rc = main(["--metadata", str(metadata), "--runs-root", str(runs_root), "--host-slices", str(host), "--out", str(out)])
    assert rc == 0

    rows = [json.loads(line) for line in (out / "d2-results.jsonl").read_text(encoding="utf-8").splitlines()]
    vuln = next(r for r in rows if r["channel"] == "current")
    fixed = next(r for r in rows if r["channel"] == "referenceFixed")

    # D2a: the novel credential line is a new template only for the vulnerable run
    assert vuln["scores"]["d2a"] >= 1
    assert fixed["scores"]["d2a"] == 0
    # D2b: only upward count shifts count; both sides keep a stable rate
    assert vuln["scores"]["d2b"] == 0 and fixed["scores"]["d2b"] == 0
    # D2d: the memory spike scores, the flat control does not (z below 1)
    assert vuln["scores"]["d2d"] > 1
    assert fixed["scores"]["d2d"] < 1
    # D2d intra-window growth: 480MiB swing on vuln, ~1MiB on the control
    assert vuln["scores"]["d2d_intra_mem"] == 480.0
    assert fixed["scores"]["d2d_intra_mem"] <= 2.0
    # D2d host-scope: real baseline exists in the resident-collector slices
    assert vuln["scores"]["d2d_host"] > 1
    assert fixed["scores"]["d2d_host"] == 0  # negative z is not a detection
    # D2c: host-slice novelty only in the vulnerable slice; baseline line known
    assert vuln["scores"]["d2c"] >= 1
    assert fixed["scores"]["d2c"] == 0
    assert vuln["scores"]["hostBaselineTemplates"] >= 1

    summary = json.loads(capsys.readouterr().out)
    methods = {ev["method"]: ev for ev in summary["evaluations"]}
    assert methods["d2a"]["hitZeroFP"] == 1.0  # 1 vuln window, 0 fixed positives
    assert methods["d2a"]["auc"] == 1.0
    assert methods["d2a"]["scenariosDetected"] == 1
    assert methods["d2d"]["hitZeroFP"] == 1.0
    assert methods["d2c"]["hitZeroFP"] == 1.0
    assert methods["floor"]["auc"] < 1.0  # raw volume alone is not discriminative here
    assert summary["oracle"]["scenariosDetected"] == 1
    assert summary["instances"] == 2
    assert summary["skipped"] == []


def test_d2_frequency_shift_catches_rate_bursts(tmp_path: Path) -> None:
    """A rate burst of a KNOWN template must fire D2b while D2a stays silent."""
    from benchmark.detection.d2_single_channel import d2a_score, d2b_score

    runs_root = tmp_path / "runs"
    run_dir = runs_root / "r1"
    logs = run_dir / "evidence" / "logs"
    logs.mkdir(parents=True)
    burst = "api retry upstream timeout after <DUR>"
    baseline = [f"2026-11-19T00:00:{s:02d}Z {burst}" for s in range(0, 60, 2)]  # 30 lines / 60s
    trigger = [f"2026-11-19T00:01:{s:02d}Z {burst}" for s in range(0, 4)]  # 4 lines / 4s ≈ same rate × 15
    trigger = trigger + [f"2026-11-19T00:01:0{s}Z {burst}" for s in range(0, 4)] * 4  # ~20 lines: burst
    (logs / "api.log").write_text("\n".join(baseline + trigger) + "\n", encoding="utf-8")

    a = d2a_score(run_dir, RUN_START, TRIGGER_START, TRIGGER_END)
    b = d2b_score(run_dir, RUN_START, TRIGGER_START, TRIGGER_END)
    assert a["d2a"] == 0  # the template is known — novelty is blind to rate
    assert b["d2b"] >= 1  # the burst is a significant upward shift
