"""Unit tests for the chaos positive-control track (injector, runner guard, packer).

Docker/nsenter are stubbed via PATH-injected fakes that record every call, so
no daemon is needed. Under test: spec validation against the pre-registered
condition set; the controller is fail-open, logs every action, injects only
for fault runs, reverts what it applied, and stops idempotently; the runner
refuses chaos outside a single live control-channel run; the packer keeps
complete fault/sham pairs, encodes the evaluation role in ``channel``, and
emits a matched-duration view.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
import stat
import textwrap

import pytest

from tools.defect_lab import chaos as chaos_module
from tools.defect_lab.chaos import (
    CONDITIONS,
    ChaosController,
    ChaosSpecError,
    cpu_hog_command,
    mem_hog_command,
    parse_spec,
)
from tools.defect_lab.chaos_dataset import load_chaos_ledgers, matched_view, pack_chaos
from tools.defect_lab.runner import DefectLabError, resolve_scenario, run_channel

FAKE_DOCKER = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys, time
    args = sys.argv[1:]
    with open(os.environ["CHAOS_CALLS"], "a") as fh:
        fh.write(json.dumps(["docker", *args]) + "\\n")
    cmd = args[0] if args else ""
    if cmd == "ps":
        print("redis\\tproj-redis-1")
        print("integration\\tproj-integration-1")
        print("grafana\\tproj-grafana-1")
    elif cmd == "inspect":
        print("4242")
    elif cmd == "exec":
        if "python3" in args and "-c" in args and len(args) > 6:
            print(json.dumps({"t": "2026-12-01T00:00:00Z", "ok": True, "status": 200,
                              "ms": 1.0, "err": None, "service": "redis"}), flush=True)
            time.sleep(0.2)
        elif "sh" in args:
            time.sleep(float(os.environ.get("CHAOS_HOG_SLEEP", "2")))
    elif cmd in ("pause", "unpause", "restart"):
        pass
    sys.exit(int(os.environ.get("CHAOS_DOCKER_RC", "0")) if cmd in ("pause",) else 0)
    """
)

FAKE_NSENTER = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys
    args = sys.argv[1:]
    with open(os.environ["CHAOS_CALLS"], "a") as fh:
        fh.write(json.dumps(["nsenter", *args]) + "\\n")
    if "link" in args:
        print("1: lo: <LOOPBACK,UP> mtu 65536")
        print("2: eth0@if9: <BROADCAST,UP> mtu 1500")
        print("3: eth1@if11: <BROADCAST,UP> mtu 1500")
    sys.exit(0)
    """
)


def _exe(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture()
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _exe(bin_dir, "docker", FAKE_DOCKER)
    _exe(bin_dir, "nsenter", FAKE_NSENTER)
    calls = tmp_path / "calls.jsonl"
    calls.write_text("", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("CHAOS_CALLS", str(calls))
    monkeypatch.setenv("CHAOS_HOG_SLEEP", "0.5")
    return calls


def _calls(path: Path) -> list[list[str]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _events(evidence: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in (evidence / "chaos.jsonl").read_text(encoding="utf-8").splitlines()
        if line
    ]


def _controller(tmp_path: Path, **spec: object) -> ChaosController:
    parsed = parse_spec(json.dumps({"holdSeconds": 1, **spec}))
    return ChaosController(
        project="proj", component="redis", evidence_dir=tmp_path / "evidence", spec=parsed
    )


# ------------------------------------------------------------------- spec


def test_parse_spec_accepts_preregistered_conditions_only() -> None:
    spec = parse_spec('{"fault": "delay", "level": "high"}')
    assert spec["condition"] == "delay-high"
    assert spec["conditionIndex"] == CONDITIONS.index(("delay", "high")) + 1
    assert spec["role"] == "fault" and spec["holdSeconds"] == 30.0
    assert parse_spec('{"role": "sham", "fault": "cpu"}')["role"] == "sham"
    for bad in (
        "not json",
        "[]",
        '{"fault": "disk"}',
        '{"fault": "mem", "level": "high"}',  # not in the pre-registered set
        '{"fault": "cpu", "role": "chaos"}',
        '{"fault": "cpu", "holdSeconds": 0}',
    ):
        with pytest.raises(ChaosSpecError):
            parse_spec(bad)


def test_hog_commands_are_bounded_and_self_terminating() -> None:
    cpu = cpu_hog_command(30)
    assert cpu[:2] == ["sh", "-c"] and "+ 30" in cpu[2] and "-lt $end" in cpu[2]
    mem = mem_hog_command(384, 30)
    assert f"head -c {384 * 1024 * 1024} /dev/zero" in mem[2] and "sleep 30" in mem[2]
    assert mem[2].endswith("| tail > /dev/null")


# ------------------------------------------------------------- controller


def test_delay_fault_applies_netem_on_non_loopback_ifaces_and_reverts(
    tmp_path: Path, fake_bin: Path
) -> None:
    ctrl = _controller(tmp_path, fault="delay", level="base")
    ctrl.start()
    start, end = ctrl.run_fault_window()
    ctrl.stop()
    ctrl.stop()  # idempotent
    assert ctrl.applied and start < end
    calls = _calls(fake_bin)
    added = [c for c in calls if c[:1] == ["nsenter"] and "replace" in c]
    removed = [c for c in calls if c[:1] == ["nsenter"] and "del" in c]
    assert sorted(c[c.index("dev") + 1] for c in added) == ["eth0", "eth1"]
    assert all("200ms" in c for c in added)
    assert sorted(c[c.index("dev") + 1] for c in removed) == ["eth0", "eth1"]
    kinds = [e["kind"] for e in _events(tmp_path / "evidence")]
    assert kinds[0] == "init" and "fault_applied" in kinds and "fault_window" in kinds
    init = _events(tmp_path / "evidence")[0]
    assert init["targetService"] == "redis" and init["targetContainer"] == "proj-redis-1"
    workload = (tmp_path / "evidence" / "chaos-workload.jsonl").read_text(encoding="utf-8")
    assert '"service": "redis"' in workload


def test_sham_run_injects_nothing_but_holds_and_runs_workload(
    tmp_path: Path, fake_bin: Path
) -> None:
    ctrl = _controller(tmp_path, role="sham", fault="pause", level="base")
    ctrl.start()
    ctrl.run_fault_window()
    ctrl.stop()
    assert not ctrl.applied
    calls = _calls(fake_bin)
    assert not any(c[1:2] in (["pause"], ["unpause"], ["restart"]) for c in calls)
    assert not any(c[:1] == ["nsenter"] for c in calls)
    assert any(c[1:2] == ["exec"] and "python3" in c for c in calls)  # workload ran
    kinds = [e["kind"] for e in _events(tmp_path / "evidence")]
    assert "sham_hold_start" in kinds and "fault_applied" not in kinds


def test_pause_fault_unpauses_and_cpu_fault_waits_for_hogs(
    tmp_path: Path, fake_bin: Path
) -> None:
    pause = _controller(tmp_path / "p", fault="pause", level="base")
    pause.start()
    pause.run_fault_window()
    pause.stop()
    calls = _calls(fake_bin)
    assert ["docker", "pause", "proj-redis-1"] in calls
    assert ["docker", "unpause", "proj-redis-1"] in calls

    cpu = _controller(tmp_path / "c", fault="cpu", level="high")
    cpu.start()
    cpu.run_fault_window()
    cpu.stop()
    hogs = [c for c in _calls(fake_bin) if c[1:2] == ["exec"] and "sh" in c]
    assert len(hogs) == 4 and cpu.applied
    assert "hogs_finished" in [e["kind"] for e in _events(tmp_path / "c" / "evidence")]


def test_failed_pause_is_recorded_not_raised(
    tmp_path: Path, fake_bin: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHAOS_DOCKER_RC", "1")
    ctrl = _controller(tmp_path, fault="pause", level="base")
    ctrl.start()
    ctrl.run_fault_window()
    ctrl.stop()
    assert not ctrl.applied
    assert "fault_failed" in [e["kind"] for e in _events(tmp_path / "evidence")]
    assert ["docker", "unpause", "proj-redis-1"] not in _calls(fake_bin)


def test_missing_target_is_fail_open(tmp_path: Path, fake_bin: Path) -> None:
    parsed = parse_spec('{"fault": "restart", "holdSeconds": 1}')
    ctrl = ChaosController(
        project="proj", component="no-such-component", evidence_dir=tmp_path / "ev", spec=parsed
    )
    ctrl.start()
    ctrl.run_fault_window()
    ctrl.stop()
    assert not ctrl.applied
    assert not any(c[1:2] == ["restart"] for c in _calls(fake_bin))


# ------------------------------------------------------------ runner guard


def test_runner_refuses_chaos_outside_live_control_channel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = resolve_scenario("redis-protocol-allocation-amplification")
    monkeypatch.setenv(chaos_module.CHAOS_ENV, '{"fault": "cpu"}')
    monkeypatch.setenv("OA_DEFECT_ALLOW_LIVE", "1")
    monkeypatch.delenv("OA_DEFECT_COLLECT", raising=False)
    with pytest.raises(DefectLabError, match="control channel"):
        run_channel(manifest, "current")
    with pytest.raises(DefectLabError, match="OA_DEFECT_COLLECT"):
        run_channel(manifest, "referenceFixed")
    monkeypatch.setenv(chaos_module.CHAOS_ENV, '{"fault": "disk"}')
    with pytest.raises(DefectLabError, match="unknown chaos fault"):
        run_channel(manifest, "referenceFixed")


# ------------------------------------------------------------------ packer

SCEN = "redis-protocol-allocation-amplification"


def _write_chaos_run(runs: Path, run_id: str, role: str, applied: bool) -> None:
    run_dir = runs / run_id
    (run_dir / "evidence" / "logs").mkdir(parents=True)
    times = {
        "RUN_START": "2026-12-01T00:00:00Z",
        "TRIGGER_START": "2026-12-01T00:01:00Z",
        "FAULT_START": "2026-12-01T00:01:05Z",
        "FAULT_END": "2026-12-01T00:01:35Z",
        "TRIGGER_END": "2026-12-01T00:01:36Z",
        "RUN_END": "2026-12-01T00:01:40Z",
    }
    (run_dir / "markers.jsonl").write_text(
        "".join(json.dumps({"marker": m, "timestamp": t}) + "\n" for m, t in times.items()),
        encoding="utf-8",
    )
    (run_dir / "evidence" / "logs" / "redis.log").write_text("x\n", encoding="utf-8")
    (run_dir / "evidence" / "metrics.jsonl").write_text('{"containers": []}\n', encoding="utf-8")
    events = [
        {"kind": "init", "targetService": "redis", "targetContainer": "p-redis-1", "holdSeconds": 30},
        {"kind": "fault_window", "applied": applied, "faultStart": times["FAULT_START"],
         "faultEnd": times["FAULT_END"]},
    ]
    (run_dir / "evidence" / "chaos.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in events), encoding="utf-8"
    )
    (run_dir / "run-manifest.json").write_text(
        json.dumps({"runId": run_id, "channel": "referenceFixed", "status": "passed",
                    "assertions": [{"status": "passed"}], "observables": {},
                    "cleanup": {"confirmed": True}}),
        encoding="utf-8",
    )


def test_pack_chaos_pairs_roles_views_and_dedupe(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _write_chaos_run(runs, "f-old", "fault", True)
    _write_chaos_run(runs, "f1", "fault", True)
    _write_chaos_run(runs, "s1", "sham", False)
    _write_chaos_run(runs, "f2", "fault", False)  # condition 2 has no sham -> dropped
    ledger = tmp_path / "ledger.tsv"
    ledger.write_text(
        f"1\tcpu-base\t{SCEN}\tfault\tf-old\tfailed\n"
        f"1\tcpu-base\t{SCEN}\tfault\tf1\tpassed\n"
        f"1\tcpu-base\t{SCEN}\tsham\ts1\tpassed\n"
        f"2\tmem-base\t{SCEN}\tfault\tf2\tpassed\n",
        encoding="utf-8",
    )
    entries, _, superseded = load_chaos_ledgers([str(ledger)])
    assert superseded == 1 and len(entries) == 3

    v1 = tmp_path / "v1.jsonl"
    v1.write_text(
        json.dumps({"scenarioId": SCEN, "channel": "referenceFixed",
                    "markers": {"TRIGGER_START": "2026-11-01T00:00:00Z",
                                "TRIGGER_END": "2026-11-01T00:00:04Z"}}) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    summary = pack_chaos([str(ledger)], out, runs_root=runs, v1_metadata=v1)
    rows = [json.loads(x) for x in (out / "metadata.jsonl").read_text().splitlines()]
    assert {r["instanceId"] for r in rows} == {"f1", "s1"}
    by_id = {r["instanceId"]: r for r in rows}
    assert by_id["f1"]["channel"] == "current" and by_id["s1"]["channel"] == "referenceFixed"
    assert all(r["trueChannel"] == "referenceFixed" for r in rows)
    assert by_id["f1"]["round"] == 1 and by_id["f1"]["comparisonId"] == f"chaos:{SCEN}:cpu-base"
    assert by_id["f1"]["chaos"]["applied"] and not by_id["s1"]["chaos"]["applied"]
    assert by_id["f1"]["markers"]["TRIGGER_START"] == "2026-12-01T00:01:00Z"
    assert any("incomplete pairs" in w for w in summary["warnings"])
    matched = [json.loads(x) for x in (out / "metadata-matched.jsonl").read_text().splitlines()]
    assert len(matched) == 2
    m = {r["instanceId"]: r for r in matched}["f1"]
    assert m["markers"]["TRIGGER_START"] == "2026-12-01T00:01:05Z"
    assert m["markers"]["TRIGGER_END"] == "2026-12-01T00:01:09Z"
    assert m["chaos"]["matchedSeconds"] == 4.0
    assert summary["byCondition"]["cpu-base"] == {"pairs": 1, "faultApplied": 1, "faultNotApplied": 0}


def test_matched_view_caps_at_fault_end_and_needs_markers() -> None:
    row = {
        "markers": {"TRIGGER_START": "a", "TRIGGER_END": "b"},
        "rawMarkers": {"FAULT_START": "2026-12-01T00:00:00Z", "FAULT_END": "2026-12-01T00:00:10Z"},
        "chaos": {},
    }
    capped = matched_view(row, 60.0)
    assert capped is not None and capped["markers"]["TRIGGER_END"] == "2026-12-01T00:00:10Z"
    assert matched_view(row, None) is None
    assert matched_view({**row, "rawMarkers": {}}, 5.0) is None


# ------------------------------------------------------------ workload-only


def test_workload_only_controller_never_injects(tmp_path: Path, fake_bin: Path) -> None:
    ctrl = ChaosController(
        project="proj", component="redis", evidence_dir=tmp_path / "evidence", spec=None
    )
    ctrl.start()
    with pytest.raises(RuntimeError):
        ctrl.run_fault_window()
    ctrl.stop()
    calls = _calls(fake_bin)
    assert any(c[1:2] == ["exec"] and "python3" in c for c in calls)  # workload ran
    assert not any(c[1:2] in (["pause"], ["unpause"], ["restart"]) for c in calls)
    assert not any(c[:1] == ["nsenter"] for c in calls)
    init = _events(tmp_path / "evidence")[0]
    assert init["kind"] == "init" and init["role"] == "workload"


def test_runner_refuses_workload_mode_without_live_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = resolve_scenario("demo-synthetic-differential")
    monkeypatch.delenv(chaos_module.CHAOS_ENV, raising=False)
    monkeypatch.setenv(chaos_module.WORKLOAD_ENV, "1")
    with pytest.raises(DefectLabError, match="OA_DEFECT_WORKLOAD"):
        run_channel(manifest, "referenceFixed")
