"""Unit tests for the T1 temporal evidence profile (paper Fig 3b)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json

from benchmark.detection.t1_temporal_profile import (
    BIN_IDS,
    PRE_BINS,
    assign_bin,
    main,
    template,
)

T0 = datetime(2026, 11, 19, 0, 1, 0, tzinfo=timezone.utc)  # TRIGGER_START
TRIGGER_S = 4


def _stamp(offset: float) -> str:
    return (T0 + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z")


def test_assign_bin_boundaries() -> None:
    ts, te = T0, T0 + timedelta(seconds=TRIGGER_S)
    assert assign_bin(ts, ts, te) == PRE_BINS
    assert assign_bin(te, ts, te) == PRE_BINS
    assert BIN_IDS[assign_bin(ts - timedelta(seconds=0.5), ts, te) or 0] == "pre-10"
    assert BIN_IDS[assign_bin(ts - timedelta(seconds=10), ts, te) or 0] == "pre-10"
    assert BIN_IDS[assign_bin(ts - timedelta(seconds=10.5), ts, te) or 0] == "pre-20"
    assert assign_bin(ts - timedelta(seconds=31), ts, te) is None
    assert BIN_IDS[assign_bin(te + timedelta(seconds=0.5), ts, te) or 0] == "post+10"
    assert BIN_IDS[assign_bin(te + timedelta(seconds=10), ts, te) or 0] == "post+10"
    assert BIN_IDS[assign_bin(te + timedelta(seconds=15), ts, te) or 0] == "post+20"
    assert assign_bin(te + timedelta(seconds=91), ts, te) is None


def _write_run(root: Path, run_id: str, *, vulnerable: bool, log_tail: float) -> None:
    ev = root / run_id / "evidence"
    (ev / "logs").mkdir(parents=True)
    te = TRIGGER_S
    lines = [f"{_stamp(s)} api serving request id={s}" for s in range(-60, int(te + log_tail), 3)]
    # version fingerprint: a periodic line whose wording differs per release
    flavour = "alpha" if vulnerable else "beta"
    lines += [f"{_stamp(s)} api heartbeat schema={flavour}" for s in range(-59, int(te + log_tail), 7)]
    if vulnerable:
        lines.append(f"{_stamp(1)} api WARN token issued to unauthenticated principal")
        lines.append(f"{_stamp(te + 15)} api WARN token issued to unauthenticated principal")
    else:
        lines.append(f"{_stamp(1)} api request rejected status=403")
    lines.sort()
    (ev / "logs" / "api.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # probe container echoes the outcome — must be ignored
    (ev / "logs" / "integration.log").write_text(
        f"{_stamp(2)} probe outcome={'exploited' if vulnerable else 'blocked'} marker-{run_id[:4]}\n",
        encoding="utf-8")
    project = f"oa-experiment-{run_id}"
    rows = []
    for s in range(-2, int(te + 60), 5):
        mem = 200.0
        if vulnerable and 0 <= s <= te + 6:
            mem = 400.0
        rows.append({"collectedAt": _stamp(s), "containers": [
            {"Name": f"{project}-api-1", "MemUsage": f"{mem}MiB / 8GiB", "CPUPerc": "1.0%"}]})
    (ev / "metrics.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _corpus(tmp_path: Path, log_tail: float = 95.0) -> Path:
    runs = tmp_path / "runs"
    meta = []
    for rnd in (1, 2, 3):
        for channel in ("current", "referenceFixed"):
            run_id = f"{'v' if channel == 'current' else 'f'}{rnd}aaaaaa-0000"
            _write_run(runs, run_id, vulnerable=channel == "current", log_tail=log_tail)
            meta.append({"instanceId": run_id, "scenarioId": "demo-auth", "round": rnd,
                         "channel": channel, "category": "llm-agent-application",
                         "markers": {"RUN_START": _stamp(-120), "TRIGGER_START": _stamp(0),
                                     "TRIGGER_END": _stamp(TRIGGER_S)}})
    path = tmp_path / "metadata.jsonl"
    path.write_text("\n".join(json.dumps(m) for m in meta) + "\n", encoding="utf-8")
    return path


def _run(tmp_path: Path, log_tail: float = 95.0) -> dict:  # type: ignore[type-arg]
    meta = _corpus(tmp_path, log_tail)
    out = tmp_path / "out.json"
    assert main(["--metadata", str(meta), "--runs-root", str(tmp_path / "runs"),
                 "--out", str(out)]) == 0
    return json.loads(out.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def test_profile_tracks_onset_and_decay(tmp_path: Path) -> None:
    result = _run(tmp_path)
    bins = result["perScenario"]["demo-auth"]["bins"]
    # pre-trigger: identical behaviour on both channels -> no evidence (null floor)
    for b in ("pre-30", "pre-20", "pre-10"):
        assert bins[b]["L"] is False and bins[b]["Lrev"] is False
        # ... while the raw cross-channel diff fires on the version fingerprint
        assert bins[b]["Lraw"] is True
        assert bins[b]["Lnull"] is False
    assert bins["post+60"]["Lraw"] is True and bins["post+60"]["L"] is False
    assert any("unauthenticated principal" in ex for ex in bins["trigger"]["L_examples"][0])
    # trigger: the vulnerable-only template appears; the blocked path is patched-only
    assert bins["trigger"]["L"] is True
    assert bins["trigger"]["Lrev"] is True
    # the residual line at TE+15 s lands in post+20 only
    assert bins["post+10"]["L"] is False
    assert bins["post+20"]["L"] is True
    assert bins["post+30"]["L"] is False
    # memory: +200 MiB only while the trigger runs (and the first post sample)
    assert bins["trigger"]["M"] is True and bins["trigger"]["Mmem"] is True
    assert bins["post+30"]["M"] is False
    assert bins["trigger"]["Mrev"] is False
    # probe container never contributes (its echo differs per channel)
    assert result["protocol"]["excludedServices"] == ["integration", "otel-collector"]
    agg = result["aggregate"]["trigger"]["L"]
    assert agg == {"k": 1, "n": 1}
    assert result["survival"]["L"]["post+30"] == {"k": 0, "n": 1}


def test_uncovered_bins_are_reported_not_counted(tmp_path: Path) -> None:
    result = _run(tmp_path, log_tail=35.0)
    bins = result["perScenario"]["demo-auth"]["bins"]
    assert bins["post+30"]["L"] is not None
    assert bins["post+50"]["L"] is None
    assert result["aggregate"]["post+50"]["L"] == {"k": 0, "n": 0}


def test_template_sweeps_glued_digits_but_keeps_status() -> None:
    a = template("2026-11-19T00:00:01.1Z [GIN] 2026/11/19 - 00:00:01 | 200 |      1.538\u00b5s | 10.0.0.2 | GET \"/\"")
    b = template("2026-11-19T00:00:02.1Z [GIN] 2026/11/19 - 00:00:02 | 200 |      9.901\u00b5s | 10.0.0.2 | GET \"/\"")
    c = template("2026-11-19T00:00:02.1Z [GIN] 2026/11/19 - 00:00:02 | 403 |      9.901\u00b5s | 10.0.0.2 | GET \"/\"")
    assert a == b
    assert a != c and "403" in c and "200" in a
