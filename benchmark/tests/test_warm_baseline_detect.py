"""Unit tests for the warm-baseline detectors (m_robust, p_latency, p_stall).

Synthesizes run directories with metrics.jsonl, benign-window.json and
tiny Ethernet/IPv4/TCP pcaps (written byte-by-byte with struct), then
checks per-container normalization, exclusions, latency and stall
detection, marker-based window filtering, fail-safe zeros, and the
benchmark specification experiment directory consumed by derive_metrics.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import struct

from benchmark.detection import derive_metrics
from benchmark.detection.warm_baseline_detect import (
    m_robust_score,
    p_scores,
    read_tcp_packets,
    run,
    run_windows,
    score_instance,
)

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
CLIENT = bytes([10, 0, 0, 2])
SERVER = bytes([10, 0, 0, 9])
SYN, ACK, PSH = 0x02, 0x10, 0x08


def _iso(offset: float) -> str:
    return (T0 + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z")


def _epoch(offset: float) -> float:
    return (T0 + timedelta(seconds=offset)).timestamp()


def _frame(src: bytes, sport: int, dst: bytes, dport: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, src, dst) + tcp
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack(">H", 0x0800) + ip


def _write_pcap(path: Path, packets: list[tuple[float, bytes]], big_endian: bool = False) -> None:
    order = ">" if big_endian else "<"
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, frame in sorted(packets, key=lambda p: p[0]):
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        out += struct.pack(order + "IIII", sec, usec, len(frame), len(frame)) + frame
    path.write_bytes(out)


def _exchange(t: float, port: int, response_delay: float | None, answer_syn: bool = True
              ) -> list[tuple[float, bytes]]:
    """One client connection to SERVER:8080 starting at epoch t."""
    pkts = [(t, _frame(CLIENT, port, SERVER, 8080, SYN))]
    if not answer_syn:
        return pkts
    pkts.append((t + 0.0005, _frame(SERVER, 8080, CLIENT, port, SYN | ACK)))
    pkts.append((t + 0.001, _frame(CLIENT, port, SERVER, 8080, PSH | ACK, b"GET / HTTP/1.1\r\n\r\n")))
    if response_delay is not None:
        pkts.append((t + 0.001 + response_delay,
                     _frame(SERVER, 8080, CLIENT, port, PSH | ACK, b"HTTP/1.1 200 OK\r\n\r\n")))
    return pkts


def _metrics_line(offset: float, containers: dict[str, tuple[float, float]]) -> str:
    rows = [
        {"Name": name, "CPUPerc": f"{cpu:.2f}%", "MemUsage": f"{mem:.1f}MiB / 4GiB"}
        for name, (cpu, mem) in containers.items()
    ]
    return json.dumps({"collectedAt": _iso(offset), "containers": rows})


def _run_dir(root: Path, run_id: str) -> Path:
    run_dir = root / run_id
    (run_dir / "evidence").mkdir(parents=True)
    (run_dir / "evidence" / "benign-window.json").write_text(
        json.dumps({"benignStart": _iso(0), "benignEnd": _iso(60)}), encoding="utf-8"
    )
    return run_dir


def _instance(run_id: str, channel: str, start: float = 60, end: float = 90) -> dict[str, object]:
    return {
        "instanceId": run_id, "scenarioId": "scen-a", "round": 1, "channel": channel,
        "component": "redis",
        "markers": {"RUN_START": _iso(-300), "TRIGGER_START": _iso(start),
                    "TRIGGER_END": _iso(end), "RUN_END": _iso(100)},
    }


def _write_metrics(run_dir: Path, window_target_cpu: float) -> None:
    lines = []
    for i, offset in enumerate(range(0, 60, 5)):  # 12 warm baseline samples
        lines.append(_metrics_line(offset, {
            "p-target-1": (1.0 + 0.2 * (i % 3), 100.0),
            "p-rabbitmq-1": (50.0 if i % 2 else 800.0, 300.0),
            "p-integration-1": (1.0, 50.0),
        }))
    for i, offset in enumerate(range(60, 92, 5)):  # window samples (+ forced end sample)
        lines.append(_metrics_line(offset, {
            "p-target-1": (window_target_cpu, 100.0),
            "p-rabbitmq-1": (800.0 if i % 2 else 50.0, 300.0),
            "p-integration-1": (900.0, 3000.0),
        }))
    # a container that only appears in the last 3 baseline samples, then spikes
    short = [_metrics_line(o, {"p-late-1": (1.0, 10.0)}) for o in (45, 50, 55)]
    short.append(_metrics_line(70, {"p-late-1": (999.0, 2000.0)}))
    (run_dir / "evidence" / "metrics.jsonl").write_text("\n".join(lines + short) + "\n",
                                                        encoding="utf-8")


# ------------------------------------------------------------- m_robust


def test_m_robust_normalizes_per_container_and_excludes_integration(tmp_path: Path) -> None:
    hot = _run_dir(tmp_path, "hot")
    _write_metrics(hot, window_target_cpu=200.0)
    win = run_windows(_instance("hot", "current"), hot)
    assert win is not None and win["baseStart"] == _epoch(0)
    score, diag = m_robust_score(hot, win)
    assert diag["container"] == "p-target-1" and diag["metric"] == "cpu"
    assert diag["baselineSamples"] == 12 and score > 30
    assert diag["seriesSkippedShortBaseline"] >= 1  # p-late-1 (3 baseline samples) skipped

    calm = _run_dir(tmp_path, "calm")
    _write_metrics(calm, window_target_cpu=1.2)
    calm_score, calm_diag = m_robust_score(calm, run_windows(_instance("calm", "current"), calm) or {})
    # the RabbitMQ-style neighbour swings 50<->800% in baseline AND window: it must not dominate
    assert calm_score < 2.0
    assert calm_diag["container"] != "p-integration-1"


# ------------------------------------------------------------------ pcap


def _write_pcaps(run_dir: Path, window_delay: float, stalled_window: bool = False,
                 big_endian: bool = False) -> None:
    base: list[tuple[float, bytes]] = []
    for k, off in enumerate(range(1, 56, 5)):
        base += _exchange(_epoch(off), 40000 + k, 0.010)
    window: list[tuple[float, bytes]] = []
    for k, off in enumerate(range(61, 89, 3)):
        if stalled_window:
            window += _exchange(_epoch(off), 41000 + k, None, answer_syn=False)
        else:
            window += _exchange(_epoch(off), 41000 + k, window_delay)
    window.append((_epoch(95), _frame(CLIENT, 39999, SERVER, 8080, ACK)))  # capture tail
    _write_pcap(run_dir / "evidence" / "pretrigger-net-oa.pcap", base, big_endian)
    _write_pcap(run_dir / "evidence" / "net-oa.pcap", window, big_endian)


def test_read_tcp_packets_handles_both_byte_orders(tmp_path: Path) -> None:
    run_dir = _run_dir(tmp_path, "be")
    _write_pcaps(run_dir, 0.010, big_endian=True)
    packets = read_tcp_packets((run_dir / "evidence" / "net-oa.pcap").read_bytes())
    assert packets and packets[0][2] == 41000 and packets[0][4] == 8080
    assert any(p[6] > 0 for p in packets)


def test_p_latency_detects_added_response_delay(tmp_path: Path) -> None:
    slow = _run_dir(tmp_path, "slow")
    _write_pcaps(slow, window_delay=0.210)
    lat, stall, diag = p_scores(slow, run_windows(_instance("slow", "current"), slow) or {})
    assert lat > 5.0 and diag["latency"]["endpoint"] == "10.0.0.9:8080"
    assert diag["latency"]["baselineN"] >= 5 and stall == 0.0

    fast = _run_dir(tmp_path, "fast")
    _write_pcaps(fast, window_delay=0.010)
    lat_fast, _, _ = p_scores(fast, run_windows(_instance("fast", "current"), fast) or {})
    assert lat_fast < 2.0


def test_p_stall_detects_unanswered_syns(tmp_path: Path) -> None:
    stalled = _run_dir(tmp_path, "stalled")
    _write_pcaps(stalled, 0.010, stalled_window=True)
    _lat, stall, diag = p_scores(stalled, run_windows(_instance("stalled", "current"), stalled) or {})
    assert diag["stall"]["windowCount"] >= 9 and diag["stall"]["baselineCount"] == 0
    assert stall >= 9.0


def test_window_filtering_follows_instance_markers(tmp_path: Path) -> None:
    run_dir = _run_dir(tmp_path, "matched")
    base: list[tuple[float, bytes]] = []
    for k, off in enumerate(range(1, 56, 5)):
        base += _exchange(_epoch(off), 40000 + k, 0.010)
    window: list[tuple[float, bytes]] = []
    for k, off in enumerate(range(61, 89, 2)):
        delay = 0.210 if off >= 75 else 0.010  # the slow part lies after a short matched window
        window += _exchange(_epoch(off), 41000 + k, delay)
    _write_pcap(run_dir / "evidence" / "pretrigger-net-oa.pcap", base)
    _write_pcap(run_dir / "evidence" / "net-oa.pcap", window)
    full, _, _ = p_scores(run_dir, run_windows(_instance("matched", "current"), run_dir) or {})
    short_inst = _instance("matched", "current", start=60, end=70)
    short, _, _ = p_scores(run_dir, run_windows(short_inst, run_dir) or {})
    assert full > 5.0 and short < 2.0


def test_missing_evidence_scores_zero_without_crashing(tmp_path: Path) -> None:
    empty = _run_dir(tmp_path, "empty")
    row = score_instance((_instance("empty", "current"), str(tmp_path)))
    assert row["scores"] == {"m_robust": 0.0, "p_latency": 0.0, "p_stall": 0.0}
    assert row["diagnostics"]["m_robust"]["reason"] == "metrics.jsonl missing"
    assert "reason" in row["diagnostics"]["pcap"]
    no_markers = dict(_instance("empty", "current"))
    no_markers["markers"] = {}
    assert score_instance((no_markers, str(tmp_path)))["diagnostics"]["reason"]
    assert empty.exists()


# -------------------------------------------------------- experiment dir


def test_run_writes_adr021_dir_consumed_by_derive_metrics(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    for run_id, cpu, delay in (("f1", 200.0, 0.210), ("s1", 1.2, 0.010), ("s2", 1.1, 0.010)):
        run_dir = _run_dir(runs, run_id)
        _write_metrics(run_dir, cpu)
        _write_pcaps(run_dir, delay)
    meta = tmp_path / "metadata.jsonl"
    rows = [_instance("f1", "current"), _instance("s1", "referenceFixed"),
            {**_instance("s2", "referenceFixed"), "round": 2}]
    meta.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    summary = run(meta, runs, tmp_path / "exp", "warm-detect", workers=2)
    exp = tmp_path / "exp" / "warm-detect"
    assert summary["windows"] == 3 and (exp / "MANIFEST.json").exists()
    scored = [json.loads(x) for x in (exp / "scores.jsonl").read_text().splitlines()]
    assert {r["instanceId"] for r in scored} == {"f1", "s1", "s2"}
    full = derive_metrics.derive(exp)
    assert {"m_robust", "p_latency"} <= set(full["methods"])
    assert full["methods"]["m_robust"]["hit"]["fpr0.00"] == 1.0
