"""Unit tests for the D5 modality ablation (pcap parser, fusion rules).

Covers: the pure-python pcap parser on hand-crafted bytes (flows, SYN
flags, orig_len byte accounting, truncation, empty/bad files), the
control-normalized max fusion for detection (zero-FP by construction,
zero-control firing), the per-service memory-delta feature, and the RCA
rank fusion (sum of max-normalized components).
"""
from __future__ import annotations

from pathlib import Path
import json
import struct

import pytest

from benchmark.detection.d5_ablation import control_maxima, fuse
from benchmark.detection.d5_pcap_features import EMPTY_FEATURES, features_for_run, parse_pcap_bytes
from benchmark.detection.d5_rca_ablation import fuse_services, max_normalize, memory_deltas

TRIGGER_START = "2026-11-19T00:01:00Z"
TRIGGER_END = "2026-11-19T00:01:04Z"


def _pcap_header() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _packet(src: bytes, dst: bytes, sport: int, dport: int, flags: int) -> bytes:
    eth = bytes(6) + bytes(6) + struct.pack(">H", 0x0800)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 8192, 0, 0)
    ip_total = 20 + len(tcp)
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src, dst
    )
    return eth + ip + tcp


def _record(packet: bytes, orig_len: int | None = None) -> bytes:
    return struct.pack("<IIII", 1, 2, len(packet), orig_len if orig_len is not None else len(packet)) + packet


def test_pcap_parser_counts_flows_and_syns() -> None:
    flow1 = _packet(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), 1000, 80, 0x02)  # SYN
    flow1_ack = _packet(bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1]), 80, 1000, 0x10)
    flow2 = _packet(bytes([10, 0, 0, 3]), bytes([10, 0, 0, 2]), 2000, 443, 0x18)
    arp = bytes(6) + bytes(6) + struct.pack(">H", 0x0806) + bytes(28)  # non-IP frame
    truncated = _packet(bytes([10, 0, 0, 4]), bytes([10, 0, 0, 2]), 3000, 80, 0x10)
    data = (
        _pcap_header()
        + _record(flow1)
        + _record(flow1_ack)
        + _record(flow2)
        + _record(arp, orig_len=42)
        + _record(truncated[:20], orig_len=len(truncated))  # snaplen truncation
    )
    features = parse_pcap_bytes(data)
    assert features["totalPackets"] == 5
    assert features["totalBytes"] == (
        len(flow1) + len(flow1_ack) + len(flow2) + 42 + len(truncated)
    )  # orig_len, not incl_len, is the byte measure
    assert features["tcpFlows"] == 2  # flow1+ack (one undirected flow) + flow2;
    # the truncated record counts bytes/packets but yields no flow endpoints
    assert features["synFlows"] == 1


def test_pcap_parser_rejects_bad_files() -> None:
    with pytest.raises(ValueError):
        parse_pcap_bytes(b"")
    with pytest.raises(ValueError):
        parse_pcap_bytes(b"not a pcap at all........")
    assert parse_pcap_bytes(_pcap_header()) == EMPTY_FEATURES  # header-only capture


def test_features_for_run_fail_open(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    evidence = run_dir / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "net-empty.pcap").write_bytes(_pcap_header())
    (evidence / "net-bad.pcap").write_bytes(b"garbage!")
    features = features_for_run(run_dir)
    assert features["captures"] == 2
    assert features["parsed"] == 1
    assert features["emptyCaptures"] == 1
    assert features["parseErrors"] == 1
    assert features["totalPackets"] == 0


def test_control_normalized_fusion_is_zero_fp_by_construction() -> None:
    rows = [
        {"channel": "referenceFixed", "scores": {"m1": 5.0, "m2": 0.0}},
        {"channel": "referenceFixed", "scores": {"m1": 3.0, "m2": 0.0}},
        {"channel": "current", "scores": {"m1": 10.0, "m2": 7.0}},
    ]
    maxima = control_maxima(rows, ("m1", "m2"))
    assert maxima == {"m1": 5.0, "m2": 0.0}
    # every control row stays at or below 1.0 — zero FP by construction
    for row in rows:
        if row["channel"] == "referenceFixed":
            assert fuse(row["scores"], maxima, ("m1", "m2")) <= 1.0
    # both components fire: m1 at ratio 2.0, and the zero-control m2 as
    # 2.0 + raw (it never produced a control score, so any positive fires)
    assert fuse({"m1": 10.0, "m2": 7.0}, maxima, ("m1", "m2")) == 9.0
    assert fuse({"m1": 10.0, "m2": 0.0}, maxima, ("m1", "m2")) == 2.0
    assert fuse({"m1": 10.0}, maxima, ("m1",)) == 2.0
    assert fuse({"m1": 4.0}, maxima, ("m1",)) == 0.8  # below 1.0: no fire


def test_memory_deltas_from_stats_stream(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    evidence = run_dir / "evidence"
    evidence.mkdir(parents=True)
    rows = []
    for stamp, name, mem in (
        ("2026-11-19T00:01:01Z", "cache", "10MiB"),
        ("2026-11-19T00:01:03Z", "cache", "50MiB"),
        ("2026-11-19T00:01:02Z", "api", "20MiB"),
        ("2026-11-19T00:01:05Z", "api", "20MiB"),
        ("2026-11-19T00:01:08Z", "late", "99MiB"),  # inside the +15s grace
        ("2026-11-19T00:03:00Z", "cache", "999MiB"),  # outside the window
    ):
        rows.append(
            json.dumps(
                {
                    "collectedAt": stamp,
                    "containers": [{"Name": name, "MemUsage": f"{mem} / 1GiB", "CPUPerc": "0.00%"}],
                }
            )
        )
    (evidence / "metrics.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    deltas = memory_deltas(run_dir, TRIGGER_START, TRIGGER_END)
    assert deltas["cache"] == pytest.approx(40.0)
    assert deltas["api"] == pytest.approx(0.0)
    # 'late' has one in-window sample: no delta is measurable, so it is
    # simply absent from the deltas (the harness scores absent services 0)
    assert "late" not in deltas
    assert 999.0 not in deltas.values()  # out-of-window sample excluded
    empty = memory_deltas(tmp_path / "missing", TRIGGER_START, TRIGGER_END)
    assert empty == {}


def test_rca_rank_fusion_sums_normalized_components() -> None:
    assert max_normalize({"a": 4.0, "b": 2.0}) == {"a": 1.0, "b": 0.5}
    assert max_normalize({"a": 0.0}) == {"a": 0.0}
    services = ["a", "b", "c"]
    errkey = {"a": 4.0, "b": 2.0, "c": 0.0}
    vol = {"a": 2.0, "b": 3.0, "c": 0.0}
    novel = {"a": 0.0, "b": 0.0, "c": 1.0}
    fused = fuse_services([errkey, vol, novel], services)
    # a tops errkey (1.0) + vol (2/3); b tops vol (1.0) + errkey (1/2);
    # c tops novel (1.0) — a wins on multi-baseline agreement
    assert fused["a"] == pytest.approx(1.0 + 2.0 / 3)
    assert fused["b"] == pytest.approx(1.0 + 0.5)
    assert fused["c"] == pytest.approx(1.0)
    assert max(fused, key=lambda s: (fused[s], s)) == "a"
    # empty components contribute nothing
    assert fuse_services([{s: 0.0 for s in services}], services) == {s: 0.0 for s in services}
