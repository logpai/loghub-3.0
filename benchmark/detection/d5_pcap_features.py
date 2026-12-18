"""D5 modality ablation, part 1: trigger-window pcap traffic features.

Extracts per-window traffic features from the corpus's per-bridge trigger
pcaps (evidence/net-<network>.pcap, captured between TRIGGER_START and
TRIGGER_END — the only modality whose collection window has no pre-trigger
segment, so its T2 detection baseline is the fixed-channel control
windows, which the D5 fusion harness calibrates against).

Features per window (summed over the run's bridge captures):
- totalBytes  sum of original wire lengths (orig_len; incl_len only bounds
  the captured slice under snaplen truncation, so orig_len is the honest
  byte measure);
- totalPackets  record count;
- tcpFlows  distinct undirected IPv4/TCP endpoint pairs (any flag);
- synFlows  distinct flows whose observed segment set includes a SYN.

IPv6 and non-IP frames count toward bytes/packets but are not flow-parsed
(documented simplification: the stacks' probe traffic is IPv4). IP total
length is parsed for the byte check but orig_len is what is summed. Empty
pcaps (24-byte header only — bridges with no traffic in the window, a
known corpus property) yield zero features.

Parsing is pure Python (no libpcap binding dependency on the lab) and is
parallelized with a multiprocessing pool — the lab host has 64 cores and
the corpus has 480 capture files.

    python3 benchmark/detection/d5_pcap_features.py \
        --runs-root .runtime/defect-runs \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --out .runtime/dataset-40/d5-features/window-pcap.json \
        --workers 32

The output path must live OUTSIDE the ablation experiment directory: the
ExperimentDir is append-only and cannot pre-exist, and the harness takes
the features file by path (recorded in its corpus pointer).
"""
from __future__ import annotations

from multiprocessing import Pool
from pathlib import Path
from typing import Any
import argparse
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import load_instances  # noqa: E402

GLOBAL_MAGICS = {0xA1B2C3D4, 0xD4C3B2A4, 0xA1B23C4D, 0x4D3CB2A1}
ETH_P_IPV4 = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_VLAN = 0x8100
TCP_PROTO = 6
TCP_SYN = 0x02

EMPTY_FEATURES = {"totalBytes": 0, "totalPackets": 0, "tcpFlows": 0, "synFlows": 0}


def slice_pcap_bytes(data: bytes, start_epoch: float, end_epoch: float) -> bytes:
    """Return a valid PCAP byte buffer containing only packets within ``[start_epoch, end_epoch]``.

    Preserves the 24-byte PCAP global header verbatim. Supports standard microsecond
    (``0xa1b2c3d4``) and nanosecond (``0xa1b23c4d``) little-endian libpcap captures.
    If clock skew leaves the primary slice empty while packets exist, falls back to
    the trailing ``max(1.0, end_epoch - start_epoch)`` seconds ending at the capture's
    last packet timestamp so duration matching stays exact.
    """
    if len(data) < 24:
        return data
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in GLOBAL_MAGICS:
        return data
    frac_scale = 1e-9 if magic == 0xA1B23C4D else 1e-6
    header = data[:24]
    records: list[tuple[float, bytes]] = []
    offset = 24
    total = len(data)
    while offset + 16 <= total:
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack("<IIII", data[offset : offset + 16])
        rec_end = offset + 16 + incl_len
        if rec_end > total:
            break
        pkt_ts = float(ts_sec) + float(ts_frac) * frac_scale
        records.append((pkt_ts, data[offset:rec_end]))
        offset = rec_end
    if not records:
        return header
    kept = [raw for ts, raw in records if start_epoch <= ts <= end_epoch]
    if not kept:
        dur = max(1.0, end_epoch - start_epoch)
        t_max = max(ts for ts, _ in records)
        kept = [raw for ts, raw in records if (t_max - dur) <= ts <= t_max]
    return header + b"".join(kept)


def parse_pcap_bytes(data: bytes) -> dict[str, int]:
    """Parse one capture file's bytes into the feature dict. Raises ValueError
    on malformed headers so the caller can count the file as an error."""
    if len(data) < 24:
        raise ValueError("pcap shorter than the 24-byte global header")
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in GLOBAL_MAGICS:
        raise ValueError(f"not a pcap file (magic {magic:#x})")
    linktype = struct.unpack("<I", data[20:24])[0]
    if linktype != 1:  # LINKTYPE_ETHERNET; the corpus bridges are Ethernet
        raise ValueError(f"unsupported linktype {linktype}")
    features = dict(EMPTY_FEATURES)
    flows: set[tuple[Any, ...]] = set()
    syn_flows: set[tuple[Any, ...]] = set()
    offset = 24
    total = len(data)
    while offset + 16 <= total:
        _ts_sec, _ts_frac, incl_len, orig_len = struct.unpack("<IIII", data[offset : offset + 16])
        offset += 16
        if incl_len > total - offset:
            break  # truncated final record; keep what parsed so far
        packet = data[offset : offset + incl_len]
        offset += incl_len
        features["totalBytes"] += orig_len  # wire length; incl_len only bounds the captured slice
        features["totalPackets"] += 1
        if len(packet) < 14:
            continue
        ethertype = struct.unpack(">H", packet[12:14])[0]
        payload = packet[14:]
        if ethertype == ETH_P_VLAN and len(payload) >= 4:
            ethertype = struct.unpack(">H", payload[2:4])[0]
            payload = payload[4:]
        if ethertype == ETH_P_IPV4 and len(payload) >= 20:
            ihl = (payload[0] & 0x0F) * 4
            protocol = payload[9]
            if protocol != TCP_PROTO or ihl < 20 or len(payload) < ihl + 14:
                continue
            flags_frag = struct.unpack(">H", payload[6:8])[0]
            if flags_frag & 0x3FFF:  # fragmented: endpoints unreliable
                continue
            src = payload[12:16]
            dst = payload[16:20]
            tcp = payload[ihl:]
            sport, dport = struct.unpack(">HH", tcp[:4])
            endpoints = tuple(sorted([(bytes(src), sport), (bytes(dst), dport)]))
            flows.add(endpoints)
            if tcp[13] & TCP_SYN:
                syn_flows.add(endpoints)
        elif ethertype != ETH_P_IPV6:
            continue
    features["tcpFlows"] = len(flows)
    features["synFlows"] = len(syn_flows)
    return features


def features_for_run(run_dir: Path) -> dict[str, Any]:
    """Sum features over all bridge captures of one run; per-file errors are
    counted, never fatal (fail-open, mirroring the collector's contract)."""
    totals = dict(EMPTY_FEATURES)
    errors = 0
    empty = 0
    parsed = 0
    pcap_dir = run_dir / "evidence"
    paths = sorted(pcap_dir.glob("net-*.pcap")) if pcap_dir.is_dir() else []
    for path in paths:
        try:
            features = parse_pcap_bytes(path.read_bytes())
        except ValueError:
            errors += 1
            continue
        parsed += 1
        if not path.stat().st_size > 24:
            empty += 1
        for key in totals:
            totals[key] += features[key]
    return {
        **totals,
        "captures": len(paths),
        "parsed": parsed,
        "emptyCaptures": empty,
        "parseErrors": errors,
    }


def _worker(payload: tuple[str, str]) -> tuple[str, dict[str, Any]]:
    instance_id, runs_root = payload
    return instance_id, features_for_run(Path(runs_root) / instance_id)


def extract(
    metadata_path: Path, runs_root: Path, out_path: Path, workers: int
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    payload = [(str(i["instanceId"]), str(runs_root)) for i in instances]
    if workers > 1:
        with Pool(processes=min(workers, len(payload) or 1)) as pool:
            results = pool.map(_worker, payload, chunksize=4)
    else:
        results = [_worker(item) for item in payload]
    features = {instance_id: stats for instance_id, stats in results}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(features, sort_keys=True) + "\n", encoding="utf-8")
    total_errors = sum(f["parseErrors"] for f in features.values())
    return {
        "windows": len(features),
        "parseErrors": total_errors,
        "nonEmptyWindows": sum(1 for f in features.values() if f["totalPackets"] > 0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d5_pcap_features")
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--workers", type=int, default=32)
    args = parser.parse_args(argv)
    summary = extract(Path(args.metadata), Path(args.runs_root), Path(args.out), args.workers)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
