"""Warm-baseline single-channel detectors (chaos-control v2, T2 protocol).

Every score is computed against the SAME run's warm pre-trigger segment
``[benignStart, TRIGGER_START)`` (``evidence/benign-window.json``; fallback:
first metrics sample), never against another run or channel. The scored
window is the instance's ``[TRIGGER_START, TRIGGER_END]`` as given in the
metadata, so a re-windowed (matched-duration) view is honoured; pcap events
are filtered by timestamp, not by capture file.

Methods (scores >= 0, higher = more anomalous):

- ``m_robust``  per-container robust z of CPU% and memory MiB against the
  container's own warm baseline (median / 1.4826·MAD with floors CPU 5.0
  pct-points, memory 16 MiB; >= 4 baseline samples required), max over
  containers, both metrics and all window samples. The ``integration``
  probe container and d2's excluded services are skipped. Window samples
  are taken in ``[TRIGGER_START, TRIGGER_END + 3 s]`` (the collector's forced
  end-of-window sample lands ~1–2 s after TRIGGER_END).
- ``p_latency`` per server endpoint (dst ip:port of a client SYN), samples
  are the TCP handshake RTT (SYN -> SYN/ACK) and the response gap of the
  FIRST request on each connection (first client payload after the
  handshake -> first server payload); later requests on a kept-alive
  connection are deliberately ignored (documented simplification). Per
  endpoint with >= 5 baseline samples: z = (window p90 - baseline median) /
  max(1.4826·MAD, 5 ms); score = max over endpoints.
- ``p_stall``   count of stalled exchanges in the window (client SYN with no
  SYN/ACK within 2 s, or first request with no server payload within 2 s)
  against the warm-baseline stall rate (baseline events whose 2 s horizon
  passes the baseline end are not counted); Poisson-style z
  ``max(0, (count - expected) / sqrt(max(expected, 1)))``.

Pcap parsing is pure Python (classic libpcap, both byte orders, usec/nsec,
Ethernet + 802.1Q, IPv4/TCP) so no libpcap binding is needed on the lab.

    python3 benchmark/detection/warm_baseline_detect.py \\
        --metadata .runtime/dataset-chaos-v2/metadata.jsonl \\
        --runs-root .runtime/defect-runs \\
        --exp-root .runtime/experiments/chaos-control-v2/std \\
        --exp-id chaos-warm-detect --workers 16
"""
from __future__ import annotations

from datetime import datetime, timezone
from multiprocessing import Pool
from pathlib import Path
from typing import Any
import argparse
import json
import math
import re
import statistics
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import DEFAULT_EXCLUDED_SERVICES  # noqa: E402
from benchmark.detection.d2_single_channel import build_labels, load_instances  # noqa: E402
from benchmark.detection.derive_metrics import _auc, threshold_at_fpr  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

METHODS = ("m_robust", "p_latency", "p_stall")
MIN_METRIC_BASELINE = 4
MIN_LATENCY_BASELINE = 5
CPU_FLOOR = 5.0
MEM_FLOOR_MIB = 16.0
LATENCY_FLOOR_MS = 5.0
STALL_HORIZON_S = 2.0
WINDOW_GRACE_S = 3.0
MAD_SCALE = 1.4826

# magic (read little-endian) -> (record byte order, fractional-second scale)
PCAP_MAGICS: dict[int, tuple[str, float]] = {
    0xA1B2C3D4: ("<", 1e-6),
    0xD4C3B2A1: (">", 1e-6),
    0xA1B23C4D: ("<", 1e-9),
    0x4D3CB2A1: (">", 1e-9),
}
ETH_P_IPV4 = 0x0800
ETH_P_VLAN = 0x8100
TCP_PROTO = 6
TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10
MEM_RE = re.compile(r"^([\d.]+)\s*(B|KiB|MiB|GiB|TiB|kB|MB|GB)$")
MEM_TO_MIB = {
    "B": 1 / 1048576, "KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0, "TiB": 1048576.0,
    "kB": 1000 / 1048576, "MB": 1e6 / 1048576, "GB": 1e9 / 1048576,
}

Packet = tuple[float, bytes, int, bytes, int, int, int]  # ts, src, sport, dst, dport, flags, len


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _robust(values: list[float]) -> tuple[float, float]:
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    return med, MAD_SCALE * mad


def _quantile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def parse_mem_mib(text: str) -> float | None:
    match = MEM_RE.match(text.split("/")[0].strip())
    if not match:
        return None
    return float(match.group(1)) * MEM_TO_MIB[match.group(2)]


def parse_cpu(text: str) -> float | None:
    try:
        return float(str(text).replace("%", "").strip())
    except ValueError:
        return None


_SERVICE_RE = re.compile(r"^oa-experiment-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-(.+)-\d+$")


def service_of(container: str) -> str:
    """Compose service name of a per-run container (falls back to the container name)."""
    match = _SERVICE_RE.match(container)
    return match.group(1) if match else container


def _excluded(container: str) -> bool:
    if "-integration-" in container:
        return True
    return any(f"-{svc}-" in container for svc in DEFAULT_EXCLUDED_SERVICES)


# ---------------------------------------------------------------- windows


def run_windows(instance: dict[str, Any], run_dir: Path) -> dict[str, float] | None:
    """Epoch seconds of baseline start, trigger start, trigger end (None if markers missing)."""
    markers = instance.get("markers") or {}
    ts_raw, te_raw = str(markers.get("TRIGGER_START") or ""), str(markers.get("TRIGGER_END") or "")
    if not (ts_raw and te_raw):
        return None
    base_start: float | None = None
    benign = run_dir / "evidence" / "benign-window.json"
    if benign.exists():
        try:
            base_start = _iso(str(json.loads(benign.read_text(encoding="utf-8"))["benignStart"])).timestamp()
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            base_start = None
    if base_start is None:
        metrics = run_dir / "evidence" / "metrics.jsonl"
        if metrics.exists():
            for line in metrics.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    base_start = _iso(str(json.loads(line)["collectedAt"])).timestamp()
                    break
                except (ValueError, KeyError, json.JSONDecodeError):
                    continue
    trig_start, trig_end = _iso(ts_raw).timestamp(), _iso(te_raw).timestamp()
    return {
        "baseStart": base_start if base_start is not None else trig_start,
        "trigStart": trig_start,
        "trigEnd": trig_end,
    }


# ----------------------------------------------------------------- metrics


def m_robust_score(run_dir: Path, win: dict[str, float]) -> tuple[float, dict[str, Any]]:
    path = run_dir / "evidence" / "metrics.jsonl"
    if not path.exists():
        return 0.0, {"reason": "metrics.jsonl missing"}
    base: dict[tuple[str, str], list[float]] = {}
    window: dict[tuple[str, str], list[float]] = {}
    end = win["trigEnd"] + WINDOW_GRACE_S
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(line)
            stamp = _iso(str(payload["collectedAt"])).timestamp()
        except (ValueError, KeyError, json.JSONDecodeError):
            continue
        if win["baseStart"] <= stamp < win["trigStart"]:
            bucket = base
        elif win["trigStart"] <= stamp <= end:
            bucket = window
        else:
            continue
        for container in payload.get("containers", []):
            name = str(container.get("Name") or "")
            if not name or _excluded(name):
                continue
            cpu = parse_cpu(str(container.get("CPUPerc", "")))
            mem = parse_mem_mib(str(container.get("MemUsage", "")))
            if cpu is not None:
                bucket.setdefault((name, "cpu"), []).append(cpu)
            if mem is not None:
                bucket.setdefault((name, "mem"), []).append(mem)
    best = 0.0
    arg: dict[str, Any] = {"container": None, "metric": None, "baselineSamples": 0}
    per_service: dict[str, float] = {}  # Addendum A: per-service z for m_percal
    skipped = 0
    for key, points in window.items():
        history = base.get(key, [])
        if len(history) < MIN_METRIC_BASELINE:
            skipped += 1
            continue
        med, spread = _robust(history)
        floor = CPU_FLOOR if key[1] == "cpu" else MEM_FLOOR_MIB
        scale = max(spread, floor)
        z = max(abs(x - med) / scale for x in points)
        svc = service_of(key[0])
        per_service[svc] = round(max(per_service.get(svc, 0.0), z), 6)
        if z > best:
            best = z
            arg = {"container": key[0], "metric": key[1], "baselineSamples": len(history)}
    return best, {
        **arg,
        "seriesScored": len(window) - skipped,
        "seriesSkippedShortBaseline": skipped,
        "perService": per_service,
    }


# -------------------------------------------------------------------- pcap


def read_tcp_packets(data: bytes) -> list[Packet]:
    """IPv4/TCP packets of one classic pcap. Raises ValueError on a bad header."""
    if len(data) < 24:
        raise ValueError("pcap shorter than the 24-byte global header")
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in PCAP_MAGICS:
        raise ValueError(f"not a classic pcap (magic {magic:#x})")
    order, scale = PCAP_MAGICS[magic]
    linktype = struct.unpack(order + "I", data[20:24])[0]
    if linktype != 1:
        raise ValueError(f"unsupported linktype {linktype}")
    packets: list[Packet] = []
    offset, total = 24, len(data)
    rec = struct.Struct(order + "IIII")
    while offset + 16 <= total:
        ts_sec, ts_frac, incl_len, _orig = rec.unpack_from(data, offset)
        offset += 16
        if incl_len > total - offset:
            break
        frame = data[offset : offset + incl_len]
        offset += incl_len
        if len(frame) < 14:
            continue
        ethertype = struct.unpack(">H", frame[12:14])[0]
        ip = frame[14:]
        if ethertype == ETH_P_VLAN and len(ip) >= 4:
            ethertype = struct.unpack(">H", ip[2:4])[0]
            ip = ip[4:]
        if ethertype != ETH_P_IPV4 or len(ip) < 20 or ip[9] != TCP_PROTO:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl + 20:
            continue
        if struct.unpack(">H", ip[6:8])[0] & 0x3FFF:
            continue  # fragment
        tcp = ip[ihl:]
        sport, dport = struct.unpack(">HH", tcp[:4])
        doff = (tcp[12] >> 4) * 4
        ip_total = struct.unpack(">H", ip[2:4])[0] or len(ip)
        payload_len = max(0, ip_total - ihl - doff)
        packets.append(
            (ts_sec + ts_frac * scale, bytes(ip[12:16]), sport, bytes(ip[16:20]), dport,
             tcp[13], payload_len)
        )
    return packets


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def track_connections(packets: list[Packet]) -> list[dict[str, Any]]:
    """Per-connection handshake and first-request timestamps (client = SYN sender)."""
    conns: dict[tuple[bytes, int, bytes, int], dict[str, Any]] = {}
    for ts, src, sport, dst, dport, flags, plen in sorted(packets, key=lambda p: p[0]):
        if flags & TCP_SYN and not flags & TCP_ACK:
            key = (src, sport, dst, dport)
            if key not in conns or conns[key]["synack"] is not None:
                conns[key] = {"endpoint": f"{_ip(dst)}:{dport}", "syn": ts, "synack": None,
                              "req": None, "resp": None}
            continue
        if flags & TCP_SYN and flags & TCP_ACK:
            conn = conns.get((dst, dport, src, sport))
            if conn is not None and conn["synack"] is None:
                conn["synack"] = ts
            continue
        if plen <= 0:
            continue
        client = conns.get((src, sport, dst, dport))
        if client is not None and client["synack"] is not None and client["req"] is None:
            client["req"] = ts
            continue
        server = conns.get((dst, dport, src, sport))
        if server is not None and server["req"] is not None and server["resp"] is None:
            if ts >= server["req"]:
                server["resp"] = ts
    return list(conns.values())


def _load_connections(run_dir: Path) -> tuple[list[dict[str, Any]], float | None, list[str]]:
    evidence = run_dir / "evidence"
    files = sorted(evidence.glob("pretrigger-net-*.pcap")) + sorted(evidence.glob("net-*.pcap"))
    conns: list[dict[str, Any]] = []
    errors: list[str] = []
    last_ts: float | None = None
    for path in files:
        try:
            packets = read_tcp_packets(path.read_bytes())
        except (OSError, ValueError) as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        if packets:
            file_last = max(p[0] for p in packets)
            last_ts = file_last if last_ts is None else max(last_ts, file_last)
        conns.extend(track_connections(packets))
    return conns, last_ts, errors


def latency_samples(conns: list[dict[str, Any]]) -> list[tuple[str, float, float]]:
    """(endpoint, event epoch, latency ms) for handshake RTTs and first-response gaps."""
    out: list[tuple[str, float, float]] = []
    for conn in conns:
        if conn["synack"] is not None:
            out.append((conn["endpoint"], conn["syn"], (conn["synack"] - conn["syn"]) * 1000.0))
        if conn["req"] is not None and conn["resp"] is not None:
            out.append((conn["endpoint"], conn["req"], (conn["resp"] - conn["req"]) * 1000.0))
    return out


def stall_events(conns: list[dict[str, Any]]) -> list[float]:
    """Epochs of stalled exchanges (no SYN/ACK, or no first response, within the horizon)."""
    out: list[float] = []
    for conn in conns:
        if conn["synack"] is None or conn["synack"] - conn["syn"] > STALL_HORIZON_S:
            out.append(conn["syn"])
        elif conn["req"] is not None and (
            conn["resp"] is None or conn["resp"] - conn["req"] > STALL_HORIZON_S
        ):
            out.append(conn["req"])
    return out


def exchange_starts(conns: list[dict[str, Any]]) -> list[float]:
    return [c["syn"] for c in conns]


def p_scores(run_dir: Path, win: dict[str, float]) -> tuple[float, float, dict[str, Any]]:
    conns, last_ts, errors = _load_connections(run_dir)
    if not conns:
        reason = "no tcp connections in captures" if not errors else "; ".join(errors[:3])
        return 0.0, 0.0, {"reason": reason}
    bs, ts, te = win["baseStart"], win["trigStart"], win["trigEnd"]
    # p_latency
    base_by: dict[str, list[float]] = {}
    win_by: dict[str, list[float]] = {}
    for endpoint, stamp, ms in latency_samples(conns):
        if bs <= stamp < ts:
            base_by.setdefault(endpoint, []).append(ms)
        elif ts <= stamp <= te:
            win_by.setdefault(endpoint, []).append(ms)
    lat_best = 0.0
    lat_arg: dict[str, Any] = {"endpoint": None, "baselineN": 0, "windowN": 0}
    for endpoint, samples in win_by.items():
        history = base_by.get(endpoint, [])
        if len(history) < MIN_LATENCY_BASELINE:
            continue
        med, spread = _robust(history)
        z = max(0.0, (_quantile(samples, 0.9) - med) / max(spread, LATENCY_FLOOR_MS))
        if z > lat_best:
            lat_best = z
            lat_arg = {"endpoint": endpoint, "baselineN": len(history), "windowN": len(samples)}
    # p_stall
    stalls = stall_events(conns)
    horizon_end = (last_ts if last_ts is not None else te) - STALL_HORIZON_S
    base_end = ts - STALL_HORIZON_S
    base_seconds = max(0.0, base_end - bs)
    base_count = sum(1 for s in stalls if bs <= s < base_end)
    win_count = sum(1 for s in stalls if ts <= s <= te and s <= horizon_end)
    rate = (base_count / base_seconds) if base_seconds > 0 else 0.0
    expected = rate * max(0.0, te - ts)
    stall = max(0.0, (win_count - expected) / math.sqrt(max(expected, 1.0)))
    diag = {
        "latency": lat_arg,
        "stall": {"windowCount": win_count, "baselineCount": base_count,
                  "baselineSeconds": round(base_seconds, 3), "expected": round(expected, 4)},
        "connections": len(conns),
        "captureErrors": errors[:3],
    }
    return lat_best, stall, diag


# ------------------------------------------------------------------ driver


def score_instance(payload: tuple[dict[str, Any], str]) -> dict[str, Any]:
    instance, runs_root = payload
    run_dir = Path(runs_root) / str(instance["instanceId"])
    row: dict[str, Any] = {
        "instanceId": str(instance["instanceId"]),
        "scenarioId": str(instance["scenarioId"]),
        "round": int(instance["round"]),
        "channel": str(instance["channel"]),
        "component": str(instance.get("component") or ""),
        "markers": instance.get("markers") or {},
    }
    win = run_windows(instance, run_dir)
    if win is None:
        row["scores"] = {m: 0.0 for m in METHODS}
        row["diagnostics"] = {"reason": "missing TRIGGER markers"}
        return row
    m_val, m_diag = m_robust_score(run_dir, win)
    lat, stall, p_diag = p_scores(run_dir, win)
    row["scores"] = {"m_robust": round(m_val, 6), "p_latency": round(lat, 6),
                     "p_stall": round(stall, 6)}
    row["diagnostics"] = {
        "baselineSeconds": round(win["trigStart"] - win["baseStart"], 3),
        "windowSeconds": round(win["trigEnd"] - win["trigStart"], 3),
        "m_robust": m_diag,
        "pcap": p_diag,
    }
    return row


def summarize(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
    full: dict[str, Any] = {"generatedAt": _now(), "windows": len(rows), "methods": {}}
    lines = ["# Warm-baseline detectors", "", f"Generated {_now()} over {len(rows)} windows.", "",
             "| method | hit@0FP | AUC |", "|---|---|---|"]
    for method in METHODS:
        pos = [float(r["scores"][method]) for r in rows if r["channel"] == "current"]
        neg = [float(r["scores"][method]) for r in rows if r["channel"] == "referenceFixed"]
        if not pos or not neg:
            continue
        thr = threshold_at_fpr(neg, 0.0)
        hit = sum(1 for x in pos if x > thr) / len(pos)
        auc = _auc(pos, neg)
        full["methods"][method] = {"hit0fp": hit, "auc": auc, "threshold0fp": thr}
        lines.append(f"| {method} | {hit:.1%} | {auc:.3f} |")
    return full, "\n".join(lines) + "\n"


def run(
    metadata_path: Path, runs_root: Path, exp_root: Path, exp_id: str, workers: int,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    config = {
        "family": "warm-baseline",
        "methods": list(METHODS),
        "bootstrapRounds": 2000,
        "bootstrapSeed": 20261201,
        "fprGrid": [0.0, 0.01, 0.05],
        "excludedServices": sorted(DEFAULT_EXCLUDED_SERVICES | {"integration"}),
        "params": {
            "minMetricBaseline": MIN_METRIC_BASELINE, "cpuFloor": CPU_FLOOR,
            "memFloorMiB": MEM_FLOOR_MIB, "windowGraceSeconds": WINDOW_GRACE_S,
            "minLatencyBaseline": MIN_LATENCY_BASELINE, "latencyFloorMs": LATENCY_FLOOR_MS,
            "stallHorizonSeconds": STALL_HORIZON_S,
        },
    }
    corpus_pointer = {
        "metadataPath": str(metadata_path),
        "metadataSha256": file_sha256(metadata_path),
        "runsRoot": str(runs_root),
    }
    experiment = ExperimentDir(exp_root, exp_id, config, corpus_pointer)
    experiment.write_labels(build_labels(instances))
    started = time.perf_counter()
    payloads = [(inst, str(runs_root)) for inst in instances]
    if workers > 1 and len(payloads) > 1:
        with Pool(processes=workers) as pool:
            rows = pool.map(score_instance, payloads, chunksize=1)
    else:
        rows = [score_instance(p) for p in payloads]
    experiment.note_stage_seconds("score", time.perf_counter() - started)
    for row in rows:
        experiment.write_score_row(row)
    full, headline = summarize(rows)
    experiment.write_metrics(full, headline)
    path = experiment.close()
    return {"expDir": str(path), "windows": len(rows), **full["methods"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="warm_baseline_detect")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--exp-id", default="warm-detect")
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args(argv)
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.exp_root), args.exp_id,
                  max(1, int(args.workers)))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "METHODS",
    "m_robust_score",
    "p_scores",
    "read_tcp_packets",
    "run",
    "run_windows",
    "score_instance",
]
