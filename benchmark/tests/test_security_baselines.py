"""Unit tests for Track B security baselines (pcap HTTP reassembly, OWASP CRS,
Sigma log rules, protocol-level T1 network audit, and security RunEvidence)."""
from __future__ import annotations

from pathlib import Path
import struct

from benchmark.detection.evidence_tools import RunEvidence
from benchmark.detection.sec_network_baselines import (
    compute_t1_network_v2,
    evaluate_owasp_crs,
    extract_http_and_tcp_from_pcap,
)
from benchmark.detection.sec_sigma_logs import load_sigma_rules, score_log_lines_sigma


def _build_eth_ipv4_tcp_pcap(payloads: list[tuple[str, int, str, int, int, bytes]]) -> bytes:
    """Synthesize a valid libpcap byte stream with Ethernet+IPv4+TCP packets."""
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    seq_by_flow: dict[tuple[str, int, str, int], int] = {}
    for src_ip, sport, dst_ip, dport, flags, app in payloads:
        key = (src_ip, sport, dst_ip, dport)
        seq = seq_by_flow.get(key, 1000)
        seq_by_flow[key] = seq + len(app)
        tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + app
        src_b = bytes(int(x) for x in src_ip.split("."))
        dst_b = bytes(int(x) for x in dst_ip.split("."))
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src_b, dst_b)
        eth = b"\x00" * 12 + struct.pack(">H", 0x0800)
        pkt = eth + ip + tcp
        buf.extend(struct.pack("<IIII", 1700000000, 0, len(pkt), len(pkt)))
        buf.extend(pkt)
    return bytes(buf)


def test_http_reassembly_and_owasp_crs_detects_forward_auth_and_xss() -> None:
    vuln_req = (
        b"GET /oa-lab-forward-auth HTTP/1.1\r\n"
        b"Host: integration:18942\r\n"
        b"Content-Length: 16\r\n"
        b"Expect: 100-continue\r\n\r\n"
        b"synthetic-marker"
    )
    vuln_resp = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
        b"const el={dangerouslySetInnerHTML:{__html:md(x.caption)}};"
    )
    pcap = _build_eth_ipv4_tcp_pcap(
        [
            ("10.0.0.2", 54321, "10.0.0.3", 18942, 0x02, b""),
            ("10.0.0.2", 54321, "10.0.0.3", 18942, 0x18, vuln_req),
            ("10.0.0.3", 18942, "10.0.0.2", 54321, 0x18, vuln_resp),
        ]
    )
    parsed = extract_http_and_tcp_from_pcap(pcap)
    assert parsed["tcpFlows"] == 1
    assert parsed["synFlows"] == 1
    assert 18942 in parsed["uniqueDstPorts"]
    assert len(parsed["httpTransactions"]) == 2

    crs = evaluate_owasp_crs(parsed["httpTransactions"])
    assert crs["inboundScore"] >= 10.0  # CRS 920170 + 921110
    assert crs["outboundScore"] >= 4.0  # CRS 954110
    assert any("920170" in k for k in crs["ruleHits"])
    assert any("921110" in k for k in crs["ruleHits"])


def test_protocol_t1_recovers_smaller_vuln_response_bundle() -> None:
    # Fixed JS is LONGER than vuln JS (adds DOMPurify.sanitize) -> old bytes_vuln > bytes_fixed missed it!
    v_pcap = _build_eth_ipv4_tcp_pcap(
        [
            (
                "10.0.0.3",
                3001,
                "10.0.0.2",
                50000,
                0x18,
                b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n__html:e(x.caption)",
            )
        ]
    )
    f_pcap = _build_eth_ipv4_tcp_pcap(
        [
            (
                "10.0.0.3",
                3001,
                "10.0.0.2",
                50000,
                0x18,
                b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n__html:DOMPurify.sanitize(e(x.caption))",
            )
        ]
    )
    vp = extract_http_and_tcp_from_pcap(v_pcap)
    fp = extract_http_and_tcp_from_pcap(f_pcap)
    assert vp["totalBytes"] < fp["totalBytes"]

    def _rec(iid: str, ch: str, rnd: int, p: dict[str, object]) -> dict[str, object]:
        txs = p["httpTransactions"]
        assert isinstance(txs, list)
        return {
            "instanceId": iid,
            "scenarioId": "anythingllm-chart-caption-xss",
            "round": rnd,
            "channel": ch,
            "suricata": {"alerts": 0},
            "owaspCrs": evaluate_owasp_crs(txs),
            "protocolSummary": {
                "totalBytes": p["totalBytes"],
                "dstPorts": p["uniqueDstPorts"],
                "httpReqSigs": [],
                "httpRespSigs": [f"status={t['status']} len={t['bodyLen']} sha={t['bodySha256']}" for t in txs],
            },
        }

    recs = []
    for rnd in (1, 2, 3):
        recs.append(_rec(f"v{rnd}", "current", rnd, vp))
        recs.append(_rec(f"f{rnd}", "referenceFixed", rnd, fp))
    t1 = compute_t1_network_v2(recs)
    assert t1["anythingllm-chart-caption-xss"]["networkProtocolObservable"] is True
    assert t1["anythingllm-chart-caption-xss"]["respDiffRounds"] == 3


def test_sigma_pack_scores_baseline_subtracted_delta() -> None:
    rules = load_sigma_rules()
    assert len(rules) >= 15
    base = [("app", "2026-11-27T00:00:01Z INFO normal request 200 OK")]
    trig = [
        ("app", "2026-11-27T00:01:01Z ERROR OutOfMemoryError: Java heap space"),
        ("app", "2026-11-27T00:01:02Z WARN SAML parse error unknown start element"),
    ]
    res = score_log_lines_sigma(base, trig, rules, base_dur_s=60.0, trig_dur_s=10.0)
    assert res["sec_sigma_raw"] >= 2.0
    assert res["sec_sigma_delta"] >= 2.0
    assert res["sec_sigma_weighted"] >= 6.0


def test_run_evidence_security_alerts_respects_exclude_services(tmp_path: Path) -> None:
    run_dir = tmp_path / "inst-1"
    logs_dir = run_dir / "evidence" / "logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "app.log").write_text("2026-11-27T00:00:10Z INFO hello\n", encoding="utf-8")
    (logs_dir / "integration.log").write_text("2026-11-27T00:00:10Z INFO probe\n", encoding="utf-8")
    markers = {
        "RUN_START": "2026-11-27T00:00:00Z",
        "TRIGGER_START": "2026-11-27T00:00:05Z",
        "TRIGGER_END": "2026-11-27T00:00:20Z",
    }
    ev = RunEvidence(
        run_dir,
        markers,
        "inst-1",
        exclude_services=frozenset({"integration"}),
        security_summary={
            "network": {"suricata": {"alerts": 1, "anomalies": 0, "signatures": {"ET WEB": 1}}},
            "sigma": {
                "sec_sigma_raw": 2,
                "sec_sigma_delta": 2,
                "byService": {"app": {"sigma-app-002": 1}, "integration": {"sigma-web-001": 1}},
            },
        },
    )
    assert ev.has_security_alerts() is True
    txt = ev.read_security_alerts()
    assert "ET WEB" in txt
    assert "sigma[app]" in txt
    assert "sigma[integration]" not in txt
